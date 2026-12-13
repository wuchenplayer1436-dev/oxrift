mod reporting;

use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use proxy_config::VlessFlow;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::relay::{Flow, RateLimit};
use reporting::Reports;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSpec {
    pub uid: u64,
    pub uuid: Uuid,
    pub flow: Option<VlessFlow>,
    pub speed_limit: u32,
    pub device_limit: usize,
}

pub trait DeviceAdmission: Send + Sync {
    fn admit(&self, uid: u64, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;

    fn admit_with_limit(
        &self,
        uid: u64,
        ip: IpAddr,
        _device_limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        self.admit(uid, ip)
    }
}

#[derive(Default)]
pub struct Users {
    active: ArcSwap<HashMap<Uuid, Arc<User>>>,
    refresh: Mutex<()>,
    reports: Option<Arc<Reports>>,
    admission: Option<Arc<dyn DeviceAdmission>>,
}

pub struct User {
    pub spec: UserSpec,
    pub removed: CancellationToken,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    devices: Mutex<HashMap<IpAddr, usize>>,
    rate: Option<RateLimit>,
}

pub struct Session {
    user: Arc<User>,
    ip: IpAddr,
    reports: Option<Arc<Reports>>,
}

impl Users {
    pub fn managed() -> Self {
        Self {
            reports: Some(Arc::default()),
            ..Self::default()
        }
    }

    pub fn with_device_admission(mut self, admission: Option<Arc<dyn DeviceAdmission>>) -> Self {
        self.admission = admission;
        self
    }

    pub fn replace(&self, specs: Vec<UserSpec>) -> Result<()> {
        let _refresh = self.refresh.lock().expect("user refresh lock poisoned");
        let previous = self.active.load_full();
        let mut next = HashMap::with_capacity(specs.len());
        for spec in specs {
            let key = user_key(spec.uuid);
            let Entry::Vacant(entry) = next.entry(key) else {
                anyhow::bail!("duplicate VLESS user ID");
            };
            let user = previous
                .get(&key)
                .filter(|user| user.spec == spec)
                .map_or_else(|| Arc::new(User::new(spec)), Arc::clone);
            entry.insert(user);
        }
        for (key, user) in previous.iter() {
            if next
                .get(key)
                .is_none_or(|current| !Arc::ptr_eq(user, current))
            {
                user.removed.cancel();
            }
        }
        self.active.store(Arc::new(next));
        Ok(())
    }

    pub fn connect(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, false)
    }

    pub fn connect_exact(&self, uuid: Uuid, ip: IpAddr) -> Result<Session> {
        self.connect_with_key(uuid, ip, true)
    }

    pub async fn connect_managed(&self, uuid: Uuid, ip: IpAddr, exact: bool) -> Result<Session> {
        let user = self.find(uuid, exact)?;
        if user.spec.device_limit > 0
            && let Some(admission) = &self.admission
        {
            admission
                .admit_with_limit(user.spec.uid, ip.to_canonical(), user.spec.device_limit)
                .await?;
        }
        self.open(user, ip)
    }

    fn connect_with_key(&self, uuid: Uuid, ip: IpAddr, exact: bool) -> Result<Session> {
        self.open(self.find(uuid, exact)?, ip)
    }

    fn find(&self, uuid: Uuid, exact: bool) -> Result<Arc<User>> {
        self.active
            .load()
            .get(&user_key(uuid))
            .filter(|user| !exact || user.spec.uuid == uuid)
            .cloned()
            .context("unknown user")
    }

    fn open(&self, user: Arc<User>, ip: IpAddr) -> Result<Session> {
        ensure!(!user.removed.is_cancelled(), "user removed");
        let cap = user.spec.device_limit;
        if cap != 0 || self.reports.is_some() {
            let mut devices = user.devices.lock().expect("device lock poisoned");
            ensure!(
                cap == 0 || devices.len() < cap || devices.contains_key(&ip),
                "device limit reached"
            );
            if devices.is_empty()
                && let Some(reports) = &self.reports
            {
                reports.connected(&user);
            }
            *devices.entry(ip).or_default() += 1;
        }
        Ok(Session {
            user,
            ip,
            reports: self.reports.clone(),
        })
    }

    pub fn active_specs(&self) -> Vec<UserSpec> {
        self.active.load().values().map(|user| user.spec).collect()
    }

    pub fn counters(&self) -> Vec<(Arc<User>, u64, u64)> {
        self.reports
            .as_deref()
            .map_or_else(Vec::new, Reports::counters)
    }

    pub fn online(&self) -> HashMap<u64, Vec<IpAddr>> {
        self.reports
            .as_deref()
            .map_or_else(HashMap::new, Reports::online)
    }
}

pub fn synthetic_uid(uid: u64) -> Uuid {
    Uuid::from_u128(u128::from(uid))
}

fn user_key(user: Uuid) -> Uuid {
    // VLESS reserves the middle two ID bytes for protocol extensions.
    let mut bytes = *user.as_bytes();
    bytes[6] = 0;
    bytes[7] = 0;
    Uuid::from_bytes(bytes)
}

impl User {
    fn new(spec: UserSpec) -> Self {
        Self {
            spec,
            removed: CancellationToken::new(),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            devices: Mutex::new(HashMap::new()),
            rate: RateLimit::new(spec.speed_limit),
        }
    }

    pub fn acknowledge(&self, upload: u64, download: u64) {
        self.uploaded.fetch_sub(upload, Ordering::Relaxed);
        self.downloaded.fetch_sub(download, Ordering::Relaxed);
    }
}

impl Session {
    pub fn uuid(&self) -> Uuid {
        self.user.spec.uuid
    }

    pub fn vless_flow(&self) -> Option<VlessFlow> {
        self.user.spec.flow
    }

    pub fn cancel(&self) -> &CancellationToken {
        &self.user.removed
    }

    pub fn rate(&self) -> Option<&RateLimit> {
        self.user.rate.as_ref()
    }

    pub fn count(&self, flow: Flow, size: usize) {
        let Some(reports) = &self.reports else { return };
        let counter = match flow {
            Flow::Upload => &self.user.uploaded,
            Flow::Download => &self.user.downloaded,
        };
        if size != 0 && counter.fetch_add(size as u64, Ordering::Relaxed) == 0 {
            reports.record_traffic(&self.user);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.reports.is_none() && self.user.spec.device_limit == 0 {
            return;
        }
        let mut devices = self.user.devices.lock().expect("device lock poisoned");
        if let Some(count) = devices.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                devices.remove(&self.ip);
            }
        }
        if devices.is_empty()
            && let Some(reports) = &self.reports
        {
            reports.disconnected(&self.user);
        }
    }
}
