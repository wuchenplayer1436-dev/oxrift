mod status;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Result, ensure};
use panel_adapters::{MachineNodes, Xboard, XboardEvent, XboardWsOutgoing};
use proxy_core::users::{DeviceAdmission, Users};
use tokio::{
    sync::{Notify, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use tokio_util::sync::CancellationToken;

use super::{super::connections::Shared, sources::NodeSource};

const DEVICE_REPORT_INTERVAL: Duration = Duration::from_secs(10);

type WsOutSlot = Arc<Mutex<Option<mpsc::Sender<XboardWsOutgoing>>>>;

/// Enforces cross-node global device limits using the device state pushed by Xboard via `sync.devices`.
#[derive(Default)]
struct GlobalDeviceGate {
    devices: RwLock<HashMap<u64, HashSet<IpAddr>>>,
}

impl GlobalDeviceGate {
    fn update(&self, users: HashMap<u64, Vec<IpAddr>>) {
        let next = users
            .into_iter()
            .map(|(uid, ips)| {
                let set: HashSet<IpAddr> = ips.into_iter().map(|ip| ip.to_canonical()).collect();
                (uid, set)
            })
            .collect();
        *self.devices.write().expect("global devices lock poisoned") = next;
    }

    fn clear(&self) {
        self.devices
            .write()
            .expect("global devices lock poisoned")
            .clear();
    }
}

impl DeviceAdmission for GlobalDeviceGate {
    fn admit(
        &self,
        _uid: u64,
        _ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn admit_with_limit(
        &self,
        uid: u64,
        ip: IpAddr,
        device_limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let canonical = ip.to_canonical();
        let allowed = if device_limit == 0 {
            true
        } else {
            let guard = self.devices.read().expect("global devices lock poisoned");
            guard
                .get(&uid)
                .is_none_or(|ips| ips.contains(&canonical) || ips.len() < device_limit)
        };
        Box::pin(async move {
            ensure!(allowed, "Xboard global device limit reached");
            Ok(())
        })
    }
}

pub(super) struct Machine {
    panel: Arc<Xboard>,
    source: NodeSource,
    nodes: BTreeMap<u64, ManagedNode>,
}

struct ManagedNode {
    stop: CancellationToken,
    task: JoinHandle<()>,
    refresh: Arc<Notify>,
    users: Arc<Users>,
    gate: Arc<GlobalDeviceGate>,
}

impl Machine {
    pub(super) fn new(panel: Arc<Xboard>, source: NodeSource) -> Self {
        Self {
            panel,
            source,
            nodes: BTreeMap::new(),
        }
    }

    pub(super) async fn run(mut self, shared: Arc<Shared>) {
        let (schedule, receiver) = watch::channel(None);
        let stop = shared.shutdown.child_token();
        let ws_out: WsOutSlot = Arc::new(Mutex::new(None));
        let heartbeat = tokio::spawn(status::report_machine(
            self.panel.clone(),
            self.source.config_path().to_owned(),
            self.source.name().to_owned(),
            receiver,
            ws_out.clone(),
            stop.clone(),
        ));
        let (sender, mut events) = mpsc::channel(128);
        let overflow = Arc::new(Notify::new());
        let disconnected = Arc::new(Notify::new());
        let watcher = tokio::spawn(watch_panel(
            self.panel.clone(),
            None,
            self.source.name().to_owned(),
            sender,
            ws_out.clone(),
            overflow.clone(),
            disconnected.clone(),
            stop.clone(),
        ));
        let mut interval = Duration::from_secs(5);
        let mut next_discovery = Instant::now();
        let mut device_tick = tokio::time::interval(DEVICE_REPORT_INTERVAL);
        device_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = sleep_until(next_discovery) => {}
                _ = device_tick.tick() => {
                    self.push_device_reports(&ws_out);
                    continue;
                }
                _ = disconnected.notified() => {
                    for node in self.nodes.values() {
                        node.gate.clear();
                    }
                    continue;
                }
                _ = overflow.notified() => {
                    self.refresh_all();
                    next_discovery = Instant::now();
                    continue;
                }
                Some(event) = events.recv() => {
                    match event {
                        XboardEvent::Ready => {
                            self.refresh_all();
                            next_discovery = Instant::now();
                        }
                        XboardEvent::Nodes => next_discovery = Instant::now(),
                        XboardEvent::Node(id) => {
                            if let Some(node) = self.nodes.get(&id) {
                                node.refresh.notify_one();
                            }
                        }
                        XboardEvent::Devices { node_id, users } => {
                            if let Some(id) = node_id {
                                if let Some(node) = self.nodes.get(&id) {
                                    node.gate.update(users);
                                }
                            } else {
                                for node in self.nodes.values() {
                                    node.gate.update(users.clone());
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            let discovery = tokio::select! {
                _ = stop.cancelled() => break,
                result = self.panel.discover() => result,
            };
            match discovery {
                Ok(MachineNodes::Assigned { ids, pull, push }) => {
                    interval = pull;
                    schedule.send_if_modified(|current| {
                        if *current == Some(push) {
                            return false;
                        }
                        *current = Some(push);
                        true
                    });
                    self.reconcile(ids, &shared, &stop).await;
                }
                Ok(MachineNodes::Revoked) => {
                    log::warn!(
                        "{}: Xboard machine credentials rejected or machine disabled",
                        self.source.name()
                    );
                    schedule.send_if_modified(|current| current.take().is_some());
                    self.stop_nodes(&[]).await;
                }
                Err(error) => log::warn!("{}: Xboard discovery: {error:#}", self.source.name()),
            }
            next_discovery = Instant::now() + interval;
        }
        stop.cancel();
        self.stop_nodes(&[]).await;
        let _ = heartbeat.await;
        let _ = watcher.await;
    }

    fn push_device_reports(&self, ws_out: &WsOutSlot) {
        let Some(tx) = ws_out.lock().expect("ws sender lock poisoned").clone() else {
            return;
        };
        for (&id, node) in &self.nodes {
            let devices: BTreeMap<u64, Vec<IpAddr>> = node.users.online().into_iter().collect();
            if !devices.is_empty() {
                let _ = tx.try_send(XboardWsOutgoing::ReportDevices {
                    node_id: Some(id),
                    devices,
                });
            }
        }
    }

    fn refresh_all(&self) {
        for node in self.nodes.values() {
            node.refresh.notify_one();
        }
    }

    async fn reconcile(
        &mut self,
        mut ids: Vec<u64>,
        shared: &Arc<Shared>,
        stop: &CancellationToken,
    ) {
        ids.sort_unstable();
        self.stop_nodes(&ids).await;
        for id in ids {
            self.nodes.entry(id).or_insert_with(|| {
                let gate = Arc::new(GlobalDeviceGate::default());
                let users = Arc::new(Users::managed().with_device_admission(Some(gate.clone())));
                let mut binding = self.source.binding(id, self.panel.clone());
                binding.admission = Some(gate.clone());
                binding.users = Some(users.clone());
                let stop = stop.child_token();
                let refresh = Arc::new(Notify::new());
                let task = tokio::spawn(super::run(
                    binding,
                    shared.clone(),
                    stop.clone(),
                    Some(refresh.clone()),
                ));
                ManagedNode {
                    stop,
                    task,
                    refresh,
                    users,
                    gate,
                }
            });
        }
    }

    async fn stop_nodes(&mut self, keep: &[u64]) {
        let removed = self.nodes.extract_if(.., |id, node| {
            keep.binary_search(id).is_err() || node.task.is_finished()
        });
        let mut tasks = Vec::new();
        for (_, node) in removed {
            node.stop.cancel();
            tasks.push(node.task);
        }
        for task in tasks {
            if let Err(error) = task.await {
                log::warn!("{}: Xboard node task: {error}", self.source.name());
            }
        }
    }
}

/// Runs a single Xboard node in `mode: node` with REST sync, WebSocket push, global device limits,
/// and periodic node status reporting.
pub(super) struct NodeRunner {
    panel: Arc<Xboard>,
    source: NodeSource,
    node_id: u64,
}

impl NodeRunner {
    pub(super) fn new(panel: Arc<Xboard>, source: NodeSource, node_id: u64) -> Self {
        Self {
            panel,
            source,
            node_id,
        }
    }

    pub(super) async fn run(self, shared: Arc<Shared>) {
        let stop = shared.shutdown.child_token();
        let gate = Arc::new(GlobalDeviceGate::default());
        let users = Arc::new(Users::managed().with_device_admission(Some(gate.clone())));
        let mut binding = self.source.binding(self.node_id, self.panel.clone());
        binding.admission = Some(gate.clone());
        binding.users = Some(users.clone());

        let refresh = Arc::new(Notify::new());
        let node_task = tokio::spawn(super::run(
            binding,
            shared.clone(),
            stop.clone(),
            Some(refresh.clone()),
        ));

        let ws_out: WsOutSlot = Arc::new(Mutex::new(None));
        let (sender, mut events) = mpsc::channel(64);
        let overflow = Arc::new(Notify::new());
        let disconnected = Arc::new(Notify::new());
        let watcher = tokio::spawn(watch_panel(
            self.panel.clone(),
            Some(self.node_id),
            format!("{}/{}", self.source.name(), self.node_id),
            sender,
            ws_out.clone(),
            overflow.clone(),
            disconnected.clone(),
            stop.clone(),
        ));
        let status_task = tokio::spawn(status::report_node(
            self.panel.clone(),
            self.node_id,
            self.source.config_path().to_owned(),
            format!("{}/{}", self.source.name(), self.node_id),
            ws_out.clone(),
            stop.clone(),
        ));

        let mut device_tick = tokio::time::interval(DEVICE_REPORT_INTERVAL);
        device_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = device_tick.tick() => {
                    if let Some(tx) = ws_out.lock().expect("ws sender lock poisoned").clone() {
                        let devices: BTreeMap<u64, Vec<IpAddr>> = users.online().into_iter().collect();
                        if !devices.is_empty() {
                            let _ = tx.try_send(XboardWsOutgoing::ReportDevices {
                                node_id: None,
                                devices,
                            });
                        }
                    }
                }
                _ = disconnected.notified() => {
                    gate.clear();
                }
                _ = overflow.notified() => {
                    refresh.notify_one();
                }
                Some(event) = events.recv() => {
                    match event {
                        XboardEvent::Ready | XboardEvent::Nodes => refresh.notify_one(),
                        XboardEvent::Node(id) if id == self.node_id => refresh.notify_one(),
                        XboardEvent::Node(_) => {}
                        XboardEvent::Devices { node_id, users: global } => {
                            if node_id.is_none() || node_id == Some(self.node_id) {
                                gate.update(global);
                            }
                        }
                    }
                }
            }
        }

        stop.cancel();
        let _ = node_task.await;
        let _ = status_task.await;
        let _ = watcher.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn watch_panel(
    panel: Arc<Xboard>,
    node_id: Option<u64>,
    name: String,
    sender: mpsc::Sender<XboardEvent>,
    ws_out: WsOutSlot,
    overflow: Arc<Notify>,
    disconnected: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut backoff = Duration::from_secs(2);
    loop {
        let mut ready = false;
        let (out_tx, out_rx) = mpsc::channel(64);
        *ws_out.lock().expect("ws sender lock poisoned") = Some(out_tx);
        let result = tokio::select! {
            _ = stop.cancelled() => {
                *ws_out.lock().expect("ws sender lock poisoned") = None;
                return;
            }
            result = panel.watch(node_id, out_rx, |event| {
                ready |= matches!(event, XboardEvent::Ready);
                if sender.try_send(event).is_err() {
                    overflow.notify_one();
                }
            }) => result,
        };
        *ws_out.lock().expect("ws sender lock poisoned") = None;
        // HTTP polls continue while the connection is down. Clear global devices and resync early.
        if ready {
            disconnected.notify_one();
            overflow.notify_one();
            backoff = Duration::from_secs(2);
        }
        if let Err(error) = &result {
            log::debug!("{name}: Xboard WebSocket: {error:#}");
        }
        let delay = if matches!(result, Ok(false)) {
            Duration::from_secs(60)
        } else {
            backoff
        };
        backoff = (backoff * 2).min(Duration::from_secs(60));
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = sleep(delay) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn global_device_gate_enforces_cross_node_limit() {
        let gate = GlobalDeviceGate::default();
        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        let ip3: IpAddr = "203.0.113.3".parse().unwrap();

        gate.update(HashMap::from([(10, vec![ip1, ip2])]));
        // Already tracked IP is allowed even at limit=2.
        assert!(gate.admit_with_limit(10, ip1, 2).await.is_ok());
        // New 3rd IP is denied when limit=2.
        assert!(gate.admit_with_limit(10, ip3, 2).await.is_err());
        // Unlimited (0) always allowed.
        assert!(gate.admit_with_limit(10, ip3, 0).await.is_ok());
        // Clearing on WS disconnect allows new IP again.
        gate.clear();
        assert!(gate.admit_with_limit(10, ip3, 2).await.is_ok());
    }
}
