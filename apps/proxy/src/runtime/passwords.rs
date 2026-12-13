use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{LocalUser, Protocol};
use proxy_core::users::{UserSpec, Users, synthetic_uid};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) struct Named {
    accounts: HashMap<String, Account>,
}

struct Account {
    uuid: Uuid,
    password: [u8; 32],
}

impl Named {
    pub(super) fn new(
        group: &BTreeMap<String, LocalUser>,
        protocol: Protocol,
        users: &Users,
        base: &Path,
    ) -> Result<Self> {
        ensure!(!group.is_empty(), "user_set is empty");
        let mut accounts = HashMap::with_capacity(group.len());
        let mut specs = Vec::with_capacity(group.len());
        for (index, (name, user)) in group.iter().enumerate() {
            let password = user
                .password
                .as_ref()
                .with_context(|| format!("missing password for {name}"))?
                .read(base)?;
            ensure!(!name.is_empty(), "empty proxy username");
            ensure!(!password.is_empty(), "empty password for {name}");
            if protocol == Protocol::Http {
                ensure!(
                    !name.contains(':')
                        && !name.chars().any(char::is_control)
                        && !password.chars().any(char::is_control),
                    "invalid HTTP proxy credentials for {name}"
                );
            } else {
                ensure!(
                    name.len() <= 255 && password.len() <= 255,
                    "SOCKS5 username and password must fit in 255 bytes for {name}"
                );
            }
            let spec = user_spec(index, user)?;
            accounts.insert(
                name.clone(),
                Account {
                    uuid: spec.uuid,
                    password: Sha256::digest(password.as_bytes()).into(),
                },
            );
            specs.push(spec);
        }
        users.replace(specs)?;
        Ok(Self { accounts })
    }

    pub(super) fn managed(users: &Users) -> Self {
        let specs = users.active_specs();
        let mut accounts = HashMap::with_capacity(specs.len());
        for user in specs {
            let uuid_str = user.uuid.hyphenated().to_string();
            let password = Sha256::digest(uuid_str.as_bytes()).into();
            accounts.insert(
                uuid_str,
                Account {
                    uuid: user.uuid,
                    password,
                },
            );
        }
        Self { accounts }
    }

    pub(super) fn authenticate(&self, name: &[u8], password: &[u8]) -> Option<Uuid> {
        let account = self.accounts.get(std::str::from_utf8(name).ok()?)?;
        aws_lc_rs::constant_time::verify_slices_are_equal(
            &account.password,
            &Sha256::digest(password),
        )
        .ok()?;
        Some(account.uuid)
    }
}

pub(super) fn local<const N: usize>(
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
    hash: impl Fn(&str) -> [u8; N],
) -> Result<HashMap<[u8; N], Uuid>> {
    ensure!(!group.is_empty(), "user_set is empty");
    let mut passwords = HashMap::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (name, user)) in group.iter().enumerate() {
        let password = user
            .password
            .as_ref()
            .with_context(|| format!("missing password for {name}"))?
            .read(base)?;
        ensure!(!password.is_empty(), "empty password for {name}");
        let spec = user_spec(index, user)?;
        ensure!(
            passwords.insert(hash(&password), spec.uuid).is_none(),
            "duplicate password in user_set"
        );
        specs.push(spec);
    }
    users.replace(specs)?;
    Ok(passwords)
}

fn user_spec(index: usize, user: &LocalUser) -> Result<UserSpec> {
    let uid = index as u64 + 1;
    Ok(UserSpec {
        uid,
        uuid: synthetic_uid(uid),
        flow: None,
        speed_limit: user
            .speed_limit
            .as_deref()
            .map_or(Ok(0), super::parse_speed)?,
        device_limit: user.device_limit.unwrap_or(0),
    })
}

pub(super) fn managed<const N: usize>(
    users: &Users,
    hash: impl Fn(&str) -> [u8; N],
) -> HashMap<[u8; N], Uuid> {
    users
        .active_specs()
        .into_iter()
        .map(|user| {
            let mut buffer = [0; 36];
            let password = user.uuid.hyphenated().encode_lower(&mut buffer);
            (hash(password), user.uuid)
        })
        .collect()
}
