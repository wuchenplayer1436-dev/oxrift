use std::{collections::BTreeMap, path::Path, sync::Arc};

use anyhow::{Context, Result};
use proxy_config::{LocalUser, NaiveInbound, Security};
use proxy_core::{
    protocol::naive::{Forward, Server},
    users::{UserSpec, Users, synthetic_uid},
};
use tokio_util::sync::CancellationToken;

use super::{
    connections::{NodeState, Shared},
    parse_speed,
};

pub(super) fn local(
    config: Option<NaiveInbound>,
    security: &Security,
    group: &BTreeMap<String, LocalUser>,
    users: &Users,
    base: &Path,
    live: Option<&Arc<proxy_core::security::LiveCertificate>>,
) -> Result<Arc<Server>> {
    let mut credentials = Vec::with_capacity(group.len());
    let mut specs = Vec::with_capacity(group.len());
    for (index, (username, user)) in group.iter().enumerate() {
        let uid = index as u64 + 1;
        let uuid = synthetic_uid(uid);
        let password = user
            .password
            .as_ref()
            .context("Naive user password is required")?
            .read(base)?;
        specs.push(UserSpec {
            uid,
            uuid,
            flow: None,
            speed_limit: user.speed_limit.as_deref().map_or(Ok(0), parse_speed)?,
            device_limit: user.device_limit.unwrap_or(0),
        });
        credentials.push((username.clone(), password, uuid));
    }
    let homepage = config.and_then(|config| config.homepage);
    let server = Server::new(credentials, homepage.as_deref(), security, base, live)?;
    users.replace(specs)?;
    Ok(Arc::new(server))
}

pub(super) fn managed(
    users: &Users,
    pem: Option<(&[u8], &[u8])>,
    live: Option<&Arc<proxy_core::security::LiveCertificate>>,
    alpn: &[String],
) -> Result<Arc<Server>> {
    let credentials = users.active_specs().into_iter().map(|user| {
        let password = user.uuid.hyphenated().to_string();
        (user.uid.to_string(), password, user.uuid)
    });
    let server = Server::managed(credentials, pem, live, alpn)?;
    Ok(Arc::new(server))
}

pub(super) fn forward(node: &NodeState, shared: &Shared, stop: CancellationToken) -> Forward {
    Forward {
        inbound: node.name.clone(),
        udp_over_tcp: node.udp_over_tcp,
        router: node.router.clone(),
        users: node.users.clone(),
        permits: shared.permits.clone(),
        budget: shared.budget.clone(),
        handshake: shared.handshake,
        connect: shared.connect,
        idle: shared.idle,
        stop,
    }
}
