use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::{StatusCode, Url, Version, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{sync::mpsc, time::timeout};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use super::{MachineStatus, Xboard, decode};

const HANDSHAKE: &str = "api/v2/server/handshake";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Clone)]
pub enum XboardEvent {
    Ready,
    Nodes,
    Node(u64),
    Devices {
        node_id: Option<u64>,
        users: HashMap<u64, Vec<IpAddr>>,
    },
}

#[derive(Clone)]
pub enum XboardWsOutgoing {
    ReportDevices {
        node_id: Option<u64>,
        devices: BTreeMap<u64, Vec<IpAddr>>,
    },
    NodeStatus {
        node_id: Option<u64>,
        status: MachineStatus,
    },
}

#[derive(Deserialize)]
struct Handshake {
    websocket: WebSocket,
}

#[derive(Deserialize)]
struct WebSocket {
    enabled: bool,
    ws_url: Option<String>,
}

#[derive(Deserialize)]
struct Frame<'a> {
    event: &'a str,
    #[serde(default)]
    data: Value,
}

#[derive(Serialize)]
struct OutgoingFrame<'a, T: Serialize> {
    event: &'a str,
    data: T,
    timestamp: i64,
}

#[derive(Serialize)]
struct MachineDevicePayload<'a> {
    node_id: u64,
    devices: &'a BTreeMap<u64, Vec<IpAddr>>,
}

#[derive(Serialize)]
struct NodeStatusPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<u64>,
    #[serde(flatten)]
    status: MachineStatus,
    kernel_status: bool,
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn extract_u64(data: &Value, key: &str) -> Option<u64> {
    match data.get(key)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

const MAX_SYNC_DEVICE_USERS: usize = 65_536;
const MAX_SYNC_DEVICE_IPS_PER_USER: usize = 256;

fn parse_device_users(data: &Value) -> HashMap<u64, Vec<IpAddr>> {
    let mut result = HashMap::new();
    let Some(users_obj) = data.get("users").and_then(Value::as_object) else {
        return result;
    };
    for (uid_str, ips_val) in users_obj.iter().take(MAX_SYNC_DEVICE_USERS) {
        let Ok(uid) = uid_str.trim().parse::<u64>() else {
            continue;
        };
        let Some(arr) = ips_val.as_array() else {
            continue;
        };
        let ips: Vec<IpAddr> = arr
            .iter()
            .take(MAX_SYNC_DEVICE_IPS_PER_USER)
            .filter_map(Value::as_str)
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .collect();
        result.insert(uid, ips);
    }
    result
}

impl Xboard {
    pub async fn watch(
        &self,
        node_id: Option<u64>,
        mut outgoing: mpsc::Receiver<XboardWsOutgoing>,
        mut notify: impl FnMut(XboardEvent) + Send,
    ) -> Result<bool> {
        let response = self
            .client
            .post(self.base.join(HANDSHAKE)?)
            .header(header::ACCEPT, "application/json")
            .json(&self.auth(node_id))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::OK,
            "Xboard handshake HTTP {}",
            response.status()
        );
        let handshake: Handshake = decode(response).await?;
        let Some(url) = handshake
            .websocket
            .ws_url
            .filter(|_| handshake.websocket.enabled)
        else {
            return Ok(false);
        };
        let url = self.websocket_url(&url)?;
        let key = generate_key();
        let expected = derive_accept_key(key.as_bytes());
        let response = timeout(
            HANDSHAKE_TIMEOUT,
            self.client
                .get(url)
                .version(Version::HTTP_11)
                .query(&self.auth(node_id))
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header("Sec-WebSocket-Key", key)
                .header("Sec-WebSocket-Version", "13")
                .send(),
        )
        .await
        .context("Xboard WebSocket upgrade timed out")?
        .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::SWITCHING_PROTOCOLS,
            "Xboard WebSocket upgrade HTTP {}",
            response.status()
        );
        let headers = response.headers();
        ensure!(
            headers
                .get("Sec-WebSocket-Accept")
                .and_then(|value| value.to_str().ok())
                == Some(&expected)
                && headers
                    .get(header::UPGRADE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
                && headers
                    .get_all(header::CONNECTION)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .flat_map(|value| value.split(','))
                    .any(|value| value.trim().eq_ignore_ascii_case("upgrade")),
            "Xboard returned an invalid WebSocket upgrade"
        );
        let io = timeout(HANDSHAKE_TIMEOUT, response.upgrade())
            .await
            .context("Xboard WebSocket upgrade timed out")?
            .map_err(reqwest::Error::without_url)?;
        let config = WebSocketConfig::default().max_message_size(Some(16 * 1024 * 1024));
        let mut stream = WebSocketStream::from_raw_socket(io, Role::Client, Some(config)).await;
        let mut authorized = false;

        loop {
            let idle = if authorized {
                IDLE_TIMEOUT
            } else {
                HANDSHAKE_TIMEOUT
            };
            tokio::select! {
                outgoing_msg = outgoing.recv(), if authorized => {
                    let Some(msg) = outgoing_msg else { continue; };
                    let text = encode_outgoing(msg)?;
                    timeout(HANDSHAKE_TIMEOUT, stream.send(Message::Text(text.into())))
                        .await
                        .context("Xboard WebSocket send timed out")??;
                }
                next = timeout(idle, stream.next()) => {
                    let Some(message) = next.context("Xboard WebSocket peer timed out")? else {
                        break;
                    };
                    match message.context("read Xboard WebSocket frame")? {
                        Message::Text(text) => {
                            let frame: Frame<'_> = serde_json::from_str(&text)
                                .map_err(|_| anyhow::anyhow!("invalid Xboard WebSocket event"))?;
                            if frame.event == "error" {
                                let msg = frame
                                    .data
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown error");
                                bail!("Xboard WebSocket reported an error: {msg}");
                            }
                            if !authorized {
                                if frame.event == "auth.success" {
                                    if let Some(expected_mid) = self.machine_id() {
                                        ensure!(
                                            extract_u64(&frame.data, "machine_id") == Some(expected_mid),
                                            "Xboard WebSocket did not authenticate this machine"
                                        );
                                    } else if let Some(expected_nid) = node_id
                                        && let Some(got_nid) = extract_u64(&frame.data, "node_id")
                                    {
                                        ensure!(
                                            got_nid == expected_nid,
                                            "Xboard WebSocket authenticated a different node"
                                        );
                                    }
                                    authorized = true;
                                    notify(XboardEvent::Ready);
                                    continue;
                                }
                                // Panel may push an initial sync frame before auth.success (matching Xboard-Node).
                                authorized = true;
                                notify(XboardEvent::Ready);
                            }
                            match frame.event {
                                "ping" => timeout(
                                    HANDSHAKE_TIMEOUT,
                                    stream.send(Message::Text(r#"{"event":"pong"}"#.into())),
                                )
                                .await
                                .context("Xboard WebSocket pong timed out")??,
                                "auth.success" => {}
                                "sync.nodes" => notify(XboardEvent::Nodes),
                                "sync.config" | "sync.users" | "sync.user.delta" => {
                                    let target = extract_u64(&frame.data, "node_id")
                                        .filter(|id| *id > 0)
                                        .or(node_id);
                                    if let Some(id) = target {
                                        notify(XboardEvent::Node(id));
                                    }
                                }
                                "sync.devices" => {
                                    let target = extract_u64(&frame.data, "node_id")
                                        .filter(|id| *id > 0)
                                        .or(node_id);
                                    let users = parse_device_users(&frame.data);
                                    notify(XboardEvent::Devices {
                                        node_id: target,
                                        users,
                                    });
                                }
                                _ => {}
                            }
                        }
                        Message::Ping(_) => timeout(HANDSHAKE_TIMEOUT, stream.flush())
                            .await
                            .context("Xboard WebSocket pong timed out")??,
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }
        ensure!(authorized, "Xboard WebSocket closed before authentication");
        Ok(true)
    }

    fn websocket_url(&self, url: &str) -> Result<Url> {
        let mut url = Url::parse(url).context("invalid Xboard WebSocket URL")?;
        let scheme = match url.scheme() {
            "wss" => "https",
            "ws" if self.base.scheme() == "http" => "http",
            _ => bail!("Xboard WebSocket requires a compatible ws or wss scheme"),
        };
        ensure!(
            url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "invalid Xboard WebSocket host or URL components"
        );
        url.set_scheme(scheme)
            .map_err(|_| anyhow::anyhow!("invalid Xboard WebSocket scheme"))?;
        let query: Vec<_> = url
            .query_pairs()
            .filter(|(name, _)| {
                !matches!(
                    name.as_ref(),
                    "token" | "machine_id" | "node_id" | "node_type"
                )
            })
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        url.set_query(None);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }
}

fn encode_outgoing(msg: XboardWsOutgoing) -> Result<String> {
    let timestamp = unix_timestamp();
    match msg {
        XboardWsOutgoing::ReportDevices {
            node_id: Some(node_id),
            devices,
        } => Ok(serde_json::to_string(&OutgoingFrame {
            event: "report.devices",
            data: MachineDevicePayload {
                node_id,
                devices: &devices,
            },
            timestamp,
        })?),
        XboardWsOutgoing::ReportDevices {
            node_id: None,
            devices,
        } => Ok(serde_json::to_string(&OutgoingFrame {
            event: "report.devices",
            data: devices,
            timestamp,
        })?),
        XboardWsOutgoing::NodeStatus { node_id, status } => {
            Ok(serde_json::to_string(&OutgoingFrame {
                event: "node.status",
                data: NodeStatusPayload {
                    node_id,
                    status,
                    kernel_status: true,
                },
                timestamp,
            })?)
        }
    }
}
