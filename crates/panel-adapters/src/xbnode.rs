mod config;
mod websocket;

pub use websocket::{XboardEvent, XboardWsOutgoing};

use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{GeoData, PanelCertificateFiles};
use reqwest::{Client, Method, Proxy, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Semaphore;

use crate::{
    Node, Panel, PanelFuture, TrafficError, Update, UserList,
    http::{INLINE_DECODE_LIMIT, read_body},
    node::BaseConfig,
    users::UserResponse,
};

const MACHINE_NODES: &str = "api/v2/server/machine/nodes";
const MACHINE_STATUS: &str = "api/v2/server/machine/status";
const V2_CONFIG: &str = "api/v2/server/config";
const V2_USERS: &str = "api/v2/server/user";
const V2_REPORT: &str = "api/v2/server/report";
const V1_CONFIG: &str = "api/v1/server/UniProxy/config";
const V1_USERS: &str = "api/v1/server/UniProxy/user";
const V1_PUSH: &str = "api/v1/server/UniProxy/push";
const V1_ALIVE: &str = "api/v1/server/UniProxy/alive";
const V1_STATUS: &str = "api/v1/server/UniProxy/status";

enum XboardMode {
    Machine { machine_id: u64 },
    Node { node_type: Option<String> },
}

pub struct Xboard {
    base: Url,
    mode: XboardMode,
    token: String,
    certificates: BTreeMap<String, PanelCertificateFiles>,
    mptcp: bool,
    geodata: Option<GeoData>,
    v1_report_fallback: AtomicBool,
    client: Client,
    pulls: Semaphore,
}

pub enum MachineNodes {
    Assigned {
        ids: Vec<u64>,
        pull: Duration,
        push: Duration,
    },
    Revoked,
}

#[derive(Deserialize)]
struct MachineResponse {
    nodes: Vec<MachineNode>,
    base_config: BaseConfig,
}

#[derive(Deserialize)]
struct MachineNode {
    id: u64,
}

#[derive(Clone, Copy, Serialize)]
pub struct MachineStatus {
    pub cpu: f64,
    pub mem: Usage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<NetSpeed>,
}

#[derive(Clone, Copy, Serialize)]
pub struct NetSpeed {
    pub in_speed: f64,
    pub out_speed: f64,
}

#[derive(Clone, Copy, Serialize)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
}

#[derive(Serialize)]
struct Auth<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<u64>,
    token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_type: Option<&'a str>,
}

#[derive(Serialize)]
struct Payload<'a, T> {
    #[serde(flatten)]
    auth: Auth<'a>,
    #[serde(flatten)]
    content: T,
}

#[derive(Serialize)]
struct Traffic<'a> {
    traffic: &'a BTreeMap<u64, [u64; 2]>,
}

#[derive(Serialize)]
struct Online<'a> {
    alive: &'a BTreeMap<u64, Vec<IpAddr>>,
    online: BTreeMap<u64, usize>,
}

#[derive(Serialize)]
struct StatusReport {
    status: MachineStatus,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Acknowledgement {
    Wrapped { data: bool },
    Direct(bool),
}

impl Acknowledgement {
    fn accepted(&self) -> bool {
        match self {
            Self::Wrapped { data } | Self::Direct(data) => *data,
        }
    }
}

impl Xboard {
    pub fn new(
        url: &str,
        machine_id: u64,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
        mptcp: bool,
        geodata: Option<GeoData>,
    ) -> Result<Self> {
        ensure!(machine_id > 0, "Xboard machine ID must be positive");
        Self::build(
            url,
            XboardMode::Machine { machine_id },
            token,
            certificates,
            proxy,
            mptcp,
            geodata,
        )
    }

    pub fn new_node(
        url: &str,
        node_type: Option<String>,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
        mptcp: bool,
        geodata: Option<GeoData>,
    ) -> Result<Self> {
        let node_type = node_type
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        Self::build(
            url,
            XboardMode::Node { node_type },
            token,
            certificates,
            proxy,
            mptcp,
            geodata,
        )
    }

    fn build(
        url: &str,
        mode: XboardMode,
        token: String,
        certificates: BTreeMap<String, PanelCertificateFiles>,
        proxy: Option<Proxy>,
        mptcp: bool,
        geodata: Option<GeoData>,
    ) -> Result<Self> {
        let base =
            Url::parse(&format!("{}/", url.trim_end_matches('/'))).context("invalid Xboard URL")?;
        ensure!(
            matches!(base.scheme(), "https" | "http") && base.host_str().is_some(),
            "Xboard URL requires HTTP or HTTPS and a host"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Xboard URL contains authentication or extra components"
        );
        ensure!(!token.is_empty(), "Xboard token is empty");
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10));
        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            base,
            mode,
            token,
            certificates,
            mptcp,
            geodata,
            v1_report_fallback: AtomicBool::new(false),
            client: builder.build()?,
            pulls: Semaphore::new(16),
        })
    }

    pub fn url(&self) -> &str {
        self.base.as_str()
    }

    pub fn is_machine(&self) -> bool {
        matches!(self.mode, XboardMode::Machine { .. })
    }

    fn machine_id(&self) -> Option<u64> {
        match self.mode {
            XboardMode::Machine { machine_id } => Some(machine_id),
            XboardMode::Node { .. } => None,
        }
    }

    fn auth(&self, node_id: Option<u64>) -> Auth<'_> {
        match &self.mode {
            XboardMode::Machine { machine_id } => Auth {
                machine_id: Some(*machine_id),
                token: &self.token,
                node_id,
                node_type: None,
            },
            XboardMode::Node { node_type } => Auth {
                machine_id: None,
                token: &self.token,
                node_id,
                node_type: node_type.as_deref(),
            },
        }
    }

    fn config_path(&self) -> &'static str {
        if self.is_machine() {
            V2_CONFIG
        } else {
            V1_CONFIG
        }
    }

    fn users_path(&self) -> &'static str {
        if self.is_machine() {
            V2_USERS
        } else {
            V1_USERS
        }
    }

    pub async fn discover(&self) -> Result<MachineNodes> {
        ensure!(self.is_machine(), "discover requires Xboard machine mode");
        let response = self
            .client
            .post(self.base.join(MACHINE_NODES)?)
            .header(header::ACCEPT, "application/json")
            .json(&self.auth(None))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if status == StatusCode::FORBIDDEN {
            #[derive(Deserialize)]
            struct Rejection {
                message: String,
            }
            let rejected = serde_json::from_slice::<Rejection>(&read_body(response).await?);
            if rejected.is_ok_and(|reply| reply.message == "Machine not found or disabled") {
                return Ok(MachineNodes::Revoked);
            }
            anyhow::bail!("Xboard machine discovery HTTP {status}");
        }
        ensure!(
            status == StatusCode::OK,
            "Xboard machine discovery HTTP {status}"
        );
        let value: MachineResponse = decode(response).await.context("Xboard machine node list")?;
        let mut ids = Vec::with_capacity(value.nodes.len());
        let mut seen = HashSet::with_capacity(value.nodes.len());
        for node in value.nodes {
            ensure!(
                node.id > 0 && seen.insert(node.id),
                "Xboard returned an invalid or duplicate node ID"
            );
            ids.push(node.id);
        }
        let interval = |seconds| Duration::from_secs(if seconds == 0 { 60 } else { seconds });
        let pull = interval(value.base_config.pull_interval);
        let push = interval(value.base_config.push_interval);
        let now = tokio::time::Instant::now();
        ensure!(
            now.checked_add(pull).is_some() && now.checked_add(push).is_some(),
            "Xboard machine interval is out of range"
        );
        Ok(MachineNodes::Assigned { ids, pull, push })
    }

    pub async fn machine_status(&self, status: MachineStatus) -> Result<()> {
        self.post(None, MACHINE_STATUS, status)
            .await
            .map_err(report_error)
    }

    pub async fn node_status(&self, node_id: u64, status: MachineStatus) -> Result<()> {
        if !self.is_machine() && self.v1_report_fallback.load(Ordering::Relaxed) {
            return self
                .post_v1_query(node_id, V1_STATUS, &status)
                .await
                .map_err(report_error);
        }
        match self
            .post(Some(node_id), V2_REPORT, StatusReport { status })
            .await
        {
            Ok(()) => Ok(()),
            Err(TrafficError::NotApplied(_)) if !self.is_machine() => {
                self.v1_report_fallback.store(true, Ordering::Relaxed);
                self.post_v1_query(node_id, V1_STATUS, &status)
                    .await
                    .map_err(report_error)
            }
            Err(error) => Err(report_error(error)),
        }
    }

    async fn get<T: DeserializeOwned + Send + 'static>(
        &self,
        node: u64,
        path: &str,
        etag: Option<&str>,
    ) -> Result<Update<T>> {
        let _permit = self
            .pulls
            .acquire()
            .await
            .expect("Xboard semaphore is never closed");
        let mut request = self
            .client
            .get(self.base.join(path)?)
            .header(header::ACCEPT, "application/json")
            .query(&self.auth(Some(node)));
        if path == self.config_path() {
            request = request.query(&[
                ("routing_format", "oxrift-v1"),
                ("dns_format", "oxrift-v1"),
                ("geodata_format", "oxrift-v2"),
            ]);
        }
        if let Some(etag) = etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == StatusCode::NOT_MODIFIED {
            ensure!(etag.is_some(), "unexpected Xboard 304");
            return Ok(Update::Unchanged);
        }
        if path == self.config_path() && response.status() == StatusCode::CONFLICT {
            anyhow::bail!(
                "Xboard rejected the assigned routing policy for node {node} (HTTP 409); check the node's route assignment"
            );
        }
        ensure!(
            response.status() == StatusCode::OK,
            "Xboard returned HTTP {}",
            response.status()
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok(Update::Changed {
            value: decode(response).await?,
            etag,
        })
    }

    async fn post<T: Serialize>(
        &self,
        node: Option<u64>,
        path: &str,
        content: T,
    ) -> Result<(), TrafficError> {
        let url = self
            .base
            .join(path)
            .map_err(|error| TrafficError::NotApplied(error.into()))?;
        let request = self
            .client
            .request(Method::POST, url)
            .header(header::ACCEPT, "application/json")
            .json(&Payload {
                auth: self.auth(node),
                content,
            })
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        self.execute_report(request).await
    }

    /// Legacy v1 UniProxy endpoints pass auth in query parameters and raw data in the JSON body.
    async fn post_v1_query<T: Serialize>(
        &self,
        node: u64,
        path: &str,
        content: &T,
    ) -> Result<(), TrafficError> {
        let url = self
            .base
            .join(path)
            .map_err(|error| TrafficError::NotApplied(error.into()))?;
        let request = self
            .client
            .request(Method::POST, url)
            .header(header::ACCEPT, "application/json")
            .query(&self.auth(Some(node)))
            .json(content)
            .build()
            .map_err(|error| TrafficError::NotApplied(error.without_url().into()))?;
        self.execute_report(request).await
    }

    async fn execute_report(&self, request: reqwest::Request) -> Result<(), TrafficError> {
        let response = self.client.execute(request).await.map_err(|error| {
            let before_send = error.is_connect();
            let error = error.without_url().into();
            if before_send {
                TrafficError::NotApplied(error)
            } else {
                TrafficError::Unconfirmed(error)
            }
        })?;
        let status = response.status();
        if status != StatusCode::OK {
            let error = anyhow::anyhow!("Xboard report HTTP {status}");
            return Err(match status {
                StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::UNPROCESSABLE_ENTITY => TrafficError::NotApplied(error),
                _ => TrafficError::Unconfirmed(error),
            });
        }
        let body = read_body(response)
            .await
            .map_err(TrafficError::Unconfirmed)?;
        if body.is_empty() {
            return Ok(());
        }
        let reply: Acknowledgement = serde_json::from_slice(&body)
            .map_err(|error| TrafficError::Unconfirmed(error.into()))?;
        if !reply.accepted() {
            return Err(TrafficError::Unconfirmed(anyhow::anyhow!(
                "Xboard did not acknowledge the report"
            )));
        }
        Ok(())
    }
}

impl Panel for Xboard {
    fn node<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<Node>> {
        Box::pin(async move {
            match self
                .get::<config::NodeResponse>(id, self.config_path(), etag)
                .await?
            {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => {
                    let certificate = self.certificates.get(&id.to_string());
                    Ok(Update::Changed {
                        value: value
                            .decode(certificate, self.mptcp, self.geodata.as_ref())
                            .await?,
                        etag,
                    })
                }
            }
        })
    }

    fn users<'a>(&'a self, id: u64, etag: Option<&'a str>) -> PanelFuture<'a, Update<UserList>> {
        Box::pin(async move {
            match self
                .get::<UserResponse>(id, self.users_path(), etag)
                .await?
            {
                Update::Unchanged => Ok(Update::Unchanged),
                Update::Changed { value, etag } => Ok(Update::Changed {
                    value: value.decode()?,
                    etag,
                }),
            }
        })
    }

    fn traffic<'a>(
        &'a self,
        id: u64,
        traffic: &'a BTreeMap<u64, [u64; 2]>,
    ) -> PanelFuture<'a, (), TrafficError> {
        Box::pin(async move {
            if !self.is_machine() && self.v1_report_fallback.load(Ordering::Relaxed) {
                return self.post_v1_query(id, V1_PUSH, traffic).await;
            }
            match self.post(Some(id), V2_REPORT, Traffic { traffic }).await {
                Ok(()) => Ok(()),
                Err(TrafficError::NotApplied(_)) if !self.is_machine() => {
                    self.v1_report_fallback.store(true, Ordering::Relaxed);
                    self.post_v1_query(id, V1_PUSH, traffic).await
                }
                Err(error) => Err(error),
            }
        })
    }

    fn online<'a>(&'a self, id: u64, alive: &'a BTreeMap<u64, Vec<IpAddr>>) -> PanelFuture<'a, ()> {
        Box::pin(async move {
            if !self.is_machine() && self.v1_report_fallback.load(Ordering::Relaxed) {
                return self
                    .post_v1_query(id, V1_ALIVE, alive)
                    .await
                    .map_err(report_error);
            }
            let online = alive.iter().map(|(&id, ips)| (id, ips.len())).collect();
            match self
                .post(Some(id), V2_REPORT, Online { alive, online })
                .await
            {
                Ok(()) => Ok(()),
                Err(TrafficError::NotApplied(_)) if !self.is_machine() => {
                    self.v1_report_fallback.store(true, Ordering::Relaxed);
                    self.post_v1_query(id, V1_ALIVE, alive)
                        .await
                        .map_err(report_error)
                }
                Err(error) => Err(report_error(error)),
            }
        })
    }
}

fn report_error(error: TrafficError) -> anyhow::Error {
    match error {
        TrafficError::NotApplied(error) | TrafficError::Unconfirmed(error) => error,
    }
}

async fn decode<T: DeserializeOwned + Send + 'static>(response: reqwest::Response) -> Result<T> {
    let body = read_body(response).await?;
    let large = body.len() > INLINE_DECODE_LIMIT;
    let parse = move || {
        serde_json::from_slice::<T>(&body).map_err(|error| {
            anyhow::anyhow!(
                "invalid Xboard response JSON at line {}, column {}",
                error.line(),
                error.column()
            )
        })
    };
    if large {
        tokio::task::spawn_blocking(parse).await?
    } else {
        parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn start_mock_panel(
        handler: impl Fn(String) -> (u16, &'static str) + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (status, body) = handler(req);
                    let status_text = if status == 200 { "OK" } else { "Not Found" };
                    let response = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn node_mode_fetches_v1_config_and_falls_back_for_reports() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = seen.clone();
        let url = start_mock_panel(move |req| {
            let line = req.lines().next().unwrap_or("").to_owned();
            seen_clone.lock().unwrap().push(line.clone());
            if line.starts_with("GET /api/v1/server/UniProxy/config?") {
                assert!(line.contains("routing_format=oxrift-v1"));
                assert!(line.contains("dns_format=oxrift-v1"));
                assert!(line.contains("geodata_format=oxrift-v2"));
                (
                    200,
                    r#"{"protocol":"vless","server_port":443,"tls":0,"oxrift_routing":{"schema_version":1,"outbounds":{"direct":{"protocol":"direct"},"block":{"protocol":"reject"}},"routing":{"rules":[{"match":{"domain_wildcards":["*.ads.test"]},"outbound":"block"}],"default_outbound":"direct"}},"base_config":{"pull_interval":60,"push_interval":60}}"#,
                )
            } else if line.starts_with("GET /api/v1/server/UniProxy/user?") {
                (
                    200,
                    r#"{"users":[{"id":1,"uuid":"4b39503a-89ba-4e56-912b-99a97345983a","speed_limit":100,"device_limit":2}]}"#,
                )
            } else if line.starts_with("POST /api/v2/server/report") {
                (404, r#"{"message":"not found"}"#)
            } else if line.starts_with("POST /api/v1/server/UniProxy/push?")
                || line.starts_with("POST /api/v1/server/UniProxy/alive?")
                || line.starts_with("POST /api/v1/server/UniProxy/status?")
            {
                (200, r#"{"data":true}"#)
            } else {
                (404, "{}")
            }
        })
        .await;

        let panel = Xboard::new_node(
            &url,
            Some("vless".into()),
            "secret-token".into(),
            BTreeMap::new(),
            None,
            true,
            None,
        )
        .unwrap();

        let Update::Changed { value: node, .. } = panel.node(5, None).await.unwrap() else {
            panic!("expected node config");
        };
        assert!(node.mptcp);
        assert!(node.routing.is_some());

        let Update::Changed { value: users, .. } = panel.users(5, None).await.unwrap() else {
            panic!("expected user list");
        };
        assert_eq!(users.specs.len(), 1);

        let traffic = BTreeMap::from([(1u64, [100u64, 200u64])]);
        panel
            .traffic(5, &traffic)
            .await
            .map_err(report_error)
            .unwrap();

        let alive = BTreeMap::from([(1u64, vec!["203.0.113.10".parse().unwrap()])]);
        panel.online(5, &alive).await.unwrap();

        panel
            .node_status(
                5,
                MachineStatus {
                    cpu: 12.5,
                    mem: Usage {
                        total: 1000,
                        used: 500,
                    },
                    swap: None,
                    disk: None,
                    net: Some(NetSpeed {
                        in_speed: 1024.0,
                        out_speed: 2048.0,
                    }),
                },
            )
            .await
            .unwrap();

        let calls = seen.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|c| c.contains("/api/v1/server/UniProxy/config")
                    && c.contains("node_type=vless"))
        );
        assert!(calls.iter().any(|c| c.contains("/api/v2/server/report")));
        assert!(
            calls
                .iter()
                .any(|c| c.contains("/api/v1/server/UniProxy/push"))
        );
        assert!(
            calls
                .iter()
                .any(|c| c.contains("/api/v1/server/UniProxy/alive"))
        );
        assert!(
            calls
                .iter()
                .any(|c| c.contains("/api/v1/server/UniProxy/status"))
        );
    }
}
