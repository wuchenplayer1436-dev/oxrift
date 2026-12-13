use anyhow::{Context, Result, bail, ensure};
use proxy_config::{
    GeoData, MultiplexInbound, MultiplexProtocol, PanelCertificateFiles,
    vless_encryption::EncryptionProfile,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Node, NodeSecurity, PemIdentity, RoutingPolicy, TlsIdentity,
    node::{BaseConfig, NodeOptions, NodeSettings, de_opt_u8_weak},
};

#[derive(Deserialize)]
pub(super) struct NodeResponse {
    #[serde(flatten)]
    settings: NodeSettings,
    #[serde(default, deserialize_with = "de_opt_u8_weak")]
    version: Option<u8>,
    transport: Option<String>,
    decryption: Option<String>,
    plugin: Option<String>,
    host: Option<String>,
    server_name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_object")]
    cert_config: Option<Certificate>,
    #[serde(default)]
    auto_tls: bool,
    domain: Option<String>,
    #[serde(default, deserialize_with = "de_opt_object")]
    multiplex: Option<Multiplex>,
    #[serde(default)]
    accept_proxy_protocol: bool,
    #[serde(default, deserialize_with = "de_opt_vec")]
    routes: Vec<Value>,
    #[serde(default, deserialize_with = "crate::oxrift_routing::deserialize")]
    oxrift_routing: Option<RoutingPolicy>,
    #[serde(default)]
    base_config: Option<BaseConfig>,
}

#[derive(Deserialize)]
struct Certificate {
    cert_mode: Option<String>,
    mode: Option<String>,
    domain: Option<String>,
    dns_provider: Option<String>,
    #[serde(default)]
    dns_env: Value,
    email: Option<String>,
    cert_content: Option<String>,
    key_content: Option<String>,
}

impl Certificate {
    fn mode(&self) -> &str {
        self.cert_mode
            .as_deref()
            .or(self.mode.as_deref())
            .unwrap_or("none")
    }
}

#[derive(Deserialize)]
struct Multiplex {
    #[serde(default)]
    enabled: bool,
    protocol: Option<String>,
    #[serde(default)]
    padding: bool,
    max_streams: Option<usize>,
    #[serde(default, deserialize_with = "de_opt_object")]
    brutal: Option<Brutal>,
}

#[derive(Deserialize)]
struct Brutal {
    #[serde(default)]
    enabled: bool,
}

fn de_opt_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None | Some(Value::Null) => Ok(None),
        // PHP encodes empty associative arrays as [] instead of {}.
        Some(Value::Array(arr)) if arr.is_empty() => Ok(None),
        Some(other) => serde_json::from_value(other)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn de_opt_vec<'de, D>(deserializer: D) -> Result<Vec<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items),
        _ => Err(serde::de::Error::custom("expected array or null")),
    }
}

fn extract_mptcp(obj: &serde_json::Map<String, Value>) -> bool {
    for key in ["mptcp", "tcp_multi_path", "tcpMptcp"] {
        if let Some(value) = obj.get(key) {
            match value {
                Value::Bool(flag) => return *flag,
                Value::Number(n) => return n.as_u64() == Some(1),
                Value::String(s) => {
                    return matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1");
                }
                _ => {}
            }
        }
    }
    false
}

/// Recursively removes empty arrays inside JSON objects (PHP encodes empty objects as `[]`).
fn sanitize_php_empty_arrays(value: &mut Value) {
    if let Value::Object(map) = value {
        map.retain(|_, v| !matches!(v, Value::Array(arr) if arr.is_empty()));
        for v in map.values_mut() {
            sanitize_php_empty_arrays(v);
        }
    }
}

impl NodeResponse {
    pub(super) async fn decode(
        mut self,
        local: Option<&PanelCertificateFiles>,
        default_mptcp: bool,
        geodata: Option<&GeoData>,
    ) -> Result<Node> {
        // Normalize PHP empty arrays [] -> {} for object-typed settings fields.
        if matches!(&self.settings.network_settings, Value::Array(arr) if arr.is_empty()) {
            self.settings.network_settings = Value::Object(Default::default());
        }
        if matches!(&self.settings.tls_settings, Value::Array(arr) if arr.is_empty()) {
            self.settings.tls_settings = Value::Object(Default::default());
        }
        if let Some(extra) = self
            .settings
            .network_settings
            .as_object_mut()
            .and_then(|map| map.get_mut("extra"))
        {
            if matches!(extra, Value::Array(arr) if arr.is_empty()) {
                *extra = Value::Null;
            } else {
                sanitize_php_empty_arrays(extra);
            }
        }

        let accept_proxy_protocol = self.accept_proxy_protocol
            || self
                .settings
                .network_settings
                .get("acceptProxyProtocol")
                .and_then(Value::as_bool)
                == Some(true)
            || self
                .settings
                .network_settings
                .get("accept_proxy_protocol")
                .and_then(Value::as_bool)
                == Some(true);

        let mptcp = default_mptcp
            || self
                .settings
                .network_settings
                .as_object()
                .is_some_and(extract_mptcp);

        ensure!(
            self.plugin
                .as_deref()
                .is_none_or(|name| matches!(name, "" | "none")),
            "Xboard Shadowsocks plugins are not supported"
        );
        match self.settings.protocol.as_str() {
            "hysteria" | "hysteria2" => {
                ensure!(
                    self.version == Some(2)
                        || self.settings.protocol == "hysteria2" && self.version.is_none(),
                    "Xboard Hysteria requires version 2"
                );
                self.settings.protocol = "hysteria2".into();
                self.settings.tls = Some(1);
            }
            "tuic" => {
                ensure!(
                    self.version.is_none_or(|v| v == 5),
                    "Xboard TUIC requires version 5"
                );
                self.settings.tls = Some(1);
            }
            "anytls" | "naive" => self.settings.tls = Some(1),
            "trojan"
                if self.settings.tls.unwrap_or(0) == 0
                    && (local.is_some()
                        || self.auto_tls
                        || self
                            .cert_config
                            .as_ref()
                            .is_some_and(|config| config.mode() != "none")) =>
            {
                self.settings.tls = Some(1);
            }
            "mieru" => {
                self.settings.network = self
                    .transport
                    .take()
                    .map(|network| network.to_ascii_lowercase());
            }
            _ => {}
        }
        ensure!(
            self.settings
                .tls_settings
                .pointer("/ech/enabled")
                .and_then(Value::as_bool)
                != Some(true),
            "Xboard ECH is not supported"
        );
        ensure!(
            !matches!(self.settings.network.as_deref(), Some("tcp" | "raw"))
                || self
                    .settings
                    .network_settings
                    .pointer("/header/type")
                    .and_then(Value::as_str)
                    .is_none_or(|header| matches!(header, "" | "none")),
            "Xboard TCP header obfuscation is not supported"
        );
        if self.settings.network.as_deref() == Some("splithttp") {
            self.settings.network = Some("xhttp".into());
        }
        if matches!(self.settings.protocol.as_str(), "vless" | "trojan")
            && self.settings.tls == Some(2)
        {
            self.normalize_reality()?;
        }
        let security = if self.settings.tls == Some(1) {
            Some(NodeSecurity::Tls(self.certificate(local).await?))
        } else {
            None
        };
        let decryption = match self.decryption.as_deref() {
            None | Some("" | "none") => None,
            Some(profile) if self.settings.protocol == "vless" => {
                EncryptionProfile::inbound(profile).context("invalid Xboard VLESS decryption")?
            }
            Some(_) => bail!("Xboard decryption requires VLESS"),
        };
        let multiplex = self
            .multiplex
            .filter(|settings| settings.enabled)
            .map(Multiplex::decode)
            .transpose()?;
        ensure!(
            self.routes.is_empty(),
            "Xboard returned legacy routes; assign an Oxrift routing policy"
        );
        let mut routing = self.oxrift_routing;
        if let (Some(policy), Some(override_geo)) = (&mut routing, geodata)
            && policy.geodata.is_none()
        {
            policy.geodata = Some(override_geo.clone());
        }
        let mut base = self.base_config.unwrap_or(BaseConfig {
            pull_interval: 60,
            push_interval: 60,
            node_report_min_traffic: 0,
        });
        if base.pull_interval == 0 {
            base.pull_interval = 60;
        }
        if base.push_interval == 0 {
            base.push_interval = 60;
        }
        self.settings.decode(NodeOptions {
            base,
            decryption,
            multiplex,
            mptcp,
            accept_proxy_protocol,
            routing,
            tuic: None,
            security,
        })
    }

    fn normalize_reality(&mut self) -> Result<()> {
        let settings = self
            .settings
            .tls_settings
            .as_object_mut()
            .context("Xboard REALITY tls_settings must be an object")?;
        for (singular, plural) in [("short_id", "short_ids"), ("server_name", "server_names")] {
            if !settings.contains_key(plural)
                && let Some(values @ Value::Array(_)) = settings.get(singular)
            {
                settings.insert(plural.into(), values.clone());
            }
        }
        let missing_target = ["dest", "target"].iter().all(|name| {
            settings
                .get(*name)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        });
        if missing_target {
            let name = settings
                .get("server_name")
                .and_then(Value::as_str)
                .or_else(|| {
                    settings
                        .get("server_names")
                        .and_then(Value::as_array)?
                        .first()?
                        .as_str()
                })
                .filter(|name| !name.is_empty())
                .context("Xboard REALITY requires dest or server_name")?;
            settings.insert("target".into(), Value::String(name.to_owned()));
        }
        Ok(())
    }

    fn candidate_domain<'a>(&'a self, cert_domain: Option<&'a str>) -> Option<&'a str> {
        [
            cert_domain,
            self.domain.as_deref(),
            self.server_name.as_deref(),
            self.settings
                .tls_settings
                .get("server_name")
                .and_then(Value::as_str),
            self.host.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|name| !name.is_empty())
    }

    async fn certificate(&self, local: Option<&PanelCertificateFiles>) -> Result<TlsIdentity> {
        if let Some(files) = local {
            let certificate = tokio::fs::read_to_string(&files.certificate_file)
                .await
                .with_context(|| format!("read {}", files.certificate_file.display()))?;
            let private_key = tokio::fs::read_to_string(&files.private_key_file)
                .await
                .with_context(|| format!("read {}", files.private_key_file.display()))?;
            return Ok(TlsIdentity::Pem(PemIdentity {
                certificate,
                private_key,
            }));
        }
        let Some(config) = self.cert_config.as_ref() else {
            if self.auto_tls {
                let server_names = self
                    .candidate_domain(None)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                return Ok(TlsIdentity::SelfSigned { server_names });
            }
            bail!("Xboard TLS requires cert_config or a local tls_certificates entry");
        };
        match config.mode() {
            "content" => {
                let certificate = config
                    .cert_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.cert_content")?
                    .clone();
                let private_key = config
                    .key_content
                    .as_ref()
                    .filter(|pem| !pem.is_empty())
                    .context("missing Xboard cert_config.key_content")?
                    .clone();
                Ok(TlsIdentity::Pem(PemIdentity {
                    certificate,
                    private_key,
                }))
            }
            "file" => {
                // Never read arbitrary host filesystem paths supplied by a remote panel response.
                bail!(
                    "Xboard TLS cert_mode file requires a local tls_certificates entry in oxrift.yaml"
                )
            }
            "self" => {
                let server_name = self.candidate_domain(config.domain.as_deref());
                Ok(TlsIdentity::SelfSigned {
                    server_names: server_name.into_iter().map(str::to_owned).collect(),
                })
            }
            mode @ ("http" | "dns") => {
                let domain = self.candidate_domain(config.domain.as_deref());
                crate::acme::panel_request(
                    mode,
                    domain,
                    config.dns_provider.as_deref(),
                    &config.dns_env,
                    config.email.as_deref(),
                )
            }
            "none" => {
                if self.auto_tls {
                    let server_name = self.candidate_domain(config.domain.as_deref());
                    return Ok(TlsIdentity::SelfSigned {
                        server_names: server_name.into_iter().map(str::to_owned).collect(),
                    });
                }
                bail!("Xboard TLS cert mode none requires a local tls_certificates entry")
            }
            other => bail!("unsupported Xboard cert_config.cert_mode {other:?}"),
        }
    }
}

impl Multiplex {
    fn decode(self) -> Result<MultiplexInbound> {
        ensure!(
            !self.brutal.is_some_and(|settings| settings.enabled),
            "Xboard multiplex Brutal is not supported"
        );
        let protocols = match self.protocol.as_deref() {
            None | Some("") => None,
            Some("h2mux") => Some(vec![MultiplexProtocol::H2mux]),
            Some("smux") => Some(vec![MultiplexProtocol::Smux]),
            Some("yamux") => Some(vec![MultiplexProtocol::Yamux]),
            _ => bail!("unsupported Xboard multiplex protocol"),
        };
        Ok(MultiplexInbound {
            enabled: true,
            protocols,
            max_streams_per_connection: self.max_streams.filter(|&n| n > 0),
            require_padding: self.padding,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeProtocol;
    use serde_json::json;

    #[tokio::test]
    async fn decodes_xboard_php_weak_types_routing_mptcp_and_proxy_protocol() {
        let payload = json!({
            "protocol": "vless",
            "server_port": "8443",
            "network": "ws",
            "networkSettings": {
                "path": "/ws",
                "headers": { "Host": "ws.example.com" },
                "acceptProxyProtocol": true,
                "tcp_multi_path": true
            },
            "tls": "1",
            "tls_settings": {
                "server_name": "ws.example.com",
                "alpn": ["http/1.1"]
            },
            "cert_config": {
                "mode": "self",
                "domain": "ws.example.com"
            },
            "oxrift_routing": {
                "schema_version": 1,
                "outbounds": {
                    "direct": { "protocol": "direct" },
                    "block": { "protocol": "reject" }
                },
                "routing": {
                    "rules": [
                        {
                            "match": {
                                "domain_wildcards": ["*.blocked.example"]
                            },
                            "outbound": "block"
                        }
                    ],
                    "default_outbound": "direct"
                },
                "dns": {
                    "default_nameserver": "public",
                    "nameserver": {
                        "public": "udp://8.8.8.8:53"
                    }
                }
            },
            "base_config": {
                "pull_interval": "60",
                "push_interval": "60"
            }
        });
        let resp: NodeResponse = serde_json::from_value(payload).unwrap();
        let node = resp.decode(None, false, None).await.unwrap();
        assert_eq!(node.listen.port(), 8443);
        assert!(node.accept_proxy_protocol);
        assert!(node.mptcp);
        assert_eq!(node.tls_alpn, vec!["http/1.1"]);
        let policy = node.routing.as_ref().expect("oxrift_routing parsed");
        assert_eq!(policy.routing.rules.len(), 1);
        assert_eq!(policy.routing.default_outbound, "direct");
        assert!(policy.dns.is_some());
        assert!(matches!(node.protocol, NodeProtocol::Vless { .. }));
    }

    #[tokio::test]
    async fn rejects_legacy_routes_without_oxrift_routing_policy() {
        let payload = json!({
            "protocol": "vless",
            "server_port": 8443,
            "routes": [
                { "id": 1, "match": ["*.blocked.example"], "action": "block" }
            ],
            "base_config": { "pull_interval": 60, "push_interval": 60 }
        });
        let resp: NodeResponse = serde_json::from_value(payload).unwrap();
        let err = resp.decode(None, false, None).await.err().unwrap();
        assert!(err.to_string().contains("Oxrift routing policy"));
    }

    #[test]
    fn rejects_invalid_or_local_resource_oxrift_routing() {
        // Unsupported schema_version
        let bad_ver = json!({
            "protocol": "vless",
            "server_port": 8443,
            "oxrift_routing": {
                "schema_version": 2,
                "outbounds": { "direct": { "protocol": "direct" } },
                "routing": { "default_outbound": "direct" }
            }
        });
        assert!(serde_json::from_value::<NodeResponse>(bad_ver).is_err());

        // Local certificate_file in remote outbound must be rejected
        let local_cert = json!({
            "protocol": "vless",
            "server_port": 8443,
            "oxrift_routing": {
                "schema_version": 1,
                "outbounds": {
                    "direct": { "protocol": "direct" },
                    "upstream": {
                        "protocol": "trojan",
                        "server": "example.com",
                        "port": 443,
                        "password": "secret",
                        "security": {
                            "type": "tls",
                            "ca_file": "/etc/ssl/custom.pem"
                        }
                    }
                },
                "routing": { "default_outbound": "direct" }
            }
        });
        assert!(serde_json::from_value::<NodeResponse>(local_cert).is_err());

        // Local geodata file must be rejected
        let local_geo = json!({
            "protocol": "vless",
            "server_port": 8443,
            "oxrift_routing": {
                "schema_version": 1,
                "outbounds": { "direct": { "protocol": "direct" } },
                "routing": { "default_outbound": "direct" },
                "geodata": {
                    "geosite": { "file": "/etc/passwd" }
                }
            }
        });
        assert!(serde_json::from_value::<NodeResponse>(local_geo).is_err());
    }

    #[tokio::test]
    async fn decodes_hysteria2_with_hyphenated_obfs_password() {
        let payload = json!({
            "protocol": "hysteria",
            "version": "2",
            "server_port": 443,
            "up_mbps": "100",
            "down_mbps": "200",
            "obfs": "salamander",
            "obfs-password": "secret-password",
            "cert_config": { "cert_mode": "self", "domain": "hy2.example.com" },
            "base_config": { "pull_interval": 60, "push_interval": 60 }
        });
        let resp: NodeResponse = serde_json::from_value(payload).unwrap();
        let node = resp.decode(None, false, None).await.unwrap();
        match node.protocol {
            NodeProtocol::Hysteria2 { obfs, .. } => {
                assert_eq!(obfs.as_deref(), Some("secret-password"));
            }
            _ => panic!("expected hysteria2"),
        }
    }

    #[tokio::test]
    async fn decodes_socks_http_naive_protocols() {
        for (proto, needs_tls) in [("socks", false), ("http", false), ("naive", true)] {
            let mut payload = json!({
                "protocol": proto,
                "server_port": 1080,
                "networkSettings": [],
                "tls_settings": [],
                "base_config": { "pull_interval": 60, "push_interval": 60 }
            });
            if needs_tls {
                payload["cert_config"] =
                    json!({ "cert_mode": "self", "domain": "naive.example.com" });
            }
            let resp: NodeResponse = serde_json::from_value(payload).unwrap();
            let node = resp.decode(None, false, None).await.unwrap();
            match proto {
                "socks" => assert!(matches!(node.protocol, NodeProtocol::Socks5)),
                "http" => assert!(matches!(node.protocol, NodeProtocol::Http)),
                "naive" => assert!(matches!(node.protocol, NodeProtocol::Naive)),
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn rejects_remote_cert_file_without_local_tls_certificates() {
        let payload = json!({
            "protocol": "vless",
            "server_port": 443,
            "tls": 1,
            "cert_config": {
                "cert_mode": "file",
                "cert_file": "/etc/passwd",
                "key_file": "/etc/shadow"
            },
            "base_config": { "pull_interval": 60, "push_interval": 60 }
        });
        let resp: NodeResponse = serde_json::from_value(payload).unwrap();
        let err = resp.decode(None, false, None).await.err().unwrap();
        assert!(err.to_string().contains("local tls_certificates"));
    }
}
