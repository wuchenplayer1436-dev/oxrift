# Oxrift (Xboard 增强分支)

本仓库基于上游 [hajidishu/oxrift](https://github.com/hajidishu/oxrift)（`v0.0.4`）增强，重点补全 Xboard 节点/机器模式能力、官方 `oxrift-v1` 原生路由下发、MPTCP、PROXY Protocol 与安全加固。

## 本分支功能更新与代码改动

### 1. Xboard 面板能力补全（对齐 Xboard-Node）
- **双模式支持**：除原有机器模式（`mode: machine`）外，新增 **Xboard 节点模式（`mode: node`）**，支持 `node_id` / `node_ids`、`node_type`、UniProxy v1 配置/用户拉取，以及上报接口 `v2/server/report` → `v1/UniProxy/push|alive|status` 自动回退（`crates/panel-adapters/src/xbnode.rs`、`apps/proxy/src/runtime/managed/xbnode.rs`）。
- **原生 `oxrift-v1` 路由协议支持**：与 `v2node` 共用严格原生路由解析模块 `crates/panel-adapters/src/oxrift_routing.rs`，Xboard 拉取配置时携带 `routing_format=oxrift-v1`、`dns_format=oxrift-v1`、`geodata_format=oxrift-v2`，完整支持 `oxrift_routing`（`schema_version: 1`，含 `outbounds` / `routing` / `dns` / `geodata`，遵循 [路由文档](docs/routing.md)），支持 HTTP `409` 策略冲突报错，并在策略应用成功时输出 `INFO` 日志。
- **附带 Xboard 零侵入路由插件**：见 [`contrib/xboard-plugin/OxriftRouting/`](contrib/xboard-plugin/OxriftRouting/README.md)（v1.1.0），安装到 Xboard `plugins/` 后自动将原生「路由管理」规则实时编译为 `oxrift_routing` 下发。
- **WebSocket 双向同步与跨节点全局设备限制**：扩展 `crates/panel-adapters/src/xbnode/websocket.rs` 与 `apps/proxy/src/runtime/managed/xbnode.rs`，支持 `sync.nodes`、`sync.config`、`sync.users`、`sync.user.delta`、`sync.devices`（限制上限防内存滥用），以及 `report.devices` 与 `node.status` 上报，实现跨节点全局 `device_limit` 闸门。
- **托管协议与字段兼容**：新增托管 `socks`、`http`、`naive` 协议支持；兼容 PHP 弱类型（字符串端口/数字、空数组 `[]`）、Hysteria2 `obfs-password`、`tls_alpn`、WS/H2 `host` 请求头、旧版 `auto_tls`/`domain` 回退；补充 Linux `/proc/net/dev` 实时网卡速率上报（`net.in_speed` / `net.out_speed`）。

### 2. MPTCP 支持（RFC 8684）
- 在 `crates/proxy-core/src/network/outbound.rs`、`crates/proxy-core/src/routing.rs` 与 `apps/proxy/src/runtime/listeners.rs` 中实现 Linux `IPPROTO_MPTCP (262)` 入站监听与出站拨号；内核不支持或非 Linux 平台自动优雅回退普通 TCP。
- 支持全局 `relay.mptcp`、本地入站/出站 `mptcp`、以及 Xboard 面板级/节点级 `mptcp` / `tcp_multi_path` / `tcpMptcp` 配置。

### 3. HAProxy PROXY Protocol v1/v2 与防伪造白名单
- 新增零过读解析器 `crates/proxy-core/src/transport/proxy_protocol.rs`（保留原始 `TcpStream`，兼容 REALITY / Vision / `splice`），支持 v1/v2 解析并限制头部大小与非法字节。
- 新增 `accept_proxy_protocol` 与 `proxy_protocol_trusted_cidrs` 受信来源 CIDR 白名单（`crates/proxy-config/src/schema.rs`、`apps/proxy/src/runtime/listeners.rs`），拒绝非白名单来源伪造客户端 IP。

### 4. 安全审计修复与依赖漏洞升级
- **SSRF 绕过修复**（`crates/proxy-core/src/routing/matcher.rs`）：对 IPv4-mapped IPv6（`::ffff:127.0.0.1`）及域名字段夹带的 IP 字面量统一规范化（`.to_canonical()`），防止绕过 `ip_cidrs` / `geoip` 拦截规则。
- **远程任意文件读取防护**（`crates/panel-adapters/src/xbnode/config.rs`、`crates/panel-adapters/src/oxrift_routing.rs`）：拒绝远程面板通过 `cert_mode: file` 或托管路由读取宿主机任意文件路径/环境变量，`file` 模式仅允许引用本地 `oxrift.yaml` 中显式配置的 `tls_certificates`。
- **HTTP / SOCKS5 托管准入与计费修复**：补齐托管 HTTP / SOCKS5 入站的异步全局设备数准入校验，并修复托管 HTTP 入站不限速用户明文 HTTP 请求漏计流量的问题（`apps/proxy/src/runtime/http.rs` `CountedStream`）。
- **依赖 CVE 升级**（`Cargo.toml` / `Cargo.lock`）：升级 `serde_json` → `1.0.157`、`x25519-dalek` → `3.0.0`、`curve25519-dalek` → `5.1.0`、`heapless` → `0.9.4`、`lru` → `0.19.2`，通过 `cargo audit`（0 已知漏洞、0 unsound 警告）。

---

## 原项目简介

Oxrift 是一个用 Rust 编写特化多用户性能和单节点多实例功能的代理核心，支持包括vless、anytls在内的多种代理协议。

| 功能 | 配置文档 |
| --- | --- |
| 代理协议 | SOCKS5、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Mieru、Hysteria2、TUIC、Snell、MASQUE、NaïveProxy。见[入站](docs/inbounds/README.md)和[出站](docs/outbounds/README.md)。 |
| 传输与安全 | RAW (TCP)、WebSocket、HTTPUpgrade、HTTP/2、gRPC、QUIC、XHTTP、mKCP，以及 TLS 和 REALITY。各协议支持的组合见[传输](docs/transports/README.md)和[安全设置](docs/security/README.md)。 |
| 本机接入 | [HTTP 和 Windows 系统代理](docs/system-proxy.md)、[Windows/Linux TUN](docs/inbounds/tun.md) 和 [Fake-IP](docs/dns.md#tun-dns-和-fake-ip)。 |
| 路由与 DNS | 按域名、IP、来源和端口分流，支持规则组合、GeoSite、GeoIP 和自定义 DNS 上游。见[路由](docs/routing.md)、[Geo 数据](docs/geodata.md)和 [DNS](docs/dns.md)。 |
| 面板托管 | 通过 [V2Node](docs/panels/v2node.md) 、[Xboard 机器模式](docs/panels/xbnode.md) 或 [PPanel](docs/panels/ppanel.md) 同步节点和用户，并上报流量。 |

## Linux 一键安装

适用于运行 systemd 的 x86_64 和 ARM64 Linux，要求 glibc 2.35 或更新版本，并已安装 `curl`。用 root 用户执行其中一条。

**安装或更新 Oxrift**

```bash
curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/wuchenplayer1436-dev/oxrift/main/scripts/install.sh && bash oxrift-install.sh
```

**安装并接入 V2Node 面板**

```bash
curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/wuchenplayer1436-dev/oxrift/main/scripts/install.sh && bash oxrift-install.sh --interface v2node --api-host 'https://panel.example.com' --node-id '12' --api-key '你的节点通讯密钥'
```

**安装并接入 Xboard 机器模式**

```bash
curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/wuchenplayer1436-dev/oxrift/main/scripts/install.sh && bash oxrift-install.sh --interface xbnode --api-host 'https://panel.example.com' --machine-id '7' --api-key '你的机器Token'
```

`--interface` 指定面板 API 接口，支持 `v2node` 与 `xbnode`。把示例中的地址、ID 和密钥换成面板提供的值。一个面板有多个节点时，可以写 `--node-id '12,13'`。脚本会生成 `/etc/oxrift/oxrift.yaml` 并启动开机自启的 `oxrift.service`，节点和用户由面板下发。更新时会保留原有配置。更换面板或接入多个面板的写法见 [V2Node 配置](docs/panels/v2node.md) 与 [Xboard 配置](docs/panels/xbnode.md)。

用 `journalctl -u oxrift -f` 查看同步日志。需要手动添加节点时，参见[本地配置](docs/configuration.md)，保存后运行 `systemctl restart oxrift`。

## 手动运行

可以在 [GitHub Releases](https://github.com/wuchenplayer1436-dev/oxrift/releases) 直接下载对应系统的可执行文件（本分支提供的 Linux `x86_64` 二进制采用 `musl` 全静态链接，兼容 Alpine Linux 与所有主流 glibc 发行版）。Linux 下载后要赋予执行权限，例如 `chmod +x oxrift-linux-amd64`。Windows 使用 `oxrift-windows-amd64.exe`。

也可以在仓库根目录用 Rust 1.92 或更新版本编译。

```sh
cargo build --release --locked -p oxrift
```

在同一目录创建下面两个文件。`oxrift.yaml` 指定配置来源，`config.yaml` 定义代理行为。

**`oxrift.yaml`**

```yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的配置实例名
```

**`config.yaml`**

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"
```

在配置文件所在目录运行程序。例如在 Linux x86_64 上运行 `./oxrift-linux-amd64 run --config oxrift.yaml`，在 Windows PowerShell 中运行 `.\oxrift-windows-amd64.exe run --config oxrift.yaml`。如果是从源码编译，仓库根目录下的可执行文件路径如下。

```sh
./target/release/oxrift run --config oxrift.yaml
```

把应用的 SOCKS5 代理地址设为 `127.0.0.1:1080`。此示例的流量默认直连。要经远程代理转发，在 `config.yaml` 中添加[出站](docs/outbounds/README.md)，并在[路由](docs/routing.md)中将其设为默认出站。

## 配置文档

- [在线文档](https://hajidishu.github.io/oxrift/)
- [配置参考](docs/configuration.md) · [服务端与客户端示例](docs/configuration-example.md)
- [V2Node 面板接入](docs/panels/v2node.md) · [Xboard 机器模式](docs/panels/xbnode.md) · [PPanel 接入](docs/panels/ppanel.md) · [VLESS](docs/inbounds/vless.md) · [VMess](docs/inbounds/vmess.md)
- [待办功能](docs/TODO.md)
