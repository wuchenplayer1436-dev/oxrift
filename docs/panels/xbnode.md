# Xboard 面板模式

Oxrift 支持 Xboard 的 **机器模式**（`mode: machine`）和 **节点模式**（`mode: node`），兼容 Xboard REST 轮询与 WebSocket 实时推送双通道。

## 机器模式

在 Xboard 的「服务器管理」中创建机器，将要运行的节点分配给它并启用。复制机器 ID 和 Token，在 Oxrift 的 `oxrift.yaml` 中配置。

```yaml
schema_version: 2
remote_configs:
  xboard_hk:  # “xboard_hk”为可自定义的绑定名
    interface: xbnode
    mode: machine
    url: https://panel.example.com
    machine_id: 7
    token: "填入这台机器的 Token"
    # mptcp: true  # 可选，Linux 上为托管 TCP 监听启用 MPTCP（内核不支持时自动回退 TCP）
    # max_user_staleness: "30m"
    # geodata:  # 可选，面板路由使用 geoip:/geosite: 时自定义数据源
    #   geosite: { url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" }
    #   geoip: { url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" }
```

## 节点模式

直接绑定单个或多个 Xboard 节点（使用 UniProxy / v2 接口，旧版面板会自动回退到 v1 上报接口）。

```yaml
schema_version: 2
remote_configs:
  xboard_node:  # “xboard_node”为可自定义的绑定名
    interface: xbnode
    mode: node
    url: https://panel.example.com
    node_id: 12  # 单节点；多节点可使用 node_ids: [12, 13]
    # node_type: vless  # 可选，旧版 Xboard 面板需要区分协议类型时填写
    token: "填入面板通信密钥"
    # mptcp: true
```

| 字段 | 说明 |
| --- | --- |
| `interface` | 必填，填 `xbnode`。 |
| `mode` | 必填，填 `machine` 或 `node`。 |
| `url` | 必填，Xboard 面板的 HTTPS 基础地址。 |
| `machine_id` | `mode: machine` 必填，服务器管理里的机器 ID。 |
| `node_id` / `node_ids` | `mode: node` 二选一必填，单个节点 ID 或节点 ID 列表。 |
| `node_type` | `mode: node` 可选，向旧版 UniProxy 接口透传 `node_type` 参数。 |
| `token` | 必填，机器 Token 或面板通信密钥。 |
| `mptcp` | 可选，默认 `false`。设为 `true` 时在 Linux 上以 `IPPROTO_MPTCP` 创建 TCP 监听，内核不支持时自动回退 TCP。 |
| `proxy_protocol_trusted_cidrs` | 可选，受信任的前置反代/中转机来源 IP/CIDR 白名单（如 `["203.0.113.10/32"]`）。开启 PROXY protocol 时强烈建议配置，非白名单来源的连接会被直接拒绝。 |
| `geodata` | 可选。面板路由引用 `geoip:` / `geosite:` 时可自定义本地或远程 GeoData；省略时自动拉取默认远程 `geosite.dat` / `geoip.dat`。 |
| `max_user_staleness` | 可选，默认 `"30m"`。用户同步中断超过此时间后，节点停止接受新用户连接。 |
| `tls_certificates` | 可选，按节点 ID 指定本地 TLS 证书和私钥。 |

一个 Oxrift 进程可以同时连接多台 Xboard 机器、多个 Xboard 节点，也可以同时使用 [V2Node](./v2node.md)、[PPanel](./ppanel.md) 和本地代理配置。每个节点各自同步配置和用户，并独立统计流量。

## 同步与全局设备限制

Oxrift 按面板设置的间隔读取节点列表、节点配置和用户。新绑定并启用的节点会自动监听，移除或停用节点后会自动关闭监听及其会话。面板短暂不可用时继续使用上一次有效配置。

面板开启 WebSocket 时，Oxrift 建立双向 WebSocket 连接：
- 实时响应 `sync.nodes`、`sync.config`、`sync.users`、`sync.user.delta` 触发同步；
- 响应 `sync.devices` 同步全网设备状态，并定期通过 `report.devices` 上报在线设备 IP，实现跨节点全局设备数限制；
- 定期通过 `node.status` 上报节点状态，同时保留 HTTP 整机状态（CPU、内存、Swap、磁盘及 Linux 网卡速率）上报。
- WebSocket 断开时自动清理缓存的全局设备状态，并回退到 HTTP 轮询与本地设备限制。

## 路由、Geo 与 DNS

Oxrift 的 Xboard 接口严格遵循与 [V2Node 路由](./v2node.md#路由) 及 [路由文档](../routing.md) 完全一致的原生 `oxrift_routing` 策略协议：

- 拉取节点配置时携带 `routing_format=oxrift-v1`、`dns_format=oxrift-v1`、`geodata_format=oxrift-v2`；
- 面板返回 `oxrift_routing` 对象（`schema_version: 1`，包含 `outbounds`、`routing` 及可选的 `dns`、`geodata`），字段与校验规则与 `V2Node` 完全一致：
  - 托管出站必须使用字面凭据，不支持引用本地证书/私钥/环境变量或本地文件；
  - 托管 `geodata` 必须通过 URL 加载（亦可在本地 `oxrift.yaml` 通过 `geodata` 提供兜底数据源）；
  - 不接受托管节点开启 `routing.sniff`；
  - 若面板未适配 `oxrift-v1` 并返回旧版 `routes`，或返回 HTTP `409`（策略缺失/冲突），Oxrift 会报错并保留上一次有效配置。

```yaml
schema_version: 1
outbounds:
  direct:
    protocol: direct
  block:
    protocol: reject

routing:
  rules:
    - match:
        domain_suffixes: ["ads.example.org"]
      outbound: block
  default_outbound: direct
```

## 协议、传输与 TLS

支持 VLESS、VMess、Trojan、Shadowsocks 经典 AEAD 和 2022 AES、Hysteria2（含 `obfs-password` Salamander 混淆）、TUIC v5、AnyTLS、NaïveProxy、SOCKS5、HTTP，以及无流量整形的 Mieru。

支持面板下发的 `accept_proxy_protocol` / `networkSettings.acceptProxyProtocol`（HAProxy PROXY protocol v1/v2），自动还原真实客户端 IP 用于限设备、在线统计与源 IP 路由。开启 PROXY protocol 时请配合 `proxy_protocol_trusted_cidrs` 与防火墙，仅允许受信任的反代/中转机 IP 访问该端口，避免公网直连伪造源 IP。支持面板 `networkSettings` 中的 `mptcp` / `tcp_multi_path` / `tcpMptcp` 字段。

TLS 支持面板的 `content`、`self`、`http`、`dns` 证书模式（兼容旧版 `auto_tls` / `domain` 字段）以及 `tls_settings.alpn` 和 REALITY 参数。出于宿主机文件系统隔离考虑，面板 `file` 模式需在本地 `oxrift.yaml` 中通过 `tls_certificates` 显式提供证书和私钥路径（不直接读取远端下发的任意本地路径）。路径相对于 `oxrift.yaml` 所在目录。见 [ACME 自动证书](../security/acme.md)。

```yaml
remote_configs:
  xboard_hk:  # “xboard_hk”为可自定义的绑定名
    interface: xbnode
    mode: machine
    url: https://panel.example.com
    machine_id: 7
    token: "填入这台机器的 Token"
    tls_certificates:
      "12":  # “12”为 Xboard 下发的节点 ID，换成实际节点 ID
        certificate_file: "./certs/node12/fullchain.pem"
        private_key_file: "./certs/node12/privkey.pem"
```

暂不支持服务端 ECH、TCP 头部混淆、Shadowsocks 插件、WireGuard 自定义出站以及自定义出站链式代理（`proxy_tag`）。配置中出现这些选项时，Oxrift 会指出具体字段并保留上一次有效配置。
