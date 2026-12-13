# 入站通用字段

在代理配置文件的 `inbounds` 下为每个监听入口取一个名称。名称可自定，在同一文件内须唯一。路由用这个名称匹配入站。

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"

  private:  # “private”为可自定义的入站名
    protocol: vless
    listen: "0.0.0.0:30443"
    user_set: private_users  # 引用同一文件中的用户集合
    transport: { type: raw }  # TCP 传输
    security:
      type: tls
      certificate_file: "./certs/private.crt"
      private_key:
        file: "./certs/private.key"
    multiplex:
      enabled: true  # 接受 sing-mux 承载连接

user_sets:
  private_users:  # “private_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
      speed_limit: "100Mbps"
      device_limit: 2
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 必填。选择下方[支持的协议](#协议)，协议页列出专属字段。 |
| `listen` | 套接字入站必填，TUN 使用 `tun` 块。监听地址和端口，例如 `"127.0.0.1:1080"` 或 `"[::1]:1080"`。进程内的所有监听地址统一检查冲突。 |
| `user_set` | 引用本文件的[用户集合](#用户集合)，是否必填由协议决定。 |
| `transport` | 可选，默认 RAW (TCP)。见[传输方式及字段](../transports/README.md)。使用内建传输的协议按协议页填写。 |
| `security` | 可选。示例使用 [TLS 入站](../security/tls.md#入站)，可用类型见[安全设置](../security/README.md)。 |
| `multiplex` | 可选。在 [VLESS](vless.md#多路复用) 或 [VMess](vmess.md#多路复用) 入站接受 sing-mux。 |
| `udp_over_tcp` | 可选。见 [SOCKS5](socks5.md#udp-over-tcp)、[VLESS](vless.md#udp-over-tcp)、[VMess](vmess.md#udp-over-tcp)、[Shadowsocks](shadowsocks.md#udp-over-tcp) 或 [NaïveProxy](naive.md#udp-over-tcp)。 |
| `mptcp` | 可选，默认 `false`。设为 `true` 时在 Linux 上为该 TCP 监听启用 MPTCP（内核不支持时自动回退 TCP）。 |
| `accept_proxy_protocol` | 可选，默认 `false`。设为 `true` 时在 TCP 入站接收 HAProxy PROXY protocol v1/v2 请求头并还原真实客户端源地址。 |
| `proxy_protocol_trusted_cidrs` | 可选，IP/CIDR 列表。配置后，开启 `accept_proxy_protocol` 时仅接受来自该白名单的前置反代/中转机连接，其余来源直接拒绝。 |

## 用户集合

`user_sets` 与 `inbounds` 同级。集合名和集合内的用户名可自定。改集合名时同步更新 `user_set` 引用。

| 用户字段 | 说明 |
| --- | --- |
| `uuid` | VLESS、VMess 和 TUIC 的用户 UUID。 |
| `password` | HTTP、SOCKS5、Trojan、AnyTLS、Hysteria2、TUIC、NaïveProxy 和 Mieru 的用户密码。 |
| `key` | Shadowsocks AEAD-2022 AES 多用户的 Base64 用户密钥。 |
| `flow` | 仅 VLESS 用户可填，`xtls-rprx-vision` 表示启用 Vision。 |
| `speed_limit` | 可选，带单位的速率上限，例如 `"100Mbps"`。 |
| `device_limit` | 可选，同时在线的不同来源 IP 数上限。 |

入站使用本文件的[路由](../routing.md)，省略路由时默认直连。

## 协议

- [HTTP](http.md)
- [TUN](tun.md)
- [REDIRECT](redirect.md)
- [TPROXY](tproxy.md)
- [SOCKS5](socks5.md)
- [VLESS](vless.md)
- [VMess](vmess.md)
- [Trojan](trojan.md)
- [AnyTLS](anytls.md)
- [Mieru](mieru.md)
- [Shadowsocks](shadowsocks.md)
- [Hysteria2](hysteria2.md)
- [TUIC](tuic.md)
- [Snell](snell.md)
- [MASQUE](masque.md)
- [NaïveProxy](naive.md)
