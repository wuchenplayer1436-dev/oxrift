# OxriftRouting v1.1.0 — Xboard 原生「路由管理」自动同步 Oxrift 插件

本插件以 **零侵入 Xboard 核心源码** 的方式，直接把 Xboard 原生 **「路由管理」+「节点管理 → 路由组」** 中维护的规则，实时编译并下发为严格符合 [Oxrift 官方路由规范](https://hajidishu.github.io/oxrift/routing.html)（`oxrift-v1` / `oxrift_routing`）的策略。

## 核心特点

- **真正集成到原生「路由管理」**：默认开启 `自动同步 Xboard「路由管理」规则`，无需维护第二套路由页！直接在 Xboard 原生「路由管理」新增/修改规则并在节点勾选「路由组」，插件自动实时转译为标准 `oxrift_routing`（`schema_version: 1`）并随节点拉取/WebSocket 热同步生效：
  - `action: block` → `outbound: block`（`reject`）
  - `action: direct` → `outbound: direct`
  - `action: dns`（如 `8.8.8.8`）→ 自动生成 Oxrift 原生 `dns` + `dns.rules`
  - `action: proxy` → 指向你在插件基础策略 `outbounds` 里定义的同名出站
  - 完整支持域名、`*.通配符`、正则表达式（自动过滤 Rust 不支持的回溯语法）、IP/CIDR、`geosite:`、`geoip:`（自动补齐远程 `geodata` URL）
- **不影响现有非 Oxrift 节点**：仅拦截携带 `routing_format=oxrift-v1` 的配置请求。
- **可选高阶扩展**：仍保留 `default_policy_yaml` / `named_policies_yaml` / `node_bindings_yaml`，可用于定义额外代理出站或按节点叠加自定义规则。

## 升级 / 安装方法

1. 在 Xboard 后台 **系统管理 → 插件管理** 点击 **上传插件**，上传 `OxriftRouting-v1.1.0.zip`（若已装 `1.0.0` 会自动平滑升级）。
2. 确保插件处于 **已启用** 状态（Docker / Octane 环境建议重启容器或 `php artisan octane:reload`）。
3. **无需额外配置**：直接在 Xboard 原生「路由管理」和「节点管理 → 路由组」勾选绑定即可！

## 配置示例

### 命名策略库（`named_policies_yaml`）

```yaml
block_audit:
  outbounds:
    block:
      protocol: reject
  routing:
    rules:
      - match:
          domain_suffixes: ["ads.example.org"]
        outbound: block
      - match:
          ip_cidrs: ["127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16"]
        outbound: block

youtube_dns:
  dns:
    default_nameserver: system
    nameserver:
      system: system
      google: "udp://8.8.8.8:53"
    rules:
      - domain_suffixes: ["youtube.com", "googlevideo.com", "ytimg.com"]
        nameserver: google
```

### 节点与路由组绑定表（`node_bindings_yaml`）

```yaml
# 节点在 Xboard「节点管理」中勾选了路由组 #17 / #18 时自动映射：
routes:
  17: [block_audit]
  18: [youtube_dns]

# 也可以按节点 ID 单独追加绑定：
nodes:
  85: [block_audit, youtube_dns]
```

## 管理端诊断与预览接口（需管理员登录态）

- **校验 YAML 策略**：`POST /api/v2/plugin/oxrift-routing/validate`（Body：`{"yaml": "..."}`）
- **预览节点最终下发 JSON**：`GET /api/v2/plugin/oxrift-routing/preview/{nodeId}`
