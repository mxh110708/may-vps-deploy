# FlyX 3.12.1 与 May VPS Deploy 最终功能对照

[实施总计划](DEPLOY-PRODUCT-PLAN.zh-CN.md) · [早期审计](DEPLOY-AUDIT-2026-12-10.zh-CN.md)

**结论**　Deploy 已覆盖自用 VPS 从部署到恢复的主要流程。值得补的是从一台机器、一个节点到一个使用者的管理关系，以及给别人交付后能否安全地停用、计量、恢复。没有必要为对齐面板增加在线服务、复制 Monitor、增加另一套转发引擎或一次性扩展协议。

## 证据与口径

- 原仓库 [kure29/flyx](https://github.com/kure29/flyx) 本次 Git 与 GitHub API 均返回 404。[版本存档](https://huarun.win/servers/flyx)列出 3.12.1。以 [kure29 合并的发布提交](https://github.com/jvzx94168/flyx/commit/f7da8754c4008ae11369022e5f56c3d41d1a6c8a) 为准，提交 f7da8754c4008ae11369022e5f56c3d41d1a6c8a，源码树 296d55a660d94dfc660b29242a9da89c0c8bb5f2。在 [n3tony](https://github.com/n3tony/flyx/commit/f7da8754c4008ae11369022e5f56c3d41d1a6c8a)、[suvonyang](https://github.com/suvonyang/flyx/commit/f7da8754c4008ae11369022e5f56c3d41d1a6c8a) 和 jvzx94168 三个副本中核对到相同提交及树。仅使用此版本，不追踪副本的主分支。
- 确认[上次对照](CAPABILITIES-AND-FLYX-2026-11-16.zh-CN.md)的 3.9.5 提交是本次基线祖先。逐版核对[中间 11 个版本的变动](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/changelog.md)，清点 27 份指南、后端[接口注册](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/handler.go)，按功能抽查实现。未运行第三方面板，文档与代码不一致时标明差异。没有把每个接口算作一项功能。
- Deploy 以 v0.9.44 后的 ae87d2c 及本地五阶段重构、分享默认空选为准。编写本表前，核对预览包清单中 893 个本地项目文件，摘要均相同。预览 ZIP 的 SHA-256 为 99eb0b3b4d3c19aef60304ad12eb601377bf206dc12d7cacba0efe1cfc107efd。534 项隔离断言和七页运行时加载是上次本地证据。它们不代表生产部署、完整人工试用或本计划已经实现。
- 表中“保留”表示满足本项目场景，功能细节可以不同。“补齐”进入固定阶段。“按需”仅在出现独立需求时另行立项。“排除”不在产品目标内。后三列均以当前预览为基准。阶段号只指新计划，旧第 46 轮及以后保持作废。

## 主机、部署与维护

依据　[服务器](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/servers.md) · [节点管理](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/agent.md) · [升级](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/upgrade.md) · [备份](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/backup.md) · [Deploy 维护](MAINTENANCE.zh-CN.md) · [归档目录](../desktop/May.VpsManager.Core/PrivateDirectory.cs) · [换机影响](../desktop/May.VpsManager.Core/InstanceReplacement.cs)

| ID | FlyX 的能力 | Deploy 现状与判断 | 处置 |
| --- | --- | --- | --- |
| F01 | 浏览器管理、移动布局、双语界面 | Windows 本地控制，已有中英文文档。优先保证常用操作在窄窗和缩放下可见 | 补齐 S1 |
| F02 | 面板账号、通行密钥、GitHub 登录、门户、HTTPS、数据库 | 单维护人，本机账户与加密归档承担信任边界。接收者不登录管理端 | 排除 |
| F03 | 多服务器分组、标签、筛选、置顶、私有备注 | 已有实例与资源页，缺跨资源查找和异常筛选。只补分组、搜索和待办导航 | 补齐 S2 |
| F04 | 价格、币种、到期、计费周期、流量校正 | Monitor 已有部分主机字段。Deploy 只读快照不含完整账单，不重复建设资产计费 | 保留 |
| F05 | Agent 注册、脚本安装、重连与卸载 | 现有 SSH 身份核对、管理和救援、新机与接入、组件维护、退役。无需通用常驻控制代理 | 保留 |
| F06 | Linux 多架构、Alpine、容器和 Compose | 正式远端 Debian 12／13 amd64。保留 Linux/macOS 跨平台基础检查 | 按需 |
| F07 | 内核版本选择、日志、升级与回退 | 已有固定版本、组件安装状态、任务记录和范围恢复。维持明确版本及校验，不默认追 latest | 保留 |
| F08 | 批量升级、启停、移除、重部署 | 单项可审阅。补多选影响、按主机逐项执行和失败分离。批量删除和全机一键升级不进入本期 | 补齐 S2 |
| F09 | 分类型备份、恢复与迁移 | 已有私人目录、组件快照和事务恢复。新增授权需要跨对象一致性检查和本机离线恢复演练 | 补齐 S7 |
| F10 | 定时 Gist 备份、面板中转下载、云端维护 | 不外传归档，不设置本机定时任务，不经营下载镜像 | 排除 |
| F11 | 地址、地区、入口和共享关系管理 | 同机换址已支持。异机替换只有只读影响预览，缺授权关联、逐项迁移核对和退回记录 | 补齐 S7 |

## 入站、协议与路由

依据　[内核矩阵](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/kernels.md) · [入站](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/nodes.md) · [分流](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/routing.md) · [入站目录](../desktop/May.VpsManager.Core/InboundCatalog.cs) · [渲染](../desktop/May.VpsManager.Core/InboundRendering.cs) · [出站策略](../desktop/May.VpsManager.Core/OutboundAddressPolicy.cs) · [客户端能力](../desktop/May.VpsManager.Core/ClientCapabilities.cs)

| ID | FlyX 的能力 | Deploy 现状与判断 | 处置 |
| --- | --- | --- | --- |
| F12 | 多内核、多入站、模板、启停和凭据重建 | 固定角色与独立入站并存。独立目录上限 16 个入站，每入站 1–32 个用户引用。沿用现有限制 | 保留 |
| F13 | 按机器可用端口范围分配 | 独立入站从 22000 顺延避开目录内占用。缺跨组件端口清单、范围和提交前复核 | 补齐 S2 |
| F14 | 独立分享地址与端口、监听地址 | 已有双栈、转发投影和同机换址。补监听、实际入口与交付地址的分开展示及校验 | 补齐 S2 |
| F15 | SNI 共用 TCP 443、外部回落、跨内核复用 | 暂无统一复用层。仅单公网端口承载多个服务时才需要，端口范围不足不能自动触发 | 按需 |
| F16 | Reality、VLESS XHTTP、AnyTLS、SS2022、Hysteria2、TUIC | 对应独立入站与双客户端已有受支持组合，含限定跳跃、混淆、ECH。不能跨核心推断等价性 | 保留 |
| F17 | VLESS、Trojan 的普通 TLS、WS、gRPC，VMess、传统 SS 等服务器入口 | 部分已有导入、输出或下一跳。需要部署目标和维护验证后才增加服务器入口 | 按需 |
| F18 | Snell、Mieru、NaïveProxy、ShadowTLS、VLESS Encryption、SOCKS／HTTP、WG 客户端入口 | 无同等全套运维。现有 WireGuard 是机间通道。没有具体接入需求不拓展 | 按需 |
| F19 | 自签、文件证书与 ACME | 已有 Cloudflare DNS-01、续期、共享依赖和恢复。补有效期、部署引用与续期失败的集中提示 | 补齐 S2 |
| F20 | HTTP-01、阿里云 DNS 等其他签发渠道 | 验证方式和凭据边界不同，需实际域名及提供商场景 | 按需 |
| F21 | 直连、阻断、代理下一跳和分类分流 | 固定及独立入站已有多去向、TCP／UDP、规则集版本及验收。无域名的 UDP 不能保证域名分流 | 保留 |
| F22 | 双栈五种出站偏好 | 第 44 轮已完成。自动文案与 sing-box 的 prefer_ipv4 不符，需独立断言和实际参数说明 | 补齐 S1 |
| F23 | 入站限速、整机调优、深度整形 | 有 BBR、缓冲、内核恢复和预算复测。Mbps 限速与累计配额各自独立，不默认改整机带宽 | 按需 |

## 转发、线路与诊断

依据　[隧道](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/forward.md) · [中转](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/relay.md) · [最佳出口逻辑](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/tunnel_best_exit.go) · [入口 DNS](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/tunnel_entry_failover.go) · [回程](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/latency.md) · [转发策略](../desktop/May.VpsManager.Core/ForwardTargetGroups.cs) · [线路共享](../desktop/May.VpsManager.Core/TcpChainSharing.cs) · [诊断](../desktop/May.VpsManager.Core/RouteDiagnostics.cs)

| ID | FlyX 的能力 | Deploy 现状与判断 | 处置 |
| --- | --- | --- | --- |
| F24 | TCP／UDP 转发、多目标轮询和 IP 哈希 | 既有转发、2–8 目标、主备、健康摘除、会话固定及回切。第 40、41 轮已经覆盖 | 保留 |
| F25 | PROXY protocol、来源白名单、真实 IP | 第 42 轮支持限定可信 TCP 路径，非任意协议透传。保留默认不信任和来源检查 | 保留 |
| F26 | 入口、IX、落地，多条线路共用资源 | 已有双栈 TCP、限定 UDP、多线路、相邻双槽位 WireGuard、分段验收与局部恢复 | 保留 |
| F27 | 批量规则和隧道运维、线路改名联动 | 有单项维护和依赖索引。补受影响对象导航、批量启停、改名与失效提示 | 补齐 S2 |
| F28 | 多入口、择优出口、Cloudflare DNS 自动切换 | 单入口下多目标与多个入口冗余语义不同。保留现有主备，跨机调度和写 DNS 需独立可用性需求 | 按需 |
| F29 | GOST、realm、nftables 多引擎 | 现有转发满足既定范围。只在出现可复现容量或互通瓶颈时评估替换 | 按需 |
| F30 | 跨面板联邦共享、远程资源调度 | 本机多个方案共用一台机器已可行，不开放跨管理员远程控制 | 排除 |
| F31 | 连通性、链路质量与趋势 | 方案路径、分段、协议、HTTPS 出口、有限 UDP 和加密历史已有。保持监测证据与当前客户端选择分离 | 保留 |
| F32 | 周期回程分类、路由变化通知、异常告警 | Monitor 已负责持续监测。骨干分类和变化识别留待实际监控需求，不在 Deploy 常驻运行 | 按需 |
| F33 | 服务器、服务监控、公开状态、主题与通知 | May Monitor 与 May Status 分工，Deploy 使用只读指标和维护入口。授权数据不进入公开状态页 | 保留 |

## 来源、方案和交付

依据　[导入](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/import.md) · [来源](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription-sources.md) · [处理](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription-nodes.md) · [模板](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription-templates.md) · [链式](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription-rules.md) · [客户端](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription.md) · [Deploy 输出](CLIENT-AND-LINES.zh-CN.md) · [分组生成](../scripts/build_client_authority.py) · [分享实现](../desktop/May.VpsManager.Infrastructure/ClientShareExport.cs)

| ID | FlyX 的能力 | Deploy 现状与判断 | 处置 |
| --- | --- | --- | --- |
| F34 | 外部节点、链接、文件、Base64、订阅源 | 受管提取、手工、原生片段、两类完整配置与链接已有。未支持的高级字段必须明确拒绝 | 保留 |
| F35 | 来源刷新、预览排序、失败保留、名称跟随 | 已有本地缓存、差异同步及节点重排。补来源变化后顺序、关联、重名和授权影响的联合检查 | 补齐 S4 |
| F36 | 上游套餐信息、图标库、自动国旗、更多输入行和插件 | 非核心。上游剩余额度不能用作自己分给他人的额度 | 按需 |
| F37 | 节点组组合、直达与中转分选、按人复用 | 已有加密组与跨方案复用。需要限定可交付路径，组变动不自动授予新增节点 | 补齐 S4 |
| F38 | 筛选、替换、排序、去重 | 已有结构化处理。补按连接和路径识别重复、同名不同身份的可见冲突和来源解释 | 补齐 S4 |
| F39 | JS 自定义节点处理 | 保留声明式规则，不执行外来脚本 | 排除 |
| F40 | 网址模板、规则模板、分类和按服务分组 | 已有固定修订、远程来源、加密缓存、差异与恢复。第 43 轮已补；不自动应用新修订 | 保留 |
| F41 | 客户端入口组自动测速 | 当前生成逻辑显式写 select／selector。补导入保真、显式转换提示和能力矩阵，避免无提示改变组行为 | 补齐 S4 |
| F42 | 为入口主动生成 url-test／urltest | 有 Route 自身故障切换，另加自动选择可能争用。只有在明确的独立客户端场景再做 | 按需 |
| F43 | Mihomo、sing-box、通用链接 | 自用已能生成、校验、差异导出、原生片段读回。XHTTP 须区分 May Core 与上游核心，不能默认通用于 Android | 保留 |
| F44 | Surge、Shadowrocket、Stash、Loon、Quantumult X 等 | 无逐客户端完整验收。待有实际设备及目标版本才适配，类似 YAML 不作兼容证明 | 按需 |
| F45 | 按接收者组合并输出 | 预览版分享默认空选，能手选链接。缺贯穿链接、片段、完整文件的按人隔离、依赖检查和交付记录 | 补齐 S4 |
| F46 | 订阅 URL、UA 识别、取件令牌、在线刷新、拉取日志与拉取 IP 限制 | 只允许本地文件和显式复制。第三方订阅读取是输入，不能开启对外输出接口 | 排除 |

## 用户、授权、计量与运行保障

依据　[凭据说明](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/subscription-users.md) · [用户实现](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/users.go) · [有效性和重置](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/subscription.go) · [用量](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/subscription_traffic.go) · [流量归属](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/flow_ownership.go) · [在线 IP](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/go-backend/internal/http/handler/subscription_ip.go) · [Deploy 来源身份](../desktop/May.VpsManager.Core/InboundSources.cs) · [监控快照](../desktop/May.VpsManager.Core/MonitorReadModels.cs)

[转发指南](https://github.com/jvzx94168/flyx/blob/f7da8754c4008ae11369022e5f56c3d41d1a6c8a/doc/guide/forward.md)仍有单用户旧描述。3.10.0 日志和实际注册的用户创建、订阅归属、转发额度、流量重置接口表明后续已恢复轻量多用户。转发额度与代理身份用量独立。3.9.6、3.9.8 的 Xray Shadowsocks 独立密码有特定条件，不能推断所有 SS 或 Deploy 的 SS2022 均可按人计量。

| ID | FlyX 的能力 | Deploy 现状与判断 | 处置 |
| --- | --- | --- | --- |
| F47 | 用户、分组、标签、状态、续期与批量管理 | 当前 Users 是协议身份。需独立的本地使用者档案、授权清单和单人生命周期。批量仅预览、标签和续期 | 补齐 S3 |
| F48 | 按接收者分配 UUID 或密码 | 已能生成用户身份和绑定入站。缺按人绑定、冲突约束、共享凭据阻断与所有权检查 | 补齐 S3 |
| F49 | 暂停、恢复、重置凭据、撤回 | 已有组件及用户变更。需核实旧身份失效、其他身份仍可用，支持未确认与部分失败 | 补齐 S3 |
| F50 | 按用户或授权统计上下行和历史 | 主机读数、诊断流量、转发计数不能替代独立身份用量。缺受验证计量点、历史和数据质量 | 补齐 S5 |
| F51 | 累计上限、周期、重置、预警、超额状态 | 需区分预警和强制。断采、重启、重复上报、跨月和多跳均须有确定处理 | 补齐 S5 |
| F52 | 过期、超额时服务端停用及恢复 | 本地文件不能执行撤销。只为通过验证的单机独立授权提供服务器执行，可脱离桌面运行 | 补齐 S6 |
| F53 | 按转发规则统计、重置和历史 | 保留独立资源用量视角。在可归属计量点统计，无法区分接收者时只给规则总量 | 补齐 S5 |
| F54 | 给用户分配中转资源、自助开通和独立中转套餐 | 接收者没有运维权限，不经营中转套餐；按人授权与规则统计分别处理 | 排除 |
| F55 | 跨节点合并在线 IP、临时封禁、防转发 | 小范围无常驻中心，不采集个人访问 IP 清单，不用 IP 数推断人数或自动封禁 | 排除 |
| F56 | 异常、到期和用量通知、概览待办 | 已有任务记录和 Monitor 旁证。补本地需要处理的授权、采集异常与未确认状态，不发送外部通知 | 补齐 S6 |
| F57 | 升级与配置恢复后持续执行用户策略 | 需防止还原旧快照后已撤销凭据复活、用量清零或规则归属错误 | 补齐 S7 |

## 对齐之后仍要保留的本项目优势

- 继续使用独立的 Windows 桌面、控制端本地资料和可审阅的文件导出。不要把面板恢复后自动下发的思路引入恢复流程。
- 对链式依赖、旧候选、非等价字段坚持拒绝或明确审阅。通用链接表达不出入口依赖时，不自动降为直连落地。
- 维护任务保留主机身份核对、确认丢失先查状态、局部恢复、双客户端验证、跨实例补偿。链路的可达、鉴权、业务回程分别记录。
- 自动故障切换、系统代理和 TUN 由客户端管理。持续监控、状态页及通知由独立项目负责。桌面关机后仍需生效的授权限制，由已明确部署的服务器本地组件负责。
- 对照之外另有两个交付要求，分别为 S1 的可复现基线与 S8 的独立回归和退出。它们属于 Deploy 自己的质量要求，不作为 FlyX 差距计数。
