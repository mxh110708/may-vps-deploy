# May VPS Manager 文档

[项目首页](../README.md) · [English](../README.en.md) · [English walkthrough](USER-GUIDE.en.md) · [发行记录](../CHANGELOG.md)

## 按任务查找

| 任务 | 操作指南 | 关键判断 |
| --- | --- | --- |
| 安装、升级或迁移 | [安装](USER-GUIDE.zh-CN.md#安装与首次启动) · [升级检查表](MAINTENANCE.zh-CN.md#从旧版本升级) · [归档位置](USER-GUIDE.zh-CN.md#私人归档与恢复) | 先区分新装、从 Deploy 迁入和 Manager 版本升级。 |
| 部署或接管 VPS | [桌面导航](DESKTOP.zh-CN.md) · [选择起点](USER-GUIDE.zh-CN.md#选择正确起点) · [管理跳板](USER-GUIDE.zh-CN.md#指定管理跳板和-ipv6-验收路径) | 核对 SSH 指纹、归属、控制台恢复路径。 |
| 做方案与诊断 | [配置与线路](CLIENT-AND-LINES.zh-CN.md) · [诊断](USER-GUIDE.zh-CN.md#线路诊断与进阶转发) | 生成、校验、导出与实际客户端加载分别确认。 |
| 向他人交付 | [使用者与授权](LOCAL-ACCESS.zh-CN.md) · [普通链接](CLIENT-AND-LINES.zh-CN.md#小范围离线分享) | 区分独立授权与复用凭据，核对配额适用范围。 |
| 安装监控、接入 HTTPS 或处理离线 | [监控运维](MONITOR-OPERATIONS.zh-CN.md) · [独立检查](MONITOR-WATCHDOG.zh-CN.md) | 区分管理员、节点令牌和只读授权，核对报告时间。 |
| 更新与恢复 | [组件版本](COMPONENT-UPGRADES.zh-CN.md) · [维护与排错](MAINTENANCE.zh-CN.md) | 回复不明先核对原事务，仅恢复选定组件。 |
| 证书、网络与平台 | [Cloudflare 和 Certbot](CLOUDFLARE-CERTBOT.zh-CN.md) · [网络扩展](NETWORK-EXTENSIONS.zh-CN.md) · [调优](NETWORK-TUNING.zh-CN.md) · [BBR](GOOGLE-BBR-PREBUILT.zh-CN.md) | 先查目标系统、架构和组件是否在验证范围内。 |

## 维护与历史

- 当前桌面实现见[架构](DOTNET-ARCHITECTURE.zh-CN.md)、[开发与验证](DEVELOPMENT.zh-CN.md)和[安全模型](SECURITY.md)。[CLI 参考](CLI-REFERENCE.zh-CN.md)和[模块沿革](MODULES.md)保留旧工作流。
- [历史索引](HISTORY.md)收录阶段计划、验收记录及专题材料。以下按轮次排列的文档可用于查找设计和验证依据。涉及版本、菜单和归档路径时以相应发行版手册为准。

## 按开发轮次查找专项记录

| 主题 | 文档 |
| --- | --- |
| CI 调度与测试 | [第45轮：检查选择、测试归属、缓存、标签复用和耗时](CI-ROUND-45-2026-11-26.zh-CN.md)，本地源码与隔离检查。 |
| 出站地址族 | [第44轮：直连、连接下一跳与 TCP 回退](OUTBOUND-ADDRESS-ROUND-44-2026-11-25.zh-CN.md) |
| 远程模板与规则来源 | [第43轮：获取、缓存、版本差异与影响](REMOTE-LIBRARY-ROUND-43-2026-11-25.zh-CN.md) |
| 可信 PROXY 接收 | [第42轮：中转信任、客户端来源、实际路径与恢复](FORWARD-PROXY-RECEIVE-ROUND-42-2026-11-25.zh-CN.md)，纳入 v0.9.43。 |
| 多目标转发策略 | [第41轮：轮询、来源 IP 哈希、健康摘除与会话固定](FORWARD-MULTI-TARGET-ROUND-41-2026-11-24.zh-CN.md)，纳入 v0.9.43。 |
| 协议健康与加密 UDP 主备 | [第40轮：授权、真实业务健康、资源与恢复](FORWARD-PROXY-HEALTH-ROUND-40-2026-11-16.zh-CN.md)，纳入 v0.9.43。 |
| 实例换址 | [第39轮：原身份、依赖、分阶段同步与统一恢复](INSTANCE-ADDRESS-ROUND-39-2026-11-16.zh-CN.md)，纳入 v0.9.43。 |
| 模板版本与恢复 | [第38轮：参数、基础配置、依赖、应用差异与恢复](CLIENT-TEMPLATES-ROUND-38-2026-11-14.zh-CN.md) |
| 线路诊断 | [第37轮：分段、协议、出口、旁证与质量历史](ROUTE-DIAGNOSTICS-ROUND-37-2026-11-14.zh-CN.md) |
| 转发主备 | [第36轮：显式顺序、健康确认与稳定恢复](FORWARD-TARGET-GROUPS-ROUND-36-2026-11-13.zh-CN.md) |
| XHTTP 下一跳 | [第35轮：固定 Xray 投影、上下行身份与验收](SERVER-XHTTP-ROUND-35-2026-11-13.zh-CN.md) |
| 应用 UDP 分类 | [第34轮：协议范围、缺失域名、实际回程与恢复](APPLICATION-UDP-ROUND-34-2026-11-13.zh-CN.md) |
| 托管证书 | [第33轮：申请、续期、共享部署与恢复](CERTIFICATES-ROUND-33-2026-11-12.zh-CN.md) |
| 节点批量与输出 | [第三十二轮：批量操作、原生片段、完整配置差异](CLIENT-BATCH-OUTPUT-ROUND-32-2026-11-03.zh-CN.md) |
| 下一跳扩展 | [第二十九轮：常用协议、核心矩阵与参数审阅](SERVER-STREAM-NEXT-HOPS-ROUND-29-2026-11-02.zh-CN.md)。 |
| 独立入站分类 | [第二十八轮：独立入站分类与多出站策略](INBOUND-POLICY-ROUND-28-2026-11-02.zh-CN.md)，纳入 v0.9.41。 |
| 分享与往返 | [第二十七轮：TUIC、TLS TCP、Base64和原生输出](CLIENT-OUTPUT-ROUND-27-2026-11-02.zh-CN.md) |
| 节点组 | [保存、复用、同步与输出一致性](CLIENT-GROUPS-ROUND-23-2026-10-30.zh-CN.md) |
| v0.9.40 | [第二十四轮：WireGuard 接入三实例线路](CHAIN-WIREGUARD-ROUND-24-2026-11-01.zh-CN.md)、[第二十五轮：来源与跨方案同步](SOURCE-SYNC-ROUND-25-2026-11-01.zh-CN.md)、[第二十六轮：服务器分类规则与版本恢复](SERVER-RULESETS-ROUND-26-2026-11-01.zh-CN.md)，以及[追加的共享实例多线路管理](SHARED-CHAINS-ROUND-25-2026-11-01.zh-CN.md)，纳入 v0.9.40；v0.9.39 安装包不包含这些功能。 |
| 组件与版本 | [版本维护](COMPONENT-UPGRADES.zh-CN.md) |
| 网络 | [测量和调优](NETWORK-TUNING.zh-CN.md)、[固定 BBR 内核构建与维护](GOOGLE-BBR-PREBUILT.zh-CN.md) |
| TLS／DNS | [Cloudflare 与 Certbot](CLOUDFLARE-CERTBOT.zh-CN.md)，具体动作仍以当前受管范围审阅。 |
| 监控 | [Server／Agent／HTTPS／主题](MONITOR-OPERATIONS.zh-CN.md)、[独立 watchdog](MONITOR-WATCHDOG.zh-CN.md) |
| 开发 | [开发与验证](DEVELOPMENT.zh-CN.md)、[安全](SECURITY.md)、[架构参考](DOTNET-ARCHITECTURE.zh-CN.md) |
| v0.9.39 | [第十五轮 Hysteria2 分享与端口跳跃](HYSTERIA2-ROUND-15-2026-10-28.zh-CN.md)、[第十六轮 TUIC v5](TUIC-ROUND-16-2026-10-28.zh-CN.md)、[第十七轮服务器 QUIC 下一跳](SERVER-QUIC-ROUND-17-2026-10-28.zh-CN.md)、[第十八轮外部 WS／gRPC](CLIENT-STREAMS-ROUND-18-2026-10-29.zh-CN.md)、[第二十轮 XHTTP 完整客户端配套](XHTTP-ROUND-20-2026-10-29.zh-CN.md)、[第二十一轮双地址族 TCP／限定 UDP 编排](CHAIN-ROUND-21-2026-10-30.zh-CN.md)、[第二十二轮 WireGuard 双实例通道](WIREGUARD-ROUND-22-2026-10-30.zh-CN.md)、[主线历史与范围](DEPLOY-ROADMAP-2026-10-24.zh-CN.md) |
