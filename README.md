# May VPS Manager

在 Windows 上管理 VPS、部署代理服务和 May Monitor、编排跨实例线路，并为 Mihomo 和 sing-box 生成配置。执行前可以审阅变更，完成后核对真实连接，失败时按组件恢复。

[English](README.en.md) · [下载正式版](https://github.com/mxh110708/may-vps-manager/releases/latest) · [桌面手册](docs/USER-GUIDE.zh-CN.md) · [文档目录](docs/README.md) · [更新记录](CHANGELOG.md)

## 下载与升级

[1.0.4](https://github.com/mxh110708/may-vps-manager/releases/tag/v1.0.4) 提供 Windows amd64 安装器和便携 ZIP，均自带 .NET、WinUI 和配置转换运行时。请对照同次发行的 `SHA256SUMS.txt` 核验下载文件。

| 现有环境 | 启动前先做什么 |
| --- | --- |
| 首次使用 | 选择长期使用的程序目录。启动后在「设置 → 私人归档」确认数据位置。 |
| Manager 1.0.0 | **先完整备份并离线迁移实例计划、状态和引用。** 保留程序路径，按[升级检查表](docs/MAINTENANCE.zh-CN.md#从旧版本升级)核对，禁止新旧程序交替写同一份归档。 |
| May VPS Deploy | 单独安装 Manager，保留旧程序和归档。应用标识、凭据保护与远端事务均有变化，不能靠改名接管。参见[私人归档与恢复](docs/USER-GUIDE.zh-CN.md#私人归档与恢复)。 |

## 支持范围

| 环境 | 覆盖范围 |
| --- | --- |
| 控制端 | Windows 10 2004 及以上或 Windows 11，amd64。 |
| 受管 VPS | 正式基线为 Debian 12／13 amd64。预构建 BBR 内核只适用于该范围。 |
| 扩展平台 | Ubuntu 24.04 LTS amd64、Debian 12／13 ARM64 的指定组件经过单独验证。安装前核对[试验范围和限制](docs/NETWORK-EXTENSIONS.zh-CN.md)。 |
| 监控 | [监控清单](config/may-monitor.json)固定 Server 0.1.2 与 Agent 0.1.1 的 Linux amd64 附件，Web 随 Server 提供。 |
| 客户端校验 | [固定版本](config/versions.json)包含 sing-box 1.14.8 与 May Core 1.14.8-may.1，和 Route 桌面版独立维护。 |

升级应用不会自动更改 VPS、切换代理或重新加载客户端配置。

## 从任务开始

| 你想做什么 | 从哪里开始 | 先确认什么 |
| --- | --- | --- |
| 先试用，不操作服务器 | [配置设计 → 创建方案 → 手动添加](docs/USER-GUIDE.zh-CN.md#只试配置设计) | 使用示例节点和全新输出目录。生成与校验会保存本地方案，导出前可以取消。 |
| 新建或接管服务器 | 部署 → 新机或已有实例 | 已有业务先核对布局、SSH 身份和恢复入口。 |
| 修改某个组件 | 实例 → 选择受管对象 | 先看运维资源里的引用关系，再审阅影响和恢复范围。 |
| 查一条路径为何失败 | 线路诊断 → 选择已保存方案、入口和可选落地 | 检测的是选定路径，实际客户端当前选择需另外核对。 |
| 维护监控 | [实例维护](docs/MONITOR-OPERATIONS.zh-CN.md) | 安装或升级 Server／Agent，检查身份和连续上报。「监测」用于只读查看。 |
| 为他人交付文件 | [使用者与授权](docs/LOCAL-ACCESS.zh-CN.md) | 先选定独立身份、权限和交付范围，再生成个人文件。 |
| 上次执行中断 | [任务记录与恢复](docs/MAINTENANCE.zh-CN.md#确认丢失与取消) | 先确认远端是否已生效，避免重复执行。 |

## 能做什么

| 工作 | 能力与边界 |
| --- | --- |
| 实例生命周期 | 新机部署、受支持布局的已有实例接入、SSH 身份核对、健康审计、维护、恢复与退役。 |
| 代理入站 | Reality、AnyTLS、SS2022、Hysteria2、TUIC v5 及限定 XHTTP 组合；独立管理监听、用户、证书、出站和恢复范围。 |
| 服务端线路 | TCP／UDP 转发、经 Shadowsocks／SS2022 的 UDP 验收、双地址族 TCP／限定 UDP 前置→中转→落地编排及 WireGuard 双实例通道；不是任意协议的通用多跳控制器。 |
| 客户端配置 | 生成 Clash／Mihomo 和 sing-box 配置；方案、节点来源、地区组、路由分类、固定版本模板、校验、导出差异及变更后的来源复核。 |
| 网络维护 | 测量与建议、fq／BBR 配置、固定预构建 Google BBR v3 内核的显式升级与恢复。 |
| May Monitor | 独立 Server／Agent 生命周期、HTTPS 来源核对、受限只读查看、固定静态主题维护；完整历史、探测和告警管理由监控 Web 提供。 |
| 操作保护 | 先审阅后写入，限定组件快照与恢复，凭据加密归档；连接中断后的确认不明先核对身份和状态，不自动重复执行。 |

Hysteria2、TUIC 和多跳 UDP 的可用组合见[配置与线路](docs/CLIENT-AND-LINES.zh-CN.md)。[普通链接分享](docs/CLIENT-AND-LINES.zh-CN.md#小范围离线分享)会交付已有凭据。需要独立撤销或限额时请使用[使用者与授权](docs/LOCAL-ACCESS.zh-CN.md)。强制额度只适用于符合条件的单人专用 AnyTLS TCP 监听。文件由操作者线下交付，Manager 不提供在线订阅或计费平台。

## 安装与首次部署

1. 从本仓库 Release 下载 Windows amd64 安装包或便携 ZIP，并对照同次发行的 `SHA256SUMS.txt`。不要把源码 ZIP 当作应用包。
2. 安装并打开 **May VPS Manager**。安装器默认目录为 `C:\Programs\May VPS Manager`，可选择其他可写目录；更新已有安装时保留原位置。
3. 在「部署」选择新机、接入已有实例或追加安装。准备当前 SSH 密码／私钥、主机指纹及服务商恢复控制台。需要跳板时先核对[管理跳板和 IPv6 验收路径](docs/USER-GUIDE.zh-CN.md#指定管理跳板和-ipv6-验收路径)。已有业务的机器先只读检查，不能当作干净新机。
4. 审阅实例、监听、协议、证书、白名单、影响范围、归档位置及验收步骤后执行。
5. 任务成功后核对实际服务与真实协议连接；到「配置设计」生成并校验候选，再审阅导出到自己的权威配置文件。

完整步骤、预期结果和失败处理见[桌面使用手册](docs/USER-GUIDE.zh-CN.md)。浏览表单和生成本地候选不等于已部署或已发布配置。

## 项目如何配合

- **Manager** 操作服务器并保存私人运维档案；关闭桌面不应停止已部署服务。
- [**May Monitor**](https://github.com/mxh110708/may-monitor-server) 负责采集、历史、探测与告警；[May Status](https://github.com/mxh110708/may-monitor-theme-status) 是其公开展示主题。
- [**May Route**](https://github.com/mxh110708/may-route-desktop) 在 Windows 使用代理配置、接管流量并按实际使用入口进行故障切换。监控告警不会自动授予 Manager 或 Route 改路由的权限。

## 文档阅读顺序

| 需要做什么 | 文档 |
| --- | --- |
| 第一次安装和接入实例 | [桌面使用手册](docs/USER-GUIDE.zh-CN.md) |
| 生成配置、搭建转发和多跳线路 | [配置与线路](docs/CLIENT-AND-LINES.zh-CN.md) |
| 升级、备份、恢复和排错 | [维护手册](docs/MAINTENANCE.zh-CN.md) |
| 安装或维护监控 | [May Monitor 运维](docs/MONITOR-OPERATIONS.zh-CN.md)、[独立检查](docs/MONITOR-WATCHDOG.zh-CN.md) |
| 构建和修改源码 | [开发与验证](docs/DEVELOPMENT.zh-CN.md) |
| 查具体轮次的验证证据 | [历史记录索引](docs/HISTORY.md)、[更新记录](CHANGELOG.md) |

## 数据与反馈

桌面版私人数据默认位于当前用户的 `%USERPROFILE%\VPS-Archives\Manager\<程序路径摘要>\data`，包含实例、加密凭据、方案、恢复材料和任务记录。不要把它当作可重建缓存，也不要将 DPAPI 加密文件当作可跨用户直接搬运的明文备份。外部 root 密码、私钥和 Cloudflare 令牌应在各自私密位置管理，不能放入仓库或公开问题截图。

反馈请附应用版本、Windows 和远端系统版本、操作入口、阶段、错误代码及脱敏日志。服务启动、配置解析、隔离测试、真实连接与长测分别证明不同事情；本项目不承诺所有机器都有相同资源占用或线路质量。

第三方材料见[组件授权说明](vendor/test-cores/windows-amd64/THIRD-PARTY-NOTICES.md)及各随附许可；本仓库未单独提供项目根许可证文件，不把第三方许可当作整个项目的授权声明。贡献或运维前阅读[安全边界](docs/SECURITY.md)。
