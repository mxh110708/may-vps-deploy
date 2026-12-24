# May VPS Manager 历史与专题记录

当前使用步骤见[文档目录](README.md)，发行边界见[更新记录](../CHANGELOG.md)。Deploy 名称、旧目录和“未发布”等字样描述记录形成时的状态。

## 版本与阶段

- **1.0.x** 进入独立维护。参考[升级检查表](MAINTENANCE.zh-CN.md#从旧版本升级)、[监控运维](MONITOR-OPERATIONS.zh-CN.md)及[组件清单](../config/may-monitor.json)。
- **产品重构** 包含[计划](DEPLOY-PRODUCT-PLAN.zh-CN.md)、[S1](DEPLOY-S1-ACCEPTANCE.zh-CN.md)、[S2](DEPLOY-S2-ACCEPTANCE.zh-CN.md)、[S3–S8](DEPLOY-S3-S8-ACCEPTANCE.zh-CN.md)及[系统审计](DEPLOY-SYSTEM-AUDIT.zh-CN.md)。
- **设计依据** 包含[初期设计](FLYX-DESIGN-REVIEW-2026-10-20.zh-CN.md)、[路线图](DEPLOY-ROADMAP-2026-10-24.zh-CN.md)、[阶段对照](CAPABILITIES-AND-FLYX-2026-11-16.zh-CN.md)、[架构审计](DEPLOY-AUDIT-2026-12-10.zh-CN.md)与[最终对照](FLYX-FINAL-COMPARISON.zh-CN.md)。
- **0.9.x** 见[历史首页](HISTORICAL-README-2026-10-27.zh-CN.md)、[0.9.43 验收](TESTING-0.9.43.zh-CN.md)、[1.14.8 核心同步](UPSTREAM-SING-BOX-1.14.8-2026-12-10.zh-CN.md)及[后期专项索引](README.md#按开发轮次查找专项记录)。

## 早期记录

2026-11-14：[第38轮客户端模板库](CLIENT-TEMPLATES-ROUND-38-2026-11-14.zh-CN.md)完成，主线第33至38轮汇总为 v0.9.42。该次发行范围以[版本检查](TESTING-0.9.42.zh-CN.md)为准；下方旧记录保留各轮实施时的状态与证据，不表示仍未发行。

2026-11-14：[第37轮线路诊断工作台](ROUTE-DIAGNOSTICS-ROUND-37-2026-11-14.zh-CN.md)集中分段、协议、出口、失败阶段和May Monitor旁证，独立保存按同条件比较的加密历史；无周期任务或生产变更，未推送／发行／安装。

2026-11-13：[第36轮转发主备](FORWARD-TARGET-GROUPS-ROUND-36-2026-11-13.zh-CN.md)增加明确主／备、VPS健康确认、连续恢复及原组件恢复；源码未推送／发行／安装，权重与负载仍待实际需求。

2026-11-13：[第35轮 XHTTP 下一跳](SERVER-XHTTP-ROUND-35-2026-11-13.zh-CN.md)补齐固定 Xray 投影、上下行身份、默认及分类去向、实际验证和局部恢复；源码未推送／发行／安装。

2026-11-13：[第34轮应用 UDP 分类](APPLICATION-UDP-ROUND-34-2026-11-13.zh-CN.md)补齐协议范围选择、固定分类复用、默认与例外数据报验证及局部恢复；未推送／发行／安装。

2026-11-12：[第33轮托管证书](CERTIFICATES-ROUND-33-2026-11-12.zh-CN.md)将申请、VPS 自动续期、共享入站部署、授权维护与恢复接入独立资源。当前未推送／发行／安装；验证边界见本轮记录。

2026-11-03：[第三十一轮证书与运维资源总览](OPERATIONS-RESOURCES-ROUND-31-2026-11-03.zh-CN.md)接入到期、归档／核验来源、共享和间接使用者及准确维护入口；源码与隔离验收完成，未推送／发行／安装。

2026-11-02：第三十轮增加两个相邻 WireGuard 段、两个独立槽位、明确端口映射和限定 PROXY 输出；实现与证据以[本轮记录](FORWARDING-WIREGUARD-ROUND-30-2026-11-02.zh-CN.md)为准，未推送／发行／安装。

这些文件保留各轮实现、版本和验收证据。日期、候选状态、已知缺口、旧品牌及旧菜单按当时事实解释，不作为当前安装步骤。历史报告里的「本轮不发布」「尚未迁移」不代表今天仍未发行；也不能把后来的修复倒写成早期测试已通过。

当前教程从[文档目录](README.md)进入。未注明当前维护状态的专题按历史／技术参考阅读；原始 M5 样本与异常说明不因文档重构改变。

| 记录 | 原文件 |
| --- | --- |
| [第二十九轮：常用服务器下一跳（未发行）](SERVER-STREAM-NEXT-HOPS-ROUND-29-2026-11-02.zh-CN.md) | `SERVER-STREAM-NEXT-HOPS-ROUND-29-2026-11-02.zh-CN.md` |
| [第二十八轮：独立入站策略（未发行）](INBOUND-POLICY-ROUND-28-2026-11-02.zh-CN.md) | `INBOUND-POLICY-ROUND-28-2026-11-02.zh-CN.md` |
| [第二十七轮：分享与客户端输出往返](CLIENT-OUTPUT-ROUND-27-2026-11-02.zh-CN.md) | `CLIENT-OUTPUT-ROUND-27-2026-11-02.zh-CN.md` |
| [第二十六轮：服务器分类规则与版本恢复（v0.9.40）](SERVER-RULESETS-ROUND-26-2026-11-01.zh-CN.md) | `SERVER-RULESETS-ROUND-26-2026-11-01.zh-CN.md` |
| [第二十五轮：来源与跨方案同步（v0.9.40）](SOURCE-SYNC-ROUND-25-2026-11-01.zh-CN.md) | `SOURCE-SYNC-ROUND-25-2026-11-01.zh-CN.md` |
| [追加功能：共享实例的多线路管理（此前误标25，v0.9.40）](SHARED-CHAINS-ROUND-25-2026-11-01.zh-CN.md) | `SHARED-CHAINS-ROUND-25-2026-11-01.zh-CN.md` |
| [第二十四轮：WireGuard 接入跨实例线路（v0.9.40）](CHAIN-WIREGUARD-ROUND-24-2026-11-01.zh-CN.md) | `CHAIN-WIREGUARD-ROUND-24-2026-11-01.zh-CN.md` |
| [第二十三轮：节点组复用与输出一致性](CLIENT-GROUPS-ROUND-23-2026-10-30.zh-CN.md) | `CLIENT-GROUPS-ROUND-23-2026-10-30.zh-CN.md` |
| [第二十二轮：WireGuard 实例间加密通道](WIREGUARD-ROUND-22-2026-10-30.zh-CN.md) | `WIREGUARD-ROUND-22-2026-10-30.zh-CN.md` |
| [第二十一轮：双地址族 TCP 与限定 UDP 编排](CHAIN-ROUND-21-2026-10-30.zh-CN.md) | `CHAIN-ROUND-21-2026-10-30.zh-CN.md` |
| [第二十轮：完整 XHTTP 客户端与配套流程](XHTTP-ROUND-20-2026-10-29.zh-CN.md) | `XHTTP-ROUND-20-2026-10-29.zh-CN.md` |
| [第十九轮：VLESS TLS／Reality XHTTP](XHTTP-ROUND-19-2026-10-29.zh-CN.md) | `XHTTP-ROUND-19-2026-10-29.zh-CN.md` |
| [第十八轮：外部 WS／gRPC 节点兼容](CLIENT-STREAMS-ROUND-18-2026-10-29.zh-CN.md) | `CLIENT-STREAMS-ROUND-18-2026-10-29.zh-CN.md` |
| [第十七轮：服务器 Hysteria2／TUIC 下一跳](SERVER-QUIC-ROUND-17-2026-10-28.zh-CN.md) | `SERVER-QUIC-ROUND-17-2026-10-28.zh-CN.md` |
| [校园、学术数据库与业务分类审查](ACADEMIC-ROUTING-AUDIT-2026-10-23.zh-CN.md) | `ACADEMIC-ROUTING-AUDIT-2026-10-23.zh-CN.md` |
| [审计修复与隔离升级验证（2026-10-01）](AUDIT-FIXES-2026-10-01.zh-CN.md) | `AUDIT-FIXES-2026-10-01.zh-CN.md` |
| [应用后台实测接口（B 方案）](BACKGROUND-TESTING.zh-CN.md) | `BACKGROUND-TESTING.zh-CN.md` |
| [May 全新安装迁移（2026-10-20）](BRAND-MIGRATION-2026-10-20.zh-CN.md) | `BRAND-MIGRATION-2026-10-20.zh-CN.md` |
| [入口与落地出口的城市命名](CITY-NAMING-2026-10-19.zh-CN.md) | `CITY-NAMING-2026-10-19.zh-CN.md` |
| [旧命令行流程参考](CLI-REFERENCE.zh-CN.md) | `CLI-REFERENCE.zh-CN.md` |
| [第二轮：输出规则、客户端能力与订阅来源](CLIENT-OUTPUT-ROUND-2-2026-10-20.zh-CN.md) | `CLIENT-OUTPUT-ROUND-2-2026-10-20.zh-CN.md` |
| [配置设计第一轮：外部节点、连接关系与轻量诊断](CLIENT-ROUTES-ROUND-1-2026-10-20.zh-CN.md) | `CLIENT-ROUTES-ROUND-1-2026-10-20.zh-CN.md` |
| [第七轮：分享链接导出](CLIENT-SHARE-ROUND-7-2026-10-21.zh-CN.md) | `CLIENT-SHARE-ROUND-7-2026-10-21.zh-CN.md` |
| [组件与客户端兼容基线（2026-10-01 修订）](COMPATIBILITY-2026-09-30.zh-CN.md) | `COMPATIBILITY-2026-09-30.zh-CN.md` |
| [追加安装、部署过程与配置设计](COMPONENT-INSTALLATION-2026-10-08.zh-CN.md) | `COMPONENT-INSTALLATION-2026-10-08.zh-CN.md` |
| [May Deploy 主线路线图与进度纠正](DEPLOY-ROADMAP-2026-10-24.zh-CN.md) | `DEPLOY-ROADMAP-2026-10-24.zh-CN.md` |
| [v0.9.2 部署体验修正](DEPLOYMENT-FIXES-2026-10-08.zh-CN.md) | `DEPLOYMENT-FIXES-2026-10-08.zh-CN.md` |
| [v0.9.0 桌面交互调整：2026-10-07](DESKTOP-ADJUSTMENTS-2026-10-07.zh-CN.md) | `DESKTOP-ADJUSTMENTS-2026-10-07.zh-CN.md` |
| [C# 桌面重构与平台边界](DOTNET-ARCHITECTURE.zh-CN.md) | `DOTNET-ARCHITECTURE.zh-CN.md` |
| [节点拖动排序修正记录](DRAG-REORDER-FOLLOWUP-2026-10-09.zh-CN.md) | `DRAG-REORDER-FOLLOWUP-2026-10-09.zh-CN.md` |
| [FlyX 功能设计对照与 May Deploy 扩展建议](FLYX-DESIGN-REVIEW-2026-10-20.zh-CN.md) | `FLYX-DESIGN-REVIEW-2026-10-20.zh-CN.md` |
| [第十一轮：转发节点接入配置设计与真实生命周期验证](FORWARDED-NODES-ROUND-11-2026-10-23.zh-CN.md) | `FORWARDED-NODES-ROUND-11-2026-10-23.zh-CN.md` |
| [Google BBR v3 固定预编译包验证](GOOGLE-BBR-PREBUILT-2026-10-16.zh-CN.md) | `GOOGLE-BBR-PREBUILT-2026-10-16.zh-CN.md` |
| [Google 官方 BBR v3 源码适配与验证](GOOGLE-BBR-SOURCE-2026-10-15.zh-CN.md) | `GOOGLE-BBR-SOURCE-2026-10-15.zh-CN.md` |
| [首页历史内容存档](HISTORICAL-README-2026-10-27.zh-CN.md) | `HISTORICAL-README-2026-10-27.zh-CN.md` |
| [Hugging Face Hub 与下载 CDN 的路由分类修复](HUGGINGFACE-RESEARCH-ROUTING-2026-10-22.zh-CN.md) | `HUGGINGFACE-RESEARCH-ROUTING-2026-10-22.zh-CN.md` |
| [原计划第十四轮：Hysteria2 部署与维护闭环](HYSTERIA2-ROUND-14-2026-10-25.zh-CN.md) | `HYSTERIA2-ROUND-14-2026-10-25.zh-CN.md` |
| [第十五轮：Hysteria2 分享与端口跳跃（v0.9.40）](HYSTERIA2-ROUND-15-2026-10-28.zh-CN.md) | `HYSTERIA2-ROUND-15-2026-10-28.zh-CN.md` |
| [第十六轮：TUIC v5 独立入站（v0.9.40）](TUIC-ROUND-16-2026-10-28.zh-CN.md) | `TUIC-ROUND-16-2026-10-28.zh-CN.md` |
| [原定第十三轮：通用多入站资源模型](INBOUND-MODEL-ROUND-13-2026-10-25.zh-CN.md) | `INBOUND-MODEL-ROUND-13-2026-10-25.zh-CN.md` |
| [交互维护与回归约定](INTERACTION-MAINTENANCE.md) | `INTERACTION-MAINTENANCE.md` |
| [Komari 旧备份 Linux 隔离补测](KOMARI-LINUX-SUPPLEMENT-2026-10-11.zh-CN.md) | `KOMARI-LINUX-SUPPLEMENT-2026-10-11.zh-CN.md` |
| [维护与记录调整 · v0.9.3](MAINTENANCE-ADJUSTMENTS-2026-10-08.zh-CN.md) | `MAINTENANCE-ADJUSTMENTS-2026-10-08.zh-CN.md` |
| [监控支线 M3：独立 HTTPS 接入与单节点试迁移验收](MAY-MONITOR-ACCESS-ROUND-14-2026-10-24.zh-CN.md) | `MAY-MONITOR-ACCESS-ROUND-14-2026-10-24.zh-CN.md` |
| [监控支线 M2：May Monitor 生命周期与逐步迁移](MAY-MONITOR-LIFECYCLE-ROUND-13-2026-10-24.zh-CN.md) | `MAY-MONITOR-LIFECYCLE-ROUND-13-2026-10-24.zh-CN.md` |
| [最低 PowerShell 运行环境验证](MINIMUM-POWERSHELL-2026-10-01.zh-CN.md) | `MINIMUM-POWERSHELL-2026-10-01.zh-CN.md` |
| [May VPS Deploy 模块与内部结构](MODULES.md) | `MODULES.md` |
| [May Monitor 首阶段收尾](MONITOR-CLOSEOUT-2026-10-27.zh-CN.md) | `MONITOR-CLOSEOUT-2026-10-27.zh-CN.md` |
| [May Monitor 自主维护与审计边界](MONITOR-FORK-PLAN-2026-10-23.zh-CN.md) | `MONITOR-FORK-PLAN-2026-10-23.zh-CN.md` |
| [May Monitor M4／M5 实现与验收](MONITOR-M4-M5-2026-10-25.zh-CN.md) | `MONITOR-M4-M5-2026-10-25.zh-CN.md` |
| [May Monitor M6／M7：线路告警与日常界面](MONITOR-M6-M7-2026-10-26.zh-CN.md) | `MONITOR-M6-M7-2026-10-26.zh-CN.md` |
| [May Monitor M8／M9：生产接管、主题与维护交接](MONITOR-M8-M9-2026-10-26.zh-CN.md) | `MONITOR-M8-M9-2026-10-26.zh-CN.md` |
| [May Monitor 迁移后清理与配套发行](MONITOR-MIGRATION-CLEANUP-2026-10-26.zh-CN.md) | `MONITOR-MIGRATION-CLEANUP-2026-10-26.zh-CN.md` |
| [监控支线 M1：May Monitor 只读指标接入](MONITOR-READ-ROUND-12-2026-10-24.zh-CN.md) | `MONITOR-READ-ROUND-12-2026-10-24.zh-CN.md` |
| [May Monitor 监控支线后续计划](MONITOR-ROADMAP-2026-10-25.zh-CN.md) | `MONITOR-ROADMAP-2026-10-25.zh-CN.md` |
| [监控快照新鲜度异常：隔离复现与修正验证](MONITOR-SNAPSHOT-ANOMALY-2026-10-26.zh-CN.md) | `MONITOR-SNAPSHOT-ANOMALY-2026-10-26.zh-CN.md` |
| [监控归档与只读状态核对](MONITORING-ARCHIVE-SUPPLEMENT.zh-CN.md) | `MONITORING-ARCHIVE-SUPPLEMENT.zh-CN.md` |
| [落地 IPv4 / IPv6 出站选择](NETWORK-EGRESS-2026-10-15.zh-CN.md) | `NETWORK-EGRESS-2026-10-15.zh-CN.md` |
| [改名后代码审计](POST-RENAME-AUDIT-2026-10-20.zh-CN.md) | `POST-RENAME-AUDIT-2026-10-20.zh-CN.md` |
| [第四轮：Reality 固定下一跳与链路维护](REALITY-OUTBOUND-ROUND-4-2026-10-21.zh-CN.md) | `REALITY-OUTBOUND-ROUND-4-2026-10-21.zh-CN.md` |
| [May VPS Deploy v0.9.37](RELEASE-0.9.37.zh-CN.md) | `RELEASE-0.9.37.zh-CN.md` |
| [下拉选项滚动防误选](SELECTION-SCROLL-2026-10-15.zh-CN.md) | `SELECTION-SCROLL-2026-10-15.zh-CN.md` |
| [第五轮：服务器 TCP 域名与网段分流](SERVER-DESTINATION-RULES-ROUND-5-2026-10-21.zh-CN.md) | `SERVER-DESTINATION-RULES-ROUND-5-2026-10-21.zh-CN.md` |
| [第六轮：服务器 TCP 多落地分流](SERVER-MULTI-HOP-ROUND-6-2026-10-21.zh-CN.md) | `SERVER-MULTI-HOP-ROUND-6-2026-10-21.zh-CN.md` |
| [第三轮：服务器侧固定下一跳](SERVER-OUTBOUND-ROUND-3-2026-10-21.zh-CN.md) | `SERVER-OUTBOUND-ROUND-3-2026-10-21.zh-CN.md` |
| [第十二轮：跨实例 TCP 前置、中转与落地](TCP-CHAIN-ROUND-12-2026-10-24.zh-CN.md) | `TCP-CHAIN-ROUND-12-2026-10-24.zh-CN.md` |
| [第八轮：独立 TCP 端口转发](TCP-FORWARDING-ROUND-8-2026-10-21.zh-CN.md) | `TCP-FORWARDING-ROUND-8-2026-10-21.zh-CN.md` |
| [v0.9.10 Tunnel 连接流程、后台实测与节点排序修正](TESTING-0.9.10.zh-CN.md) | `TESTING-0.9.10.zh-CN.md` |
| [v0.9.11 窗口启动、节点拖动与补充实测](TESTING-0.9.11.zh-CN.md) | `TESTING-0.9.11.zh-CN.md` |
| [v0.9.12 空白系统部署与重启实测](TESTING-0.9.12.zh-CN.md) | `TESTING-0.9.12.zh-CN.md` |
| [v0.9.13 IPv6、证书与恢复补测](TESTING-0.9.13.zh-CN.md) | `TESTING-0.9.13.zh-CN.md` |
| [v0.9.14 部署中断、令牌与升级补测](TESTING-0.9.14.zh-CN.md) | `TESTING-0.9.14.zh-CN.md` |
| [v0.9.15 网络采集、配置与恢复实测](TESTING-0.9.15.zh-CN.md) | `TESTING-0.9.15.zh-CN.md` |
| [v0.9.16 BBR v3 与时间设置实测](TESTING-0.9.16.zh-CN.md) | `TESTING-0.9.16.zh-CN.md` |
| [v0.9.17 内核检查兼容性与时间提示修复](TESTING-0.9.17.zh-CN.md) | `TESTING-0.9.17.zh-CN.md` |
| [v0.9.18 组件版本维护与 Debian 13 补测](TESTING-0.9.18.zh-CN.md) | `TESTING-0.9.18.zh-CN.md` |
| [v0.9.19 安装版本选择与网络流程补测](TESTING-0.9.19.zh-CN.md) | `TESTING-0.9.19.zh-CN.md` |
| [v0.9.20 跨功能边界修复与回归](TESTING-0.9.20.zh-CN.md) | `TESTING-0.9.20.zh-CN.md` |
| [v0.9.21 全局审查与修复](TESTING-0.9.21.zh-CN.md) | `TESTING-0.9.21.zh-CN.md` |
| [v0.9.22 配置策略与丢包优先调优](TESTING-0.9.22.zh-CN.md) | `TESTING-0.9.22.zh-CN.md` |
| [v0.9.23 方向与证据驱动的网络调优](TESTING-0.9.23.zh-CN.md) | `TESTING-0.9.23.zh-CN.md` |
| [v0.9.24 双向、双栈与总预算验证](TESTING-0.9.24.zh-CN.md) | `TESTING-0.9.24.zh-CN.md` |
| [v0.9.25 实例发现边界修复](TESTING-0.9.25.zh-CN.md) | `TESTING-0.9.25.zh-CN.md` |
| [v0.9.34 配置与链路扩展验证](TESTING-0.9.34.zh-CN.md) | `TESTING-0.9.34.zh-CN.md` |
| [v0.9.35 转发与客户端分流验证](TESTING-0.9.35.zh-CN.md) | `TESTING-0.9.35.zh-CN.md` |
| [May VPS Deploy v0.9.36 发行范围与验证](TESTING-0.9.36.zh-CN.md) | `TESTING-0.9.36.zh-CN.md` |
| [v0.9.7 后台实测记录](TESTING-0.9.7.zh-CN.md) | `TESTING-0.9.7.zh-CN.md` |
| [v0.9.8 多选追加、排序与托盘验证](TESTING-0.9.8.zh-CN.md) | `TESTING-0.9.8.zh-CN.md` |
| [v0.9.9 AnyTLS/ECH 后台实测](TESTING-0.9.9.zh-CN.md) | `TESTING-0.9.9.zh-CN.md` |
| [第九轮：独立 UDP 端口转发](UDP-FORWARDING-ROUND-9-2026-10-21.zh-CN.md) | `UDP-FORWARDING-ROUND-9-2026-10-21.zh-CN.md` |
| [第十轮：UDP 转发的 Shadowsocks／SS2022 验收](UDP-PROXY-ROUND-10-2026-10-23.zh-CN.md) | `UDP-PROXY-ROUND-10-2026-10-23.zh-CN.md` |
| [本轮升级验收记录](UPGRADE-VERIFICATION-2026-09-09.md) | `UPGRADE-VERIFICATION-2026-09-09.md` |
| [方案工作台与事务恢复](WORKBENCH-AND-RECOVERY.zh-CN.md) | `WORKBENCH-AND-RECOVERY.zh-CN.md` |

- [第二十三轮：节点组与导出一致性](CLIENT-GROUPS-ROUND-23-2026-10-30.zh-CN.md)，纳入 v0.9.39；各旧轮次的原始验证记录保留当时范围。
