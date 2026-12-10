# sing-box 1.14.8 配套同步

2026-12-10，Deploy 0.9.44 的官方核心更新为 [sing-box v1.14.8](https://github.com/SagerNet/sing-box/releases/tag/v1.14.8)。官方 latest API 确认为正式版，非 draft、非 prerelease，源码提交为 `b5576563db0e9cd475f2140d40c269e99dab0085`。

| 资产 | SHA-256 |
| --- | --- |
| `sing-box-1.14.8-linux-amd64.tar.gz` | `6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7` |
| `sing-box-1.14.8-linux-arm64.tar.gz` | `26f6c5b2d0b5aa6d7397e55dfe594bdcd4cdb2a40e196bbe01c2acacd111fd70` |
| `sing-box-1.14.8-windows-amd64.zip` | `2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6` |

安装源固定在 `config/versions.json`；Windows 官方和 May XHTTP 校验核心各自固定在 `vendor/test-cores/windows-amd64/checksums.json`。May Core 使用配套 `1.14.8-may.1`，附完整对应 CLI 源码、提交、逐文件清单、Go 1.26.11 和编译参数，不用官方核心冒充 XHTTP 支持。

客户端基础模板仍使用原 ID，新建内置修订3。既有私人不可变修订不覆盖，用户方案不自动改用新修订；核心依赖变化后按原流程派生和审阅。公共规则快照、Mihomo 版本及其数据不随本次核心同步滚动更新。

核心、模板、导出和地址族兼容性检查使用隔离候选；安装包、源码推送和正式发行分别验收。本次不连接 VPS、不升级服务器服务、不重新导入客户端或改动系统代理／TUN，也不建立定时任务。

## 本地兼容性验证

| 检查 | 结果 |
| --- | --- |
| 官方及 May 核心、Mihomo 解析生成配置与本地规则 | 通过 |
| sing-box 与 Mihomo 实际分流 | 各 16 个场景通过 |
| 生成的 sing-box 服务端配置 | 官方 1.14.8 检查通过 |
| 客户端兼容性 Python 测试 | 8 项通过 |
| 模板不可变修订、依赖锁定、派生审阅及恢复 | 45 项断言通过 |
| 地址族、首选地址失败回退、代理 detour 与重启 | 26 个实际核心场景通过 |
| 八种应用协议的双客户端 TCP／UDP、分类恢复 | 306 项断言通过，非 model-only |

八种协议为 Shadowsocks2022、AnyTLS、Hysteria2、TUIC、Reality、XHTTP TLS、XHTTP Reality 和 XHTTP H3。上述运行验证仅使用隔离本地服务，不表示公网质量或生产 VPS 迁移已经验证。NuGet 漏洞数据源当次不可达，测试与构建使用锁定的缓存依赖；这不构成新的漏洞审计结论。

正式安装包仍执行原有文件清单、内置运行环境、内核对应源码和无敏感信息检查；远端 Actions 按现有依赖变更策略执行，并在正式发布前单独核对目标提交及附件摘要。本次不调整工作流或扩展第 46 轮以后已取消的计划。
