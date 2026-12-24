# May VPS Manager

A Windows application for deploying and maintaining VPS services, managing multi-host routes, exporting Mihomo and sing-box configurations, and operating May Monitor. Review each plan before applying it and verify the actual service before closing the task.

[简体中文](README.md) · [Download](https://github.com/mxh110708/may-vps-manager/releases/latest) · [Walkthrough](docs/USER-GUIDE.en.md) · [Documentation](docs/README.md) · [Changes](CHANGELOG.md)

## Install or upgrade

[Version 1.0.4](https://github.com/mxh110708/may-vps-manager/releases/tag/v1.0.4) ships a Windows amd64 installer and portable ZIP. Verify the asset against `SHA256SUMS.txt` from that release. Both packages include .NET, WinUI and the configuration helper runtime.

| Starting point | First step |
| --- | --- |
| New installation | Choose a persistent application directory and check the private archive location in Settings. |
| Manager 1.0.0 | **Back up the archive and migrate plans, state files and references offline before switching versions.** Keep the application path. Follow the [upgrade checklist](docs/USER-GUIDE.en.md#upgrade-and-archive-ownership). |
| May VPS Deploy | Install Manager in a separate directory. Keep the previous application, archive and recovery materials. Its credentials and transaction identities require separate verification. |

## Platforms and pinned components

- The controller runs on Windows 10 version 2004 or later and Windows 11, amd64.
- Debian 12/13 amd64 is the primary target. Prebuilt BBR kernels are limited to this platform. Ubuntu 24.04 LTS amd64 and Debian 12/13 ARM64 have [limited experimental coverage](docs/NETWORK-EXTENSIONS.zh-CN.md).
- The [monitor manifest](config/may-monitor.json) pins Server 0.1.2 and Agent 0.1.1 for Linux amd64. Server includes Web. The optional public theme is pinned separately.
- [Client validation](config/versions.json) uses fixed versions including sing-box 1.14.8 and May Core 1.14.8-may.1. The desktop Route release can use a different revision.

## Choose a workflow

| Goal | Workflow |
| --- | --- |
| Try configuration design locally | Create a scheme, add sample nodes, generate and validate a candidate, then review the destination. Exporting files does not reload a client. |
| Deploy or adopt a VPS | Verify the SSH host key and rescue access. Inspect existing hosts before accepting a supported layout. Review listeners, firewall rules, credentials and recovery scope. |
| Maintain services and routes | Inspect shared dependencies before changing individual inbounds, certificates, forwarding, WireGuard links or network settings. Verify real traffic through each affected path. |
| Share access | Use [individual grants](docs/LOCAL-ACCESS.zh-CN.md) for separate identities. Enforced budgets require an eligible dedicated single-user AnyTLS TCP listener. Deliver files privately and offline. |
| Investigate a failed path | Run Route Diagnostics on an explicit entry and optional landing. Check the real client's rules and exit separately. |
| Recover an interrupted task | Reconcile its identity and remote state first. Restore only the affected component. |

[May Monitor](https://github.com/mxh110708/may-monitor-server) collects metrics, runs probes and evaluates alerts independently. Use instance maintenance for Server and Agent changes, and scoped read credentials for the monitoring view. [May Route](https://github.com/mxh110708/may-route-desktop) loads the exported profile and handles traffic capture and failover. Updating Manager does not upgrade either deployed services or the client.

## Data and support

The default archive is `%USERPROFILE%\VPS-Archives\Manager\<application-path-hash>\data`. Back up the data and its locator together. DPAPI depends on the original Windows protection context. Keep credentials, profiles, backups and full logs private.

Include the controller version, target OS, operation stage, error code and redacted evidence in reports. See [security](docs/SECURITY.md), [development](docs/DEVELOPMENT.zh-CN.md) and [third-party notices](vendor/test-cores/windows-amd64/THIRD-PARTY-NOTICES.md). Component licenses apply to their respective materials.
