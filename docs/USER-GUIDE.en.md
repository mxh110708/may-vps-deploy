# May VPS Manager desktop walkthrough

Use the [platform table](../README.en.md#platforms-and-pinned-components) before choosing a host. For the full navigation and task details, see the [Chinese manual](USER-GUIDE.zh-CN.md).

## Upgrade and archive ownership

1. In Settings, locate the active private archive. Resolve outstanding tasks before moving it. Close all writers and back up both the complete data directory and `archive-location.private.json` in the profile locator directory.
2. When moving from **May VPS Deploy**, install Manager separately. Keep the old installation, verify credentials and host ownership, and reconcile any outstanding remote transactions. Renaming files cannot transfer the old product identity.
3. For **Manager 1.0.0 to 1.0.1 or later**, keep the application path and Windows account. In an offline copy, migrate `deployment-plan.json` to `instance-plan.json` and `deployment-state.json` to `instance-state.json`, including references. Leave existing new-format archives intact. If both formats occur, stop and verify ownership. Never edit encrypted credentials or checksums to make them pass.
4. Verify the selected directory, instances, plans, SSH trust, protected data and pending transactions before making remote changes. Keep the untouched backup with its original application. Avoid running both versions against the same archive.

## Access and monitoring

Use [individual grants](LOCAL-ACCESS.zh-CN.md) when recipients need distinct identities. An exported link carries real credentials. Removing a file does not revoke them. Enforced quotas require a dedicated eligible AnyTLS TCP listener.

For [May Monitor](MONITOR-OPERATIONS.zh-CN.md), use instance maintenance to install or upgrade the Server and Agents. Register each node first. Check the installation UUID, node UUID and advancing report times across at least three online observations. In-place upgrades retain managed configuration. An intentionally stopped Agent stays stopped. The monitoring page uses a separate scoped read grant.

## Install

Download the installer or portable Windows amd64 ZIP and `SHA256SUMS.txt` from the same Release. Calculate the file hash and compare it with the release record:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '<absolute-path-to-downloaded-installer>'
```

The default installation directory is `C:\Programs\May VPS Manager`. Existing installations keep their location. Extract a portable package to a persistent writable directory before opening `May-VPS-Manager.exe`. Runtime dependencies are bundled; development tools are not desktop prerequisites.

A [management jump host](USER-GUIDE.zh-CN.md#指定管理跳板和-ipv6-验收路径) is optional. A working management connection does not establish the address family or exit of the client path. Verify IPv6 separately when relevant.

## Choose a workflow

| Situation | Workflow |
| --- | --- |
| Fresh dedicated VPS on a supported platform | New deployment, after confirming recovery-console access and absence of unrelated workloads. |
| Existing supported service without a Manager archive | Adopt the existing instance through read-only discovery first. |
| Managed machine needs another component | Instance maintenance / additional installation. |
| A previous operation lost its acknowledgement | Reconcile recovery status before retrying any change. |
| Only client files are needed | Configuration Design; generating candidates does not apply remote changes. |

Prepare current SSH credentials, a verified host fingerprint and the provider's rescue console. A display name is not an SSH identity. Provider security groups and the guest's firewall are separate layers.

## Deploy and accept

1. Fill in the instance and SSH information. Keep source keys unchanged and compare the presented host key with an independent reference where available.
2. Select the components, listeners, trusted sources, users, certificates and outbounds. Shared TCP listeners cannot be active at the same address and port. Hysteria2 needs UDP/QUIC, a certificate matching its SNI and a separately managed authentication password.
3. Review the plan, pinned assets, affected services, archive location, firewall changes and verification steps. Only then apply.
4. Keep the task view open until application or recovery completes. If the connection drops, inspect the recorded transaction and current server state; do not blindly replay it.
5. Verify the new SSH path, actual service/listener ownership and a real request through each affected protocol, user and address family. A TCP connection alone does not prove authentication, UDP or QUIC.
6. In Configuration Design, select the validated source, generate Clash/Mihomo and/or sing-box candidates, run validation, then review export destinations. Loading those files into a client is a separate action.

Hysteria2 rate fields use the client's perspective. Both directions at zero select adaptive BBR; positive rates require both values. Provider UDP rules must also permit the selected listener. See the [protocol implementation and acceptance record](HYSTERIA2-ROUND-14-2026-10-25.zh-CN.md) for limits.

Hysteria2 supports managed port hopping and standard share links. Hopping requires the owned nftables scope and provider rules allowing every UDP port, uses the same service listener and validates each alias. The default interval is 30 seconds; custom intervals require full client configuration export. See the [round 15 instructions](HYSTERIA2-ROUND-15-2026-10-28.zh-CN.md).

## Diagnostics and forwarding

Independent TCP forwarding can [accept PROXY headers from trusted relays](FORWARD-PROXY-RECEIVE-ROUND-42-2026-11-25.zh-CN.md) when explicitly enabled. Verify the relay allowlist, client networks, forwarding format and TLS destination first.

[Route Diagnostics](ROUTE-DIAGNOSTICS-ROUND-37-2026-11-14.zh-CN.md) checks a selected path. Choose a saved scheme and explicit entry/optional landing, review the targets and run a finite check. Segment connectivity, protocol/egress, monitor context and historical quality remain separate. Cancellation retains completed stages; no server or OS proxy configuration is changed.

[Forward target groups](FORWARD-TARGET-GROUPS-ROUND-36-2026-11-13.zh-CN.md) support explicit primary and standby endpoints for independent TCP and UDP forwarding. Set the standby endpoint, failure confirmations and stable recovery interval, review, and accept both targets plus the actual listener. UDP groups require DNS/echo response health; proxy TCP health checks reachability only.

[XHTTP support](SERVER-XHTTP-ROUND-35-2026-11-13.zh-CN.md) adds native VLESS XHTTP next hops for Xray inbounds, including separate download identities and advanced settings. Review both endpoints and verify HTTPS, application UDP and scoped recovery. Original sing-box inbounds reject this next hop.

[Application protocol selection](APPLICATION-UDP-ROUND-34-2026-11-13.zh-CN.md) adds an application-network selector to fixed-role and independent-inbound rules, plus TCP/UDP trial selection. UDP acceptance requires actual datagrams; absent domain metadata follows IP rules or the default. Updating the application does not alter deployed policies.

You can encrypt both adjacent WireGuard segments, map listener and target ports independently, and enable TCP PROXY v1/v2 output. Accept each tunnel first, then select both segments in the chain editor. Consult the [scope and recovery guide](FORWARDING-WIREGUARD-ROUND-30-2026-11-02.zh-CN.md); branch documentation does not prove installed capabilities.

## Versioned client templates

Open Client Templates from Configuration Design. Select a revision, create a new revision or fork a template, then edit its client scope, ports, logging, default mode and optional LAN listener. Advanced editors hold the complete DNS/routing base and regional/business layout. Saving a revision never changes existing schemes.

Save the destination scheme before reviewing application differences. Applying preserves nodes, credentials, subscriptions and export paths, and requires regeneration and selected-core validation before export. Use Application Records and Restore to review a scoped return to the previous base. Later base edits or changed original source files block restoration. See the [full template guide](CLIENT-TEMPLATES-ROUND-38-2026-11-14.zh-CN.md) for limits and recovery.

## Independent-inbound policies

Open the ordered policy editor below the default outbound in independent-inbound management. Select existing outbound resources, server-direct or reject for domain/CIDR categories; select TCP, UDP or both for each rule. Existing TCP rules keep their original scope. Verify UDP with real datagrams. Rule-set versions are pinned, referenced resources cannot be deleted, and changed sources require renewed review and acceptance. Server-direct uses the VPS network, not a campus network. See the [policy guide](INBOUND-POLICY-ROUND-28-2026-11-02.zh-CN.md).

## Server next hops

The [round 29 next-hop guide](SERVER-STREAM-NEXT-HOPS-ROUND-29-2026-11-02.zh-CN.md) covers VLESS TLS/Reality, Trojan TLS, AnyTLS and bounded sing-box WS/gRPC sources. Save the complete source, select a core-compatible resource, review SNI/trust/transport/session settings, and require real HTTPS, egress and default application UDP before committing. Core-specific restrictions and the recorded TLS Vision peer limitation apply.

## TUIC v5

Configure TUIC v5 in the same independent-inbound editor with separate UUID/password credentials, verified TLS/SNI and explicit UDP firewall acceptance. The defaults are cubic, native UDP relay, a 10-second heartbeat and a 3-second authentication timeout, with 0-RTT disabled. Both authenticated HTTPS and application UDP must pass before commit. See the [TUIC v5 instructions](TUIC-ROUND-16-2026-10-28.zh-CN.md).

## Server QUIC next hops

Server next hops support Hysteria2/TUIC for sing-box and native Hysteria2 for the pinned Xray core. Select a saved source in server outbound configuration or independent inbound outbound references. Candidates follow core capabilities; HTTPS alone cannot replace default-path application UDP acceptance. See [server QUIC next hops](SERVER-QUIC-ROUND-17-2026-10-28.zh-CN.md) for mapping and recovery boundaries.

## External WS/gRPC nodes

Configuration Design supports external VLESS/Trojan over TLS WebSocket or single-stream gRPC, including import, sharing, paired native output and a dedicated editor. Protocol, transport, Host, SNI and service name remain separate. Unsupported options and paths that the pinned cores cannot represent equivalently are rejected during link conversion; retain their full native configuration. See the [round 18 guide](CLIENT-STREAMS-ROUND-18-2026-10-29.zh-CN.md) for exact limits and isolated acceptance.

## VLESS XHTTP

The four XHTTP modes are stream-one, stream-up, packet-up and auto. TLS supports HTTP/1.1, HTTP/2 and HTTP/3; Reality uses HTTP/2. Keep UUID, SNI, Host and path separate. TLS references an owned certificate; Reality uses its own target and keys. New inbounds still default to HTTP/2 and stream-one, with explicit mode/version selection and advanced extra review. Eligible Xray inbounds support a [VLESS XHTTP next hop](SERVER-XHTTP-ROUND-35-2026-11-13.zh-CN.md) for the default path or classification rules. Server-side sing-box inbounds reject that next hop.

Client schemes can select native May Core output, equivalent Mihomo output, or both. Native XHTTP validation requires the matching May Core and its source/capability manifest; a core without the May extension cannot validate that output. Import separate download settings from a complete client source or standard share URI; unrelated servers do not automatically share sessions. Reject lossy links/conversions while retaining full native output. See the [round 20 guide](XHTTP-ROUND-20-2026-10-29.zh-CN.md) for maintenance, certificate/key rotation, core upgrades and scoped recovery.

## Cross-instance chains

Three-instance chains support IPv4/IPv6 TCP and IPv4/IPv6 UDP for fixed-port Hysteria2 or TUIC v5 inbounds. Save the validated original exit source first, then open chain management on the front instance and select the family, transport, relay, exit, ports and source whitelist. All three hosts use the same family. The relay permits only the front's actual source `/32` or `/128`.

UDP route selection alone does not prove connectivity: the original QUIC protocol, HTTPS and application UDP return must all pass through the complete chain. Successful chains become reviewed sources in Configuration Design. Lost acknowledgements require reconciliation; recovery compensates only the chain's owned component snapshots, including participants already committed. Port hopping and arbitrary UDP remain outside this workflow. Shared instances and authenticated WireGuard segments require their own dependency checks. See the [round 21 guide](CHAIN-ROUND-21-2026-10-30.zh-CN.md).

## Private data and recovery

The desktop archive under `%USERPROFILE%/VPS-Archives/Manager/<application-path-hash>/data/` contains instance plans, state, protected credentials, schemes, SSH trust and component backups. Do not treat it as a cache or upload it with a bug report. DPAPI encryption depends on the Windows protection context; copying encrypted files to another account does not prove recoverability.

Before updates, back up the entire private set. Application updates, remote core updates, certificate replacement, monitoring maintenance and client-file export have different scopes. Restore only the matching instance/component/transaction and verify file digests. A controller-only restore must not silently restore a tunnel or proxy.

May Monitor runs independently of the Windows app. Use scoped, expiring read credentials for Manager, not administrator keys. Email needs a private SMTP configuration plus an explicitly enabled notification channel; deployment alone does not enable real delivery.

## Troubleshooting

For SSH errors, check the actual address, port, host key, current authentication and rescue console. For protocol errors, check listener ownership, credentials, SNI, address family and the real client path. For stale monitoring, check scope, expiry, TLS, installation UUID and advancing reports. Missing data is unknown, not zero load.

For uncertain writes or blocked recovery, retain the operation identity, phase, version, error code and redacted logs. Do not delete transaction records or run an unrelated historical rollback script. See [maintenance](MAINTENANCE.zh-CN.md), [client paths](CLIENT-AND-LINES.zh-CN.md), [monitor operations](MONITOR-OPERATIONS.zh-CN.md) and the [documentation index](README.md).

## WireGuard host-to-host channel

Open **Manage tunnel** from an instance and select a second trusted managed host. The tunnel supports IPv4 or IPv6 outer UDP endpoints and one private IPv4 /32 peer route per host. Review both hosts, ports, MTU, keepalive and firewall access before applying. Private keys remain on the hosts; acceptance requires TCP and UDP challenge responses in both directions. The kernel channel has no persistent userspace tunnel process. Pending operations use the shared two-host recovery entry. Default routes, DNS and existing three-host chains are not rewritten. See the [round 22 guide](WIREGUARD-ROUND-22-2026-10-30.zh-CN.md) for scope and verification.

## Reusable node groups

In the Nodes step, save selected members together with their upstream dependencies. Reuse the encrypted snapshot in another scheme, review changes before synchronizing, and regenerate/validate before export. Local conflicts are not overwritten. Detach to retain an independent snapshot. A changed or missing group invalidates old exports; native Hysteria2 and TUIC sources are retained without dropping fields. See the [detailed workflow](CLIENT-GROUPS-ROUND-23-2026-10-30.zh-CN.md).

## Shared hosts

Chain management lists every chain using the selected host. Create another chain with distinct listener ports to reuse front or relay hosts; each chain retains its own source, bindings, rule fingerprints and checks. Review includes all affected surviving paths, whose hosts and sources are locked and whose real proxy traffic is revalidated after a shared change. Removing one chain preserves the others and any borrowed tunnel. Lost commit acknowledgements use identity reconciliation and the current component snapshot. An unresolved transaction blocks dependent changes. A shared component restart can briefly interrupt existing sessions; this is not a zero-downtime update. See the [additional feature guide](SHARED-CHAINS-ROUND-25-2026-11-01.zh-CN.md); this work was previously mislabeled round 25.

## WireGuard-backed chains

First accept a tunnel between the front and relay, or between the relay and exit. In chain management select that adjacent pair under the instance connection field. For a single encrypted segment, one hop uses the existing private IPv4 peer addresses; the other hop and public ingress keep the selected family. The exit must listen on the actual connection address. WireGuard outer IPv4/IPv6 is independent of the public ingress family.

Review pins both peers and their remote resource digests. Execution checks fresh bidirectional TCP/UDP challenges, the original proxy protocol, HTTPS and required application UDP through the complete chain, then rechecks before commit. It never falls back to a public target. Removing or compensating a chain preserves its tunnel; remove the dependent chain before retiring the tunnel. Changed identities or a known failed tunnel check invalidate client source eligibility. See the [round 24 guide](CHAIN-WIREGUARD-ROUND-24-2026-11-01.zh-CN.md).

## Source synchronization

Save the current draft, then open the source center from the Nodes step. Fetch a staged encrypted cache, select schemes and node groups, review additions, removals, renames and conflicts, and explicitly confirm the batch. Any conflict blocks the entire batch. Incomplete local transactions have a recovery entry; independent later edits are not overwritten. Regenerate and validate outputs after synchronization.

Scheduling is opt-in, with a 15–1440 minute interval while Manager is running. It stages caches and notices only, never automatically rewrites schemes, exported configurations or servers. Closing the app cancels downloads; unused sources are disabled at the next due check. Downloads retain bounded redirects, size/time limits and the selected proxy. See [round 25](SOURCE-SYNC-ROUND-25-2026-11-01.zh-CN.md).

## Versioned server classifications

Maintain fixed domain/CIDR versions in the instance page's rule-set library. Import or manually fetch a revision, review its digest and changes, then explicitly select the snapshot and action in server outbound configuration. Library updates and selecting a historic library head do not alter installed server policies. Applying or restoring a snapshot still requires review and real-path acceptance. A TCP-only rule keeps its scope. Select UDP explicitly where supported and verify the return path.

Initial categories cover campus/domestic academic sites, research/datasets, development tools and Google AI services with academic exceptions excluded. Server Direct uses the VPS egress, not your local campus IP: use client-side campus Direct for institution-licensed databases. Existing Shadowsocks, Hysteria2 and core-dependent TUIC next-hop support remains unchanged. See [round 26](SERVER-RULESETS-ROUND-26-2026-11-01.zh-CN.md).

## Share and native output round trips

Import plain or Base64 lists directly, up to 200 nodes and 256 KiB decoded. TUIC v5 and plain TLS VLESS/Trojan connections support reviewed URI sharing and reimport; native Mihomo and sing-box configurations preserve their fields. Unsupported advanced options require full configuration output. See [round 27](CLIENT-OUTPUT-ROUND-27-2026-11-02.zh-CN.md).

## Certificates and operations resources

Open Operations Resources from the sidebar or the selected instance. Filter by associated instance, category, search and attention state. Details show direct and transitive consumers, including disabled inbounds, before routing to the same resource's existing maintenance workflow. Local refresh does not connect to servers or upgrade stored layouts. Remote observation requires selecting and reviewing one instance; 14/30-day expiry and 24-hour freshness states do not replace actual protocol acceptance. Viewing or cancelling does not issue certificates, restart services or submit changes. See [round 31](OPERATIONS-RESOURCES-ROUND-31-2026-11-03.zh-CN.md).


## Node batch edits and native output

Open Configuration Design, then the node page and the batch manager. Filter, select and review all affected members before applying to the draft. Filtering retains hidden selections and shows their count. Save the scheme and regenerate/revalidate after changes. Referenced upstreams, active defaults and partially selected reusable groups block unsafe changes.

On the export page, native merge fragments preserve the selected client format and all disclosed node/region dependencies, including advanced fields that cannot fit in sharing URIs. They do not contain complete DNS, routing or listener settings. Copy only after reviewing the extra dependencies, or save a new YAML/JSON file; merge and validate in the destination client. Full configuration export separately reviews added/removed/changed counts and DNS/routing/listener/settings changes without displaying authentication values. Canceling writes nothing; changed sources, candidates or destinations require review again. See the [detailed guide](CLIENT-BATCH-OUTPUT-ROUND-32-2026-11-03.zh-CN.md).

## Managed certificates

Use the instance certificate automation entry to request a certificate via Cloudflare DNS-01 or [HTTP-01](NETWORK-EXTENSIONS.zh-CN.md), then bind it to independent inbounds. A separate server timer checks renewal, validates the new material and restarts only enabled consumers. Disabling renewal keeps the current certificate; removal requires every reference to be detached. See the [lifecycle and recovery guide](CERTIFICATES-ROUND-33-2026-11-12.zh-CN.md). No real public-CA issuance is claimed by the isolated acceptance tests.
