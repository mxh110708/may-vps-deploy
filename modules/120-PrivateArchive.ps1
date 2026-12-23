@{
    Id        = 'private-archive'
    Name      = '下载配置并生成最终私有归档'
    Order     = 120
    Roles     = @('RealityEntry', 'AnyTlsEntry', 'ShadowsocksLanding', 'MonitorOnly')
    Requires  = @('ssh-cutover')
    IsEnabled = { param($Context) $true }
    Invoke    = {
        param($Context)
        Write-VpsUi '下载配置并生成最终私有归档可能需要数分钟；长时间下载会显示已运行时间，请勿关闭窗口。' Info
        $serverDir = Join-Path $Context.ArchivePath 'server-configs'
        $realityInstalled = Test-VpsProtocolInstalled -Plan $Context.Plan -Role 'RealityEntry'
        $anyTlsInstalled = Test-VpsProtocolInstalled -Plan $Context.Plan -Role 'AnyTlsEntry'
        $shadowsocksInstalled = Test-VpsProtocolInstalled -Plan $Context.Plan -Role 'ShadowsocksLanding'
        $importedExisting = $Context.Plan.Contains('Import') -and [bool]$Context.Plan.Import.Enabled
        $downloads = [ordered]@{ '/etc/ssh/sshd_config' = (Join-Path $serverDir 'sshd_config') }
        if ($importedExisting) {
            if ($Context.Plan.Import.Contains('ManagedKeyOnlyDropIn') -and [bool]$Context.Plan.Import.ManagedKeyOnlyDropIn) {
                $downloads['/etc/ssh/sshd_config.d/00-00-may-vps-manager-import-key-only.conf'] = Join-Path $serverDir 'sshd-00-00-may-vps-manager-import-key-only.conf'
            }
            if ($Context.State.Audit.NftRuleLines -gt 0) { $downloads['/etc/nftables.conf'] = Join-Path $serverDir 'nftables.conf' }
            if ($Context.State.Contains('NetworkTuning')) {
                $downloads['/etc/sysctl.d/99-may-vps-manager.conf'] = Join-Path $serverDir 'sysctl-99-may-vps-manager.conf'
            }
        }
        else {
            $downloads['/etc/ssh/sshd_config.d/00-00-local-access.conf'] = Join-Path $serverDir 'sshd-00-00-local-access.conf'
            $downloads['/etc/nftables.conf'] = Join-Path $serverDir 'nftables.conf'
            $downloads['/etc/sysctl.d/99-may-vps-manager.conf'] = Join-Path $serverDir 'sysctl-99-may-vps-manager.conf'
        }
        if ($realityInstalled) {
            $downloads['/usr/local/etc/xray/config.json'] = Join-Path $serverDir 'xray-config.json'
            if ($Context.Plan.Reality.Contains('TargetMode') -and $Context.Plan.Reality.TargetMode -eq 'LocalOwnedTls') {
                $downloads['/etc/nginx/sites-available/may-vps-manager-reality-target'] = Join-Path $serverDir 'nginx-reality-target.conf'
                $downloads['/etc/may-vps-manager-tls/reality-target/fullchain.pem'] = Join-Path $serverDir 'reality-target-fullchain.pem'
                $downloads['/etc/may-vps-manager-tls/reality-target/privkey.pem'] = Join-Path $serverDir 'reality-target-privkey.private.pem'
            }
        }
        if ($anyTlsInstalled) {
            $downloads['/etc/sing-box-anytls/config.json'] = Join-Path $serverDir 'sing-box-anytls-config.private.json'
            $downloads['/etc/sing-box-anytls/ech-key.pem'] = Join-Path $serverDir 'anytls-ech-key.private.pem'
            $downloads['/etc/sing-box-anytls/ech-config.pem'] = Join-Path $serverDir 'anytls-ech-client-config.pem'
            $downloads['/etc/systemd/system/sing-box-anytls.service'] = Join-Path $serverDir 'sing-box-anytls.service'
            $downloads['/etc/may-vps-manager-tls/anytls/fullchain.pem'] = Join-Path $serverDir 'anytls-fullchain.pem'
            $downloads['/etc/may-vps-manager-tls/anytls/privkey.pem'] = Join-Path $serverDir 'anytls-privkey.private.pem'
        }
        if ($shadowsocksInstalled) {
            $downloads['/etc/sing-box/config.json'] = Join-Path $serverDir 'sing-box-config.private.json'
            $downloads['/etc/systemd/system/sing-box.service'] = Join-Path $serverDir 'sing-box.service'
            if ($Context.Plan.Shadowsocks.SecondaryBindInterface) {
                $downloads['/etc/systemd/system/sing-box.service.d/20-bind-interface-capability.conf'] = Join-Path $serverDir 'sing-box-bind-interface-capability.conf'
            }
        }
        if ($Context.Plan.Komari.Enabled) {
            $downloads['/etc/komari-agent/config.json'] = Join-Path $serverDir 'komari-agent-config.private.json'
            $downloads['/etc/systemd/system/komari-agent.service'] = Join-Path $serverDir 'komari-agent.service'
        }
        if ($Context.Plan.Contains('TrustedTls') -and [bool]$Context.Plan.TrustedTls.Enabled) {
            $downloads['/etc/systemd/system/may-vps-manager-certbot-renew.service'] = Join-Path $serverDir 'may-vps-manager-certbot-renew.service'
            $downloads['/etc/systemd/system/may-vps-manager-certbot-renew.timer'] = Join-Path $serverDir 'may-vps-manager-certbot-renew.timer'
            $downloads['/usr/local/libexec/may-vps-manager-certbot-deploy'] = Join-Path $serverDir 'may-vps-manager-certbot-deploy'
        }
        $downloadStopwatch = [Diagnostics.Stopwatch]::StartNew()
        $downloadIndex = 0
        foreach ($remote in $downloads.Keys) {
            $downloadIndex++
            Invoke-VpsScpDownload -Context $Context -RemotePath $remote -LocalPath $downloads[$remote] `
                -ProgressActivity "下载最终私有归档配置（$downloadIndex/$($downloads.Count)）"
        }
        $downloadStopwatch.Stop()
        Write-VpsUi "服务器配置下载完成（用时 $($downloadStopwatch.Elapsed.ToString('hh\:mm\:ss'))）；正在生成最终私有归档。" Info

        $s = if ($realityInstalled) { $Context.Secrets.Xray } else { $null }
        $archivePath = Join-Path $Context.ArchivePath ($Context.Plan.NodeName + '-final-archive.txt')
        $bootstrapAuth = if ($Context.Plan.Server.Contains('BootstrapAuth')) { $Context.Plan.Server.BootstrapAuth } else { 'Password' }
        $bootstrapKeyPath = if ($Context.Plan.Server.Contains('BootstrapKeyPath')) { $Context.Plan.Server.BootstrapKeyPath } else { $null }
        $realityEgressJson = ConvertTo-VpsOptionalStateJson -State $Context.State -Name 'RealityEgressTest' -Depth 5
        $anyTlsValidationJson = ConvertTo-VpsOptionalStateJson -State $Context.State -Name 'AnyTls' -Depth 8
        $anyTlsEgressJson = ConvertTo-VpsOptionalStateJson -State $Context.State -Name 'AnyTlsEgressTest' -Depth 5
        $shadowsocksSelfTestJson = ConvertTo-VpsOptionalStateJson -State $Context.State -Name 'ShadowsocksSelfTest' -Depth 5
        $xrayBlock = if ($realityInstalled) {
            $targetSettings = Get-VpsRealityTargetSettings -Plan $Context.Plan
@"
Xray Version: $($Context.Plan.Reality.XrayVersion)
Xray Primary Port: $($Context.Plan.Ports.XrayPrimary)
Xray Rescue Port: $($Context.Plan.Ports.XrayBackup)
Reality Target Mode: $($targetSettings.Mode)
Reality Target Address: $($targetSettings.TargetAddress)
Reality Server Name: $($targetSettings.ServerName)
UUID: $($s.Uuid)
Reality PrivateKey: $($s.RealityPrivateKey)
Reality ClientKey: $($s.RealityClientKey)
Short ID: $($s.ShortId)
Force IPv4 Egress: $($Context.Plan.Reality.ForceIpv4Egress)
Reality Egress Test: $realityEgressJson
"@
        }
        else { 'Xray: Not installed by this deployment role.' }
        $anyTlsBlock = if ($anyTlsInstalled) {
            $anyTls = $Context.Secrets.AnyTls
@"
sing-box AnyTLS Version: $($Context.Plan.AnyTls.SingBoxVersion)
AnyTLS Port: $($Context.Plan.Ports.AnyTlsPrimary)
AnyTLS Server Name: $($Context.Plan.AnyTls.ServerName)
ECH Public Name: $($Context.Plan.AnyTls.EchPublicName)
AnyTLS Password: $($anyTls.Password)
ECH Server Key PEM: $($anyTls.EchServerKeyPem)
ECH Client Config PEM: $($anyTls.EchClientConfigPem)
ECH Client Config Base64: $($anyTls.EchClientConfigBase64)
Force IPv4 Egress: $($Context.Plan.AnyTls.ForceIpv4Egress)
Padding Scheme Mode: $(if ($Context.Plan.AnyTls.Contains('PaddingSchemeMode')) { $Context.Plan.AnyTls.PaddingSchemeMode } else { 'OfficialDefault' })
Padding Scheme: $((Get-VpsAnyTlsPaddingScheme -Plan $Context.Plan) | ConvertTo-Json -Compress)
AnyTLS Validation: $anyTlsValidationJson
AnyTLS Client Egress Test: $anyTlsEgressJson
"@
        }
        else { 'AnyTLS: Not installed by this deployment role.' }
        $shadowsocksBlock = if ($shadowsocksInstalled) {
            $ss = $Context.Secrets.Shadowsocks
            $primaryPassword = ([string]$ss.ServerKey) + ':' + ([string]$ss.PrimaryUserKey)
            $secondaryUserKey = if ([bool]$Context.Plan.Shadowsocks.SecondaryIpv6Enabled) {
                [string]$ss.SecondaryUserKey
            }
            else { '<disabled>' }
            $secondaryPassword = if ([bool]$Context.Plan.Shadowsocks.SecondaryIpv6Enabled) {
                ([string]$ss.ServerKey) + ':' + $secondaryUserKey
            }
            else { '<disabled>' }
@"
sing-box Version: $($Context.Plan.Shadowsocks.SingBoxVersion)
Shadowsocks Port: $($Context.Plan.Ports.LandingShadowsocks) TCP+UDP
Shadowsocks Method: $($Context.Plan.Shadowsocks.Method)
Server Key: $($ss.ServerKey)
Primary IPv4 User Key: $($ss.PrimaryUserKey)
Primary Client Password: $primaryPassword
Secondary IPv6 Enabled: $($Context.Plan.Shadowsocks.SecondaryIpv6Enabled)
Secondary IPv6 User Key: $secondaryUserKey
Secondary Client Password: $secondaryPassword
Secondary IPv6 Address: $($Context.Plan.Shadowsocks.SecondaryIpv6Address)
Secondary Bind Interface: $($Context.Plan.Shadowsocks.SecondaryBindInterface)
Trusted Entry IPv4: $(@($Context.Plan.Shadowsocks.TrustedEntryIPv4s) -join ',')
Trusted Entry IPv6: $(@($Context.Plan.Shadowsocks.TrustedEntryIPv6s) -join ',')
Client Transit Tag: $($Context.Plan.Shadowsocks.ClientTransitTag)
Server Self Test: $shadowsocksSelfTestJson
"@
        }
        else { 'Shadowsocks: Not installed by this deployment role.' }
        $networkTuningBlock = if ($Context.State.Contains('NetworkTuning')) {
            'Network Tuning: ' + ($Context.State.NetworkTuning | ConvertTo-Json -Compress -Depth 8)
        }
        else {
            'Network Tuning: Not recorded.'
        }
        $migrationBlock = if ($Context.Plan.Contains('Migration') -and [bool]$Context.Plan.Migration.Enabled) {
@"
Protocol Lifecycle Operation: $(if ($Context.Plan.Migration.Contains('Operation')) { $Context.Plan.Migration.Operation } else { 'LegacyConversion' })
Lifecycle Target: $($Context.Plan.Migration.TargetRole)
Lifecycle Status: $($Context.State.Migration.Status)
Local Pre-Change Backup: $($Context.Plan.Migration.LocalBackupDirectory)
Remote Rollback Backup: $($Context.State.Migration.RemoteBackupDirectory)
"@
        }
        else { 'Protocol Migration: Not applicable.' }
        $content = @"
MAY VPS MANAGER - PRIVATE FINAL ARCHIVE
Generated: $((Get-Date).ToString('o'))

Provider: $($Context.Plan.Provider)
Instance: $($Context.Plan.Instance)
Node Name: $($Context.Plan.NodeName)
Role: $($Context.Plan.Role)
Protocol Inventory: $($Context.Plan.ProtocolInventory | ConvertTo-Json -Compress -Depth 8)
IPv4: $($Context.Plan.Server.IPv4)
IPv6: $($Context.Plan.Server.IPv6)

SSH Admin User: $($Context.Plan.AdminUser)
Bootstrap Authentication: $bootstrapAuth
Bootstrap Existing Key Path: $bootstrapKeyPath
SSH Primary Port: $($Context.Plan.Ports.SshPrimary)
SSH Rescue Port: $($Context.Plan.Ports.SshRescue)
Bootstrap SSH Port Removed: $($Context.State.BootstrapSshRemoved)
Bootstrap SSH Port Reused: $(if ($Context.State.Contains('BootstrapSshReused')) { $Context.State.BootstrapSshReused } else { $false })
Admin sudo password: $($Context.Secrets.AdminPassword)
SSH private key: $(Get-VpsSshKeyPath $Context)

$xrayBlock

$anyTlsBlock

$shadowsocksBlock

$networkTuningBlock

$migrationBlock

Komari Enabled: $($Context.Plan.Komari.Enabled)
Komari Endpoint: $($Context.Plan.Komari.Endpoint)
Komari Agent Version: $($Context.Plan.Komari.AgentVersion)

Server config snapshots: $serverDir
Client exports: $(Join-Path $Context.ArchivePath 'client-exports')
Target audit: $(if ($realityInstalled -and (-not $Context.Plan.Reality.Contains('TargetMode') -or $Context.Plan.Reality.TargetMode -ne 'LocalOwnedTls')) { Join-Path $Context.ArchivePath 'target-audit.json' } else { '<not applicable>' })
Deployment plan: $($Context.PlanPath)
Deployment state: $($Context.StatePath)
Remote backup directories: $($Context.State.BackupDirectories | ConvertTo-Json -Compress -Depth 8)

SECURITY: This file contains active credentials. Keep it only in local private archives.
"@
        [IO.File]::WriteAllText($archivePath, $content, [Text.UTF8Encoding]::new($false))
        Protect-VpsPrivateFile $archivePath

        $Context.State.FinalArchive = $archivePath
        if ($Context.Plan.Contains('Migration') -and [bool]$Context.Plan.Migration.Enabled -and
            $Context.State.Contains('Migration') -and [bool]$Context.State.Migration.Committed) {
            $Context.State.Migration.Status = 'Completed'
            $Context.State.Migration.CompletedAt = (Get-Date).ToString('o')
            $Context.Plan.Migration.Status = 'Completed'
            Save-VpsJson -Value $Context.Plan -Path $Context.PlanPath -Private
        }
        Save-VpsContext -Context $Context

    }
}
