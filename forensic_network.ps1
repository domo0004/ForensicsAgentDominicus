$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$rows = [Collections.Generic.List[object]]::new()
$issues = [Collections.Generic.List[string]]::new()
$captured = [DateTime]::UtcNow.ToString('o')
$hostName = [Environment]::MachineName
$processes = @{}
$rowLimit = 6000

function Read-NetworkView([string]$Category, [string]$Provider, [scriptblock]$Read, [scriptblock]$Project) {
    $count = 0
    try {
        & $Read | Select-Object -First ($rowLimit + 1) | ForEach-Object {
            if ($count -lt $rowLimit) {
                $row = & $Project $_
                $row.network_category = $Category
                $row.collector = $Provider
                $rows.Add($row)
            }
            $count++
        }
        if ($count -gt $rowLimit) { $issues.Add("${Category}: retained the first $rowLimit records.") }
    } catch { $issues.Add("${Category}: $($_.Exception.Message)") }
}

function FileTimeUtc($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o') }
    return [string]$Value
}

function Read-CommandOutput([string]$Executable, [string]$Argument) {
    $label = "$Executable $Argument"
    try {
        $output = (& (Join-Path ([Environment]::SystemDirectory) ($Executable + '.exe')) $Argument) -join "`r`n"
        if ($LASTEXITCODE -ne 0) { throw "Command exited with code $LASTEXITCODE." }
        if ($output.Length -gt 1000000) {
            $output = $output.Substring(0, 1000000)
            $issues.Add("${label}: raw output was limited to one million characters.")
        }
        $rows.Add(@{ name = $label; network_category = 'Command output'; collector = $label; raw_output = $output })
    } catch { $issues.Add("${label}: $($_.Exception.Message)") }
}

try {
    $suffix = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    if ($suffix -and $hostName -notlike '*.*') { $hostName += '.' + $suffix }
} catch { $issues.Add("Host DNS suffix: $($_.Exception.Message)") }

try {
    foreach ($process in Get-Process) { $processes[[string]$process.Id] = $process }
} catch { $issues.Add("Process attribution: $($_.Exception.Message)") }

Read-NetworkView 'TCP connection' 'Get-NetTCPConnection' { Get-NetTCPConnection } {
    param($item)
    $owner = $processes[[string]$item.OwningProcess]
    @{ name = ('TCP ' + $item.LocalAddress + ':' + $item.LocalPort); protocol = 'TCP'; state = [string]$item.State
       local_ip = [string]$item.LocalAddress; local_port = [string]$item.LocalPort
       remote_ip = [string]$item.RemoteAddress; remote_port = [string]$item.RemotePort
       process_id = [string]$item.OwningProcess; process_name = [string]$owner.ProcessName
       process_path = [string]$owner.Path; connection_created = FileTimeUtc $item.CreationTime }
}
Read-NetworkView 'UDP endpoint' 'Get-NetUDPEndpoint' { Get-NetUDPEndpoint } {
    param($item)
    $owner = $processes[[string]$item.OwningProcess]
    @{ name = ('UDP ' + $item.LocalAddress + ':' + $item.LocalPort); protocol = 'UDP'
       local_ip = [string]$item.LocalAddress; local_port = [string]$item.LocalPort
       process_id = [string]$item.OwningProcess; process_name = [string]$owner.ProcessName
       process_path = [string]$owner.Path; connection_created = FileTimeUtc $item.CreationTime }
}
Read-NetworkView 'DNS cache' 'Get-DnsClientCache' { Get-DnsClientCache } {
    param($item)
    $name = [string]$item.Entry
    if (-not $name) { $name = [string]$item.Name }
    @{ name = $name; dns_query = $name; dns_answer = [string]$item.Data; record_type = [string]$item.Type
       ttl_seconds = [string]$item.TimeToLive; state = [string]$item.Status; description = [string]$item.Section }
}
Read-CommandOutput 'netstat' '-ano'
Read-CommandOutput 'ipconfig' '/all'

Read-NetworkView 'Interface configuration' 'Win32_NetworkAdapterConfiguration' {
    Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE'
} {
    param($item)
    @{ name = [string]$item.Description; interface_index = [string]$item.InterfaceIndex; mac_address = [string]$item.MACAddress
       ip_addresses = ($item.IPAddress -join ', '); subnet_masks = ($item.IPSubnet -join ', ')
       gateways = ($item.DefaultIPGateway -join ', '); dns_servers = ($item.DNSServerSearchOrder -join ', ')
       dns_suffix = [string]$item.DNSDomain; dhcp_enabled = [string]$item.DHCPEnabled; dhcp_server = [string]$item.DHCPServer
       lease_start_utc = FileTimeUtc $item.DHCPLeaseObtained; lease_end_utc = FileTimeUtc $item.DHCPLeaseExpires }
}
Read-NetworkView 'IP address' 'Get-NetIPAddress' { Get-NetIPAddress } {
    param($item)
    @{ name = ([string]$item.IPAddress + '/' + [string]$item.PrefixLength); interface = [string]$item.InterfaceAlias
       interface_index = [string]$item.InterfaceIndex; local_ip = [string]$item.IPAddress
       prefix_length = [string]$item.PrefixLength; state = [string]$item.AddressState
       description = ('Prefix origin ' + $item.PrefixOrigin + ', suffix origin ' + $item.SuffixOrigin) }
}
Read-NetworkView 'Route' 'Get-NetRoute' { Get-NetRoute } {
    param($item)
    @{ name = [string]$item.DestinationPrefix; destination_prefix = [string]$item.DestinationPrefix
       next_hop = [string]$item.NextHop; interface = [string]$item.InterfaceAlias; interface_index = [string]$item.InterfaceIndex
       route_metric = [string]$item.RouteMetric; protocol = [string]$item.Protocol; state = [string]$item.State }
}
Read-NetworkView 'Neighbor cache' 'Get-NetNeighbor' { Get-NetNeighbor } {
    param($item)
    @{ name = [string]$item.IPAddress; remote_ip = [string]$item.IPAddress; mac_address = [string]$item.LinkLayerAddress
       interface = [string]$item.InterfaceAlias; interface_index = [string]$item.InterfaceIndex; state = [string]$item.State }
}
Read-NetworkView 'Interface counters' 'Get-NetAdapterStatistics' { Get-NetAdapterStatistics } {
    param($item)
    @{ name = [string]$item.Name; interface = [string]$item.Name; bytes_received = [string]$item.ReceivedBytes
       bytes_sent = [string]$item.SentBytes
       description = ('Rx errors ' + $item.ReceivedPacketErrors + ', Tx errors ' + $item.OutboundPacketErrors +
                      ', Rx discards ' + $item.ReceivedDiscardedPackets + ', Tx discards ' + $item.OutboundDiscardedPackets) }
}
Read-NetworkView 'Network profile' 'Get-NetConnectionProfile' { Get-NetConnectionProfile } {
    param($item)
    @{ name = [string]$item.Name; interface = [string]$item.InterfaceAlias; interface_index = [string]$item.InterfaceIndex
       state = [string]$item.NetworkCategory; description = ('IPv4 ' + $item.IPv4Connectivity + ', IPv6 ' + $item.IPv6Connectivity) }
}
Read-NetworkView 'Firewall profile' 'Get-NetFirewallProfile' { Get-NetFirewallProfile -PolicyStore ActiveStore } {
    param($item)
    @{ name = [string]$item.Name; state = ('Enabled ' + [string]$item.Enabled); log_path = [string]$item.LogFileName
       description = ('Default inbound ' + $item.DefaultInboundAction + ', default outbound ' + $item.DefaultOutboundAction +
                      ', log allowed ' + $item.LogAllowed + ', log blocked ' + $item.LogBlocked) }
}
Read-NetworkView 'SMB connection' 'Get-SmbConnection' { Get-SmbConnection } {
    param($item)
    @{ name = ('\\' + $item.ServerName + '\' + $item.ShareName); remote_hostname = [string]$item.ServerName
       user = [string]$item.UserName; protocol = ('SMB ' + $item.Dialect); description = ('Open handles ' + $item.NumOpens) }
}
Read-NetworkView 'SMB session' 'Get-SmbSession' { Get-SmbSession } {
    param($item)
    @{ name = ('Session ' + $item.SessionId); remote_hostname = [string]$item.ClientComputerName
       user = [string]$item.ClientUserName; protocol = ('SMB ' + $item.Dialect); description = ('Open handles ' + $item.NumOpens) }
}

[Console]::WriteLine((ConvertTo-Json -InputObject @{ host = $hostName; captured_at = $captured; network_activity = $rows; issues = $issues } -Depth 5 -Compress))
