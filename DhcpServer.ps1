<#
  Portable DHCP Server - single-file, no dependencies (Windows 10/11, built-in PowerShell 5.1)
  Run:  double-click Start-DhcpServer.bat   (or: powershell -ExecutionPolicy Bypass -File DhcpServer.ps1)
  Note: the selected interface should have a static IPv4 address; this server hands out
        addresses from that interface's subnet.
#>

# ---------- Self-elevate (needed for firewall rule / reliable port 67 bind) ----------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    try {
        # full path, so a powershell.exe planted next to this script is never picked up
        Start-Process (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`""
    } catch { }
    exit
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# ---------- State ----------
$script:udp      = $null
$script:running  = $false
$script:leases   = @{}   # MAC -> lease object
$script:hosts    = @{}   # MAC -> host object
$script:ifaces   = @()
$script:cfg      = $null
$script:leaseFile = Join-Path $PSScriptRoot 'dhcp-leases.json'
$script:saveDue  = $false
$script:fwRule   = 'Portable DHCP Server'
$script:maxHosts = 1000     # oldest entries are dropped beyond this
$script:maxLog   = 200000   # characters kept in the Log tab

# ---------- IP helpers ----------
function IpToUInt([string]$ip) {
    $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
    [Array]::Reverse($b)
    return [BitConverter]::ToUInt32($b, 0)
}
function UIntToIp([uint32]$u) {
    $b = [BitConverter]::GetBytes($u)
    [Array]::Reverse($b)
    return (New-Object System.Net.IPAddress (,$b)).ToString()
}
function IpBytes([string]$ip) { return ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes() }
function UIntBE([uint32]$v) { $b = [BitConverter]::GetBytes($v); [Array]::Reverse($b); return $b }
function Test-Ip([string]$s) {   # four plain numbers: .NET would read '192.168.1' as 192.168.0.1 and '010' as 8
    $n = '(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
    return $s.Trim() -match "^($n\.){3}$n$"
}
function Test-Mask([string]$s) {   # ones then zeros, e.g. 255.255.254.0
    if (-not (Test-Ip $s)) { return $false }
    $inv = [uint64](4294967295 - (IpToUInt $s.Trim()))
    return ($inv -lt 4294967295 -and ($inv -band ($inv + 1)) -eq 0)
}
function Clean-Text([byte[]]$b) { return ([Text.Encoding]::ASCII.GetString($b) -replace '[\x00-\x1F\x7F]', '').Trim() }   # no control characters from the network

# ---------- Logging ----------
function Log([string]$msg) {
    $line = "{0}  {1}`r`n" -f (Get-Date -Format 'HH:mm:ss'), $msg
    if ($txtLog.TextLength -gt $script:maxLog) {
        $keep = $txtLog.Text.Substring($txtLog.TextLength - [int]($script:maxLog / 2))
        $txtLog.Text = $keep.Substring($keep.IndexOf("`n") + 1)
    }
    $txtLog.AppendText($line)
}

# ---------- Persistence ----------
function Save-Leases {
    try {
        $rows = @($script:leases.Values | Select-Object MAC, IP, Hostname, State, @{n='Expires';e={$_.Expires.ToString('o')}})
        # -InputObject, not a pipe: an empty pipe writes nothing, so deleted leases would stay in the file
        # write a copy first and swap it in, so a crash can't leave half a file
        $tmp = "$($script:leaseFile).tmp"
        ConvertTo-Json -InputObject $rows | Set-Content -Path $tmp -Encoding UTF8 -ErrorAction Stop
        if (Test-Path $script:leaseFile) { [IO.File]::Replace($tmp, $script:leaseFile, [NullString]::Value) }
        else { [IO.File]::Move($tmp, $script:leaseFile) }
    } catch { Log "Warning: could not save leases: $($_.Exception.Message)" }
}
function Load-Leases {
    if (-not (Test-Path $script:leaseFile)) { return }
    try {
        $data = Get-Content $script:leaseFile -Raw -ErrorAction Stop | ConvertFrom-Json
        foreach ($l in @($data)) {
            if (-not $l.MAC) { continue }
            $script:leases[$l.MAC] = [pscustomobject]@{
                MAC = $l.MAC; IP = $l.IP; Hostname = $l.Hostname; State = $l.State
                Expires = [datetime]::Parse($l.Expires, $null, 'RoundtripKind').ToUniversalTime()
            }
        }
    } catch {
        Copy-Item $script:leaseFile "$($script:leaseFile).bad" -Force -ErrorAction SilentlyContinue
        Log "Warning: could not read saved leases (copy kept as dhcp-leases.json.bad): $($_.Exception.Message)"
    }
}

# ---------- Interfaces ----------
function Load-Interfaces {
    $cmbIf.Items.Clear()
    $script:ifaces = @()
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($ni.NetworkInterfaceType -eq 'Loopback') { continue }
        foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
            if ($ua.Address.AddressFamily -ne 'InterNetwork') { continue }
            $mask = if ($ua.IPv4Mask) { $ua.IPv4Mask.ToString() } else { '255.255.255.0' }
            $obj = [pscustomobject]@{ Name = $ni.Name; Desc = $ni.Description; IP = $ua.Address.ToString(); Mask = $mask; Status = $ni.OperationalStatus }
            $script:ifaces += $obj
            [void]$cmbIf.Items.Add(("{0}  -  {1} / {2}  ({3})" -f $obj.Name, $obj.IP, $obj.Mask, $obj.Status))
        }
    }
}

function Fill-Defaults {
    if ($cmbIf.SelectedIndex -lt 0) { return }
    $i = $script:ifaces[$cmbIf.SelectedIndex]
    $ipU   = IpToUInt $i.IP
    $maskU = IpToUInt $i.Mask
    $net   = [uint32]($ipU -band $maskU)
    $hc    = [uint32](4294967295 - $maskU)          # host count incl. broadcast
    if ($hc -lt 4) { return }
    $startOff = [uint32][math]::Min(100, [math]::Floor($hc / 2))
    $start = [uint32]($net + $startOff)
    $end   = [uint32][math]::Min([double]($net + $hc - 1), [double]($start + 100))
    $txtStart.Text = UIntToIp $start
    $txtEnd.Text   = UIntToIp $end
    $txtMask.Text  = $i.Mask
    $txtGw.Text    = $i.IP
    $txtDns.Text   = '8.8.8.8, 1.1.1.1'
}

# ---------- Lease logic ----------
function In-Pool([string]$ip) {
    if (-not $ip) { return $false }
    $u = IpToUInt $ip
    return ($u -ge $script:cfg.StartU -and $u -le $script:cfg.EndU -and -not $script:cfg.Reserved.ContainsKey($ip))
}
function Get-Reserved([string]$serverIp, [string]$gateway, [string[]]$dns, [uint32]$startU, [uint32]$maskU) {
    # addresses that must never be leased, even if they fall inside the pool
    $res = @{ $serverIp = $true }
    if ($gateway) { $res[$gateway] = $true }
    foreach ($x in $dns) { if ($x) { $res[$x] = $true } }
    $hc = [uint32](4294967295 - $maskU)
    if ($hc -ge 3) {
        $net = [uint32]($startU -band $maskU)
        $res[(UIntToIp $net)] = $true; $res[(UIntToIp ([uint32]($net + $hc)))] = $true
    }
    return $res
}
function In-ServedNet([string]$ip) {
    # true if the address is in the pool's subnet or the serving interface's subnet
    $u = IpToUInt $ip
    $m = IpToUInt $script:cfg.Mask; $im = IpToUInt $script:cfg.IfMask
    return ((($u -band $m) -eq ($script:cfg.StartU -band $m)) -or (($u -band $im) -eq ((IpToUInt $script:cfg.ServerIP) -band $im)))
}
function Is-IpFree([string]$ip, [string]$mac) {
    $now = [datetime]::UtcNow   # lease times are UTC, so clock changes don't expire them
    foreach ($l in $script:leases.Values) {
        if ($l.IP -eq $ip -and $l.MAC -ne $mac -and $l.Expires -gt $now -and $l.State -ne 'Released') { return $false }
    }
    return $true
}
function Get-FreeIp([string]$mac, [string]$requested) {
    $existing = $script:leases[$mac]
    if ($existing -and $existing.State -ne 'Declined' -and (In-Pool $existing.IP) -and (Is-IpFree $existing.IP $mac)) { return $existing.IP }
    if ($requested -and (In-Pool $requested) -and (Is-IpFree $requested $mac)) { return $requested }
    # prefer addresses never/long unused: first pass skips any address with an old lease record
    $now = [datetime]::UtcNow; $used = @{}; $taken = @{}; $oldest = $null
    foreach ($l in $script:leases.Values) {
        $used[$l.IP] = $true
        if ($l.MAC -ne $mac -and $l.Expires -gt $now -and $l.State -ne 'Released') {
            $taken[$l.IP] = $true
            if ($l.State -eq 'Offered' -and (-not $oldest -or $l.Expires -lt $oldest.Expires) -and (In-Pool $l.IP)) { $oldest = $l }
        }
    }
    foreach ($skip in @($used, $taken)) {
        for ($u = $script:cfg.StartU; $u -le $script:cfg.EndU; $u++) {
            $ip = UIntToIp $u
            if (-not $skip.ContainsKey($ip) -and -not $script:cfg.Reserved.ContainsKey($ip)) { return $ip }
        }
    }
    # pool full: take back the oldest offer nobody accepted, so unanswered offers can't use up the pool
    if ($oldest) { $script:leases.Remove($oldest.MAC); return $oldest.IP }
    return $null
}
function Set-Lease([string]$mac, [string]$ip, [string]$hostname, [string]$state, [datetime]$expires) {
    # remove any stale record holding this IP for a different MAC
    $now = [datetime]::UtcNow
    foreach ($k in @($script:leases.Keys)) {
        if ($k -ne $mac -and $script:leases[$k].IP -eq $ip -and ($script:leases[$k].State -ne 'Bound' -or $script:leases[$k].Expires -le $now)) { $script:leases.Remove($k) }
    }
    $old = $script:leases[$mac]
    if (-not $hostname -and $old) { $hostname = $old.Hostname }
    $script:leases[$mac] = [pscustomobject]@{ MAC = $mac; IP = $ip; Hostname = $hostname; State = $state; Expires = $expires }
}

# ---------- Packet handling ----------
$MsgNames = @{ 1='DISCOVER'; 2='OFFER'; 3='REQUEST'; 4='DECLINE'; 5='ACK'; 6='NAK'; 7='RELEASE'; 8='INFORM' }

function Parse-Options([byte[]]$d) {
    $opts = @{}
    $i = 240
    while ($i -lt $d.Length) {
        $code = [int]$d[$i]
        if ($code -eq 255) { break }
        if ($code -eq 0) { $i++; continue }
        if ($i + 1 -ge $d.Length) { break }
        $len = [int]$d[$i + 1]
        if ($i + 2 + $len -gt $d.Length) { break }
        if ($len -gt 0) { $opts[$code] = [byte[]]$d[($i + 2)..($i + 1 + $len)] } else { $opts[$code] = [byte[]]@() }
        $i += 2 + $len
    }
    return $opts
}

function Build-Reply([byte[]]$req, [int]$type, [string]$yiaddr, [bool]$withLease) {
    $p = New-Object byte[] 240
    $p[0] = 2; $p[1] = $req[1]; $p[2] = $req[2]; $p[3] = 0
    [Array]::Copy($req, 4,  $p, 4, 4)     # xid
    [Array]::Copy($req, 10, $p, 10, 2)    # flags
    if ($type -ne 6) { [Array]::Copy($req, 12, $p, 12, 4) }  # ciaddr
    if ($yiaddr) { [Array]::Copy((IpBytes $yiaddr), 0, $p, 16, 4) }
    [Array]::Copy((IpBytes $script:cfg.ServerIP), 0, $p, 20, 4)  # siaddr
    [Array]::Copy($req, 24, $p, 24, 4)    # giaddr
    [Array]::Copy($req, 28, $p, 28, 16)   # chaddr
    $p[236] = 99; $p[237] = 130; $p[238] = 83; $p[239] = 99   # magic cookie

    $o = New-Object System.Collections.Generic.List[byte]
    $o.AddRange([byte[]](53, 1, $type))
    $o.AddRange([byte[]](54, 4)); $o.AddRange([byte[]](IpBytes $script:cfg.ServerIP))
    if ($type -ne 6) {
        if ($withLease) {
            $secs = [uint32]$script:cfg.LeaseSecs
            $o.AddRange([byte[]](51, 4)); $o.AddRange([byte[]](UIntBE $secs))
            $o.AddRange([byte[]](58, 4)); $o.AddRange([byte[]](UIntBE ([uint32]($secs / 2))))
            $o.AddRange([byte[]](59, 4)); $o.AddRange([byte[]](UIntBE ([uint32]($secs * 7 / 8))))
        }
        $o.AddRange([byte[]](1, 4)); $o.AddRange([byte[]](IpBytes $script:cfg.Mask))
        if ($script:cfg.Gateway) { $o.AddRange([byte[]](3, 4)); $o.AddRange([byte[]](IpBytes $script:cfg.Gateway)) }
        if ($script:cfg.Dns.Count -gt 0) {
            $o.AddRange([byte[]](6, [byte](4 * $script:cfg.Dns.Count)))
            foreach ($d in $script:cfg.Dns) { $o.AddRange([byte[]](IpBytes $d)) }
        }
        $bc = UIntToIp ([uint32](($script:cfg.StartU -band (IpToUInt $script:cfg.Mask)) + (4294967295 - (IpToUInt $script:cfg.Mask))))
        $o.AddRange([byte[]](28, 4)); $o.AddRange([byte[]](IpBytes $bc))
    }
    $o.Add(255)
    $out = New-Object System.Collections.Generic.List[byte]
    $out.AddRange($p); $out.AddRange($o)
    while ($out.Count -lt 300) { $out.Add(0) }   # pad to BOOTP minimum
    return $out.ToArray()
}

function Send-Reply([byte[]]$req, [byte[]]$pkt, [int]$type) {
    $giaddr = (New-Object System.Net.IPAddress (,[byte[]]$req[24..27])).ToString()
    $ciaddr = (New-Object System.Net.IPAddress (,[byte[]]$req[12..15])).ToString()
    if ($giaddr -ne '0.0.0.0') {
        $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($giaddr)), 67
    } elseif ($ciaddr -ne '0.0.0.0' -and $type -ne 6 -and (In-ServedNet $ciaddr)) {
        $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($ciaddr)), 68
    } else {
        $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Broadcast), 68
    }
    [void]$script:udp.Send($pkt, $pkt.Length, $ep)
}

function Handle-Packet([byte[]]$d) {
    if ($d.Length -lt 240 -or $d[0] -ne 1) { return }
    if (-not ($d[236] -eq 99 -and $d[237] -eq 130 -and $d[238] -eq 83 -and $d[239] -eq 99)) { return }
    $opts = Parse-Options $d
    if (-not $opts.ContainsKey(53)) { return }
    $type = [int]$opts[53][0]
    $hlen = [math]::Min([int]$d[2], 16); if ($hlen -lt 1) { $hlen = 6 }
    $mac  = ($d[28..(27 + $hlen)] | ForEach-Object { $_.ToString('X2') }) -join ':'
    $hostname = if ($opts.ContainsKey(12)) { Clean-Text $opts[12] } else { '' }
    $vendor   = if ($opts.ContainsKey(60)) { Clean-Text $opts[60] } else { '' }
    $reqIp    = if ($opts.ContainsKey(50) -and $opts[50].Length -eq 4) { (New-Object System.Net.IPAddress (,[byte[]]$opts[50])).ToString() } else { $null }
    $srvId    = if ($opts.ContainsKey(54) -and $opts[54].Length -eq 4) { (New-Object System.Net.IPAddress (,[byte[]]$opts[54])).ToString() } else { $null }
    $ciaddr   = (New-Object System.Net.IPAddress (,[byte[]]$d[12..15])).ToString()
    $tname    = $MsgNames[$type]; if (-not $tname) { $tname = "TYPE$type" }

    # only answer relays in a subnet we serve; the relay address is where the reply gets sent
    $giaddr = (New-Object System.Net.IPAddress (,[byte[]]$d[24..27])).ToString()
    if ($giaddr -ne '0.0.0.0' -and -not (In-ServedNet $giaddr)) {
        Log "!! Ignored $tname from $mac - relay $giaddr is outside the served subnet"
        return
    }

    # host tracking
    $h = $script:hosts[$mac]
    if (-not $h -and $script:hosts.Count -ge $script:maxHosts) {
        # drop the oldest tenth, devices that never got an address first
        $drop = @($script:hosts.Values | Sort-Object @{e={[bool]$_.IP}}, LastSeen | Select-Object -First ([int]($script:maxHosts / 10)))
        foreach ($x in $drop) { $script:hosts.Remove($x.MAC) }
    }
    if (-not $h) { $h = [pscustomobject]@{ MAC = $mac; Hostname = ''; Vendor = ''; IP = ''; LastMsg = ''; LastSeen = $null; Count = 0 }; $script:hosts[$mac] = $h }
    if ($hostname) { $h.Hostname = $hostname }
    if ($vendor)   { $h.Vendor = $vendor }
    $h.LastMsg = $tname; $h.LastSeen = Get-Date; $h.Count++

    Log ("<- {0} from {1} {2}{3}" -f $tname, $mac, $(if ($hostname) { "($hostname) " } else { '' }), $(if ($reqIp) { "req=$reqIp" } else { '' }))
    $now = [datetime]::UtcNow

    switch ($type) {
        1 { # DISCOVER
            $ip = Get-FreeIp $mac $reqIp
            if (-not $ip) { Log "!! Pool exhausted - no offer for $mac"; break }
            # a live lease stays as it is: a repeat (or faked) DISCOVER must not shorten it
            $l = $script:leases[$mac]
            if (-not ($l -and $l.State -eq 'Bound' -and $l.Expires -gt $now)) { Set-Lease $mac $ip $hostname 'Offered' $now.AddSeconds(60) }
            Send-Reply $d (Build-Reply $d 2 $ip $true) 2
            Log "-> OFFER $ip to $mac"
        }
        3 { # REQUEST
            if ($srvId -and $srvId -ne $script:cfg.ServerIP) {
                $l = $script:leases[$mac]
                if ($l -and $l.State -eq 'Offered') { $script:leases.Remove($mac) }
                Log "   $mac chose another server ($srvId)"
                break
            }
            $want = if ($reqIp) { $reqIp } elseif ($ciaddr -ne '0.0.0.0') { $ciaddr } else { $null }
            if ($want -and (In-Pool $want) -and (Is-IpFree $want $mac)) {
                Set-Lease $mac $want $hostname 'Bound' $now.AddSeconds($script:cfg.LeaseSecs)
                Send-Reply $d (Build-Reply $d 5 $want $true) 5
                $h.IP = $want
                Log "-> ACK $want to $mac"
                $script:saveDue = $true
            } else {
                Send-Reply $d (Build-Reply $d 6 $null $false) 6
                Log "-> NAK to $mac (requested $want)"
            }
        }
        4 { # DECLINE
            # only the device we gave the address to may decline it
            $l = $script:leases[$mac]
            if ($reqIp -and $l -and $l.IP -eq $reqIp -and $l.State -in 'Offered','Bound' -and (In-Pool $reqIp) -and (-not $srvId -or $srvId -eq $script:cfg.ServerIP)) {
                $script:leases["DECLINED-$reqIp"] = [pscustomobject]@{ MAC = "DECLINED-$reqIp"; IP = $reqIp; Hostname = '(address conflict)'; State = 'Declined'; Expires = $now.AddMinutes(10) }
                $script:leases.Remove($mac)
                Log "!! $mac declined $reqIp (conflict) - quarantined 10 min"
            } else {
                Log "   ignored DECLINE from $mac - it does not hold $reqIp"
            }
        }
        7 { # RELEASE
            $l = $script:leases[$mac]
            if ($l -and $l.IP -eq $ciaddr -and (-not $srvId -or $srvId -eq $script:cfg.ServerIP)) { $l.State = 'Released'; $l.Expires = $now; Log "   $mac released $($l.IP)"; $script:saveDue = $true }
            else { Log "   ignored RELEASE from $mac - it does not match a lease" }
        }
        8 { # INFORM
            Send-Reply $d (Build-Reply $d 5 $null $false) 5
            Log "-> ACK (inform) to $mac"
        }
    }
    $script:dirty = $true
}

# ---------- Start / Stop ----------
function Remove-FirewallRule { Get-NetFirewallRule -DisplayName $script:fwRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
function Start-Dhcp {
    if ($cmbIf.SelectedIndex -lt 0) { [void][Windows.Forms.MessageBox]::Show('Select an interface.'); return }
    $iface = $script:ifaces[$cmbIf.SelectedIndex]
    foreach ($t in @($txtStart, $txtEnd)) {
        if (-not (Test-Ip $t.Text)) { [void][Windows.Forms.MessageBox]::Show("Invalid IP: '$($t.Text)'"); return }
    }
    if (-not (Test-Mask $txtMask.Text)) { [void][Windows.Forms.MessageBox]::Show("Invalid subnet mask: '$($txtMask.Text)'"); return }
    if ($txtGw.Text.Trim() -and -not (Test-Ip $txtGw.Text)) { [void][Windows.Forms.MessageBox]::Show('Invalid gateway'); return }
    $dns = @($txtDns.Text -split '[,; ]+' | Where-Object { $_ } )
    foreach ($x in $dns) { if (-not (Test-Ip $x)) { [void][Windows.Forms.MessageBox]::Show("Invalid DNS: $x"); return } }
    $mins = 0
    if (-not [int]::TryParse($txtLease.Text, [ref]$mins) -or $mins -lt 1 -or $mins -gt 525600) { [void][Windows.Forms.MessageBox]::Show('Lease time must be 1 to 525600 minutes (one year)'); return }

    $s = IpToUInt $txtStart.Text.Trim(); $e = IpToUInt $txtEnd.Text.Trim(); $m = IpToUInt $txtMask.Text.Trim()
    if ($s -gt $e) { [void][Windows.Forms.MessageBox]::Show('Pool start must be <= pool end'); return }
    # the free-address search walks the whole pool, so a huge one would freeze the window
    if ($e - $s -ge 4096) { [void][Windows.Forms.MessageBox]::Show('Pool is limited to 4096 addresses'); return }
    $srvU = IpToUInt $iface.IP
    if ((($s -band $m) -ne ($srvU -band $m)) -or (($e -band $m) -ne ($srvU -band $m))) {
        $r = [Windows.Forms.MessageBox]::Show("Pool is not in the interface's subnet ($($iface.IP)/$($iface.Mask)). Start anyway?", 'Warning', 'YesNo', 'Warning')
        if ($r -ne 'Yes') { return }
    }

    $gw  = if ($txtGw.Text.Trim()) { UIntToIp (IpToUInt $txtGw.Text.Trim()) } else { '' }
    $dns = @($dns | ForEach-Object { UIntToIp (IpToUInt $_) })
    $script:cfg = [pscustomobject]@{
        ServerIP = $iface.IP; IfMask = $iface.Mask; StartU = $s; EndU = $e; Mask = $txtMask.Text.Trim()
        Gateway = $gw; Dns = $dns; LeaseSecs = $mins * 60
        Reserved = (Get-Reserved $iface.IP $gw $dns $s $m)
    }

    try {
        $u = New-Object System.Net.Sockets.UdpClient
        $u.ExclusiveAddressUse = $true   # no other program may share the port
        $u.EnableBroadcast = $true
        $u.Client.Bind((New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($iface.IP)), 67))
        $script:udp = $u
    } catch {
        $err = $_
        if ($u) { $u.Close() }
        [void][Windows.Forms.MessageBox]::Show("Could not bind UDP port 67 on $($iface.IP):`n$($err.Exception.Message)`n`nIs another DHCP server (or ICS) running?", 'Error', 'OK', 'Error')
        return
    }
    try {
        # this program and this interface only; removed again on Stop
        Remove-FirewallRule
        $exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        New-NetFirewallRule -DisplayName $script:fwRule -Direction Inbound -Protocol UDP -LocalPort 67 -Program $exe -InterfaceAlias $iface.Name -Action Allow -ErrorAction Stop | Out-Null
    } catch { Log "Warning: could not add firewall rule: $($_.Exception.Message)" }

    $script:running = $true
    Set-UiRunning $true
    Log ("=== DHCP started on {0} ({1})  pool {2} - {3}" -f $iface.Name, $iface.IP, $txtStart.Text, $txtEnd.Text)
}

function Stop-Dhcp {
    if ($script:udp) { try { $script:udp.Close() } catch { } ; $script:udp = $null }
    $script:running = $false
    Set-UiRunning $false
    $script:saveDue = $false
    Save-Leases
    try { Remove-FirewallRule } catch { Log "Warning: could not remove firewall rule: $($_.Exception.Message)" }
    Log '=== DHCP stopped'
}

# ---------- UI refresh ----------
function Refresh-Lists {
    $now = [datetime]::UtcNow
    $selected = @($lvLeases.SelectedItems | ForEach-Object { $_.SubItems[1].Text })
    $top = if ($lvLeases.TopItem) { $lvLeases.TopItem.Index } else { 0 }
    $lvLeases.BeginUpdate(); $lvLeases.Items.Clear()
    foreach ($l in ($script:leases.Values | Sort-Object { try { IpToUInt $_.IP } catch { 0 } })) {
        $state = $l.State
        if ($state -eq 'Bound' -and $l.Expires -le $now) { $state = 'Expired' }
        $left = $l.Expires - $now
        $remain = if ($left.Ticks -le 0) { '-' } elseif ($left.Days) { '{0}d {1:hh\:mm\:ss}' -f $left.Days, $left } else { '{0:hh\:mm\:ss}' -f $left }
        $it = New-Object Windows.Forms.ListViewItem($l.IP)
        [void]$it.SubItems.Add($l.MAC); [void]$it.SubItems.Add([string]$l.Hostname)
        [void]$it.SubItems.Add($state); [void]$it.SubItems.Add($l.Expires.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')); [void]$it.SubItems.Add($remain)
        if ($state -eq 'Bound') { $it.ForeColor = [Drawing.Color]::DarkGreen } elseif ($state -ne 'Offered') { $it.ForeColor = [Drawing.Color]::Gray }
        [void]$lvLeases.Items.Add($it)
        if ($selected -contains $l.MAC) { $it.Selected = $true }
    }
    $lvLeases.EndUpdate()
    if ($top -gt 0 -and $top -lt $lvLeases.Items.Count) { $lvLeases.TopItem = $lvLeases.Items[$top] }

    $lvHosts.BeginUpdate(); $lvHosts.Items.Clear()
    foreach ($h in ($script:hosts.Values | Sort-Object LastSeen -Descending)) {
        $it = New-Object Windows.Forms.ListViewItem([string]$h.Hostname)
        [void]$it.SubItems.Add($h.MAC); [void]$it.SubItems.Add([string]$h.IP); [void]$it.SubItems.Add([string]$h.Vendor)
        [void]$it.SubItems.Add($h.LastMsg); [void]$it.SubItems.Add($(if ($h.LastSeen) { $h.LastSeen.ToString('HH:mm:ss') } else { '' })); [void]$it.SubItems.Add([string]$h.Count)
        [void]$lvHosts.Items.Add($it)
    }
    $lvHosts.EndUpdate()

    $bound = @($script:leases.Values | Where-Object { $_.State -eq 'Bound' -and $_.Expires -gt $now }).Count
    $poolSize = if ($script:cfg) { [int]($script:cfg.EndU - $script:cfg.StartU + 1) } else { 0 }
    $lblCount.Text = "Active leases: $bound" + $(if ($poolSize) { " / $poolSize" } else { '' }) + "    Hosts seen: $($script:hosts.Count)"
    $script:dirty = $false
}

function Set-UiRunning([bool]$on) {
    $btnStart.Enabled = -not $on; $btnStop.Enabled = $on
    foreach ($c in @($cmbIf, $btnRefresh, $txtStart, $txtEnd, $txtMask, $txtGw, $txtDns, $txtLease)) { $c.Enabled = -not $on }
    if ($on) { $lblStatus.Text = "RUNNING on $($script:cfg.ServerIP)"; $lblStatus.ForeColor = [Drawing.Color]::DarkGreen }
    else     { $lblStatus.Text = 'STOPPED'; $lblStatus.ForeColor = [Drawing.Color]::DarkRed }
}

# ---------- Build form ----------
$form = New-Object Windows.Forms.Form
$form.Text = 'Portable DHCP Server'
$form.Size = New-Object Drawing.Size(900, 640)
$form.MinimumSize = New-Object Drawing.Size(780, 500)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object Drawing.Font('Segoe UI', 9)

function Add-Label($text, $x, $y) { $l = New-Object Windows.Forms.Label; $l.Text = $text; $l.Location = New-Object Drawing.Point($x, ($y + 3)); $l.AutoSize = $true; $form.Controls.Add($l); $l }
function Add-Text($x, $y, $w) { $t = New-Object Windows.Forms.TextBox; $t.Location = New-Object Drawing.Point($x, $y); $t.Width = $w; $form.Controls.Add($t); $t }

[void](Add-Label 'Interface:' 12 12)
$cmbIf = New-Object Windows.Forms.ComboBox
$cmbIf.DropDownStyle = 'DropDownList'; $cmbIf.Location = New-Object Drawing.Point(90, 12); $cmbIf.Width = 560
$cmbIf.Anchor = 'Top,Left,Right'
$form.Controls.Add($cmbIf)
$btnRefresh = New-Object Windows.Forms.Button; $btnRefresh.Text = 'Refresh'; $btnRefresh.Location = New-Object Drawing.Point(660, 11); $btnRefresh.Width = 80
$btnRefresh.Anchor = 'Top,Right'; $form.Controls.Add($btnRefresh)

[void](Add-Label 'Pool start:' 12 46);  $txtStart = Add-Text 90 46 120
[void](Add-Label 'Pool end:' 222 46);   $txtEnd   = Add-Text 290 46 120
[void](Add-Label 'Subnet mask:' 422 46); $txtMask = Add-Text 510 46 120
[void](Add-Label 'Gateway:' 12 78);     $txtGw    = Add-Text 90 78 120
[void](Add-Label 'DNS:' 222 78);        $txtDns   = Add-Text 290 78 200
[void](Add-Label 'Lease (min):' 502 78); $txtLease = Add-Text 580 78 50; $txtLease.Text = '60'

$btnStart = New-Object Windows.Forms.Button; $btnStart.Text = 'Start'; $btnStart.Location = New-Object Drawing.Point(12, 112); $btnStart.Size = New-Object Drawing.Size(90, 30)
$btnStop  = New-Object Windows.Forms.Button; $btnStop.Text  = 'Stop';  $btnStop.Location  = New-Object Drawing.Point(110, 112); $btnStop.Size = New-Object Drawing.Size(90, 30)
$form.Controls.AddRange(@($btnStart, $btnStop))
$lblStatus = New-Object Windows.Forms.Label; $lblStatus.Location = New-Object Drawing.Point(215, 119); $lblStatus.AutoSize = $true
$lblStatus.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold); $form.Controls.Add($lblStatus)
$lblCount = New-Object Windows.Forms.Label; $lblCount.Location = New-Object Drawing.Point(430, 121); $lblCount.AutoSize = $true; $form.Controls.Add($lblCount)

$tabs = New-Object Windows.Forms.TabControl
$tabs.Location = New-Object Drawing.Point(12, 152); $tabs.Size = New-Object Drawing.Size(860, 440); $tabs.Anchor = 'Top,Bottom,Left,Right'
$form.Controls.Add($tabs)

function New-ListView([string[]]$cols, [int[]]$widths) {
    $lv = New-Object Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.GridLines = $true; $lv.Dock = 'Fill'
    for ($i = 0; $i -lt $cols.Count; $i++) { [void]$lv.Columns.Add($cols[$i], $widths[$i]) }
    return $lv
}
$tpLeases = New-Object Windows.Forms.TabPage('Leases')
$lvLeases = New-ListView @('IP Address','MAC Address','Hostname','State','Expires','Remaining') @(120,140,180,80,150,90)
$tpLeases.Controls.Add($lvLeases)
$tpHosts = New-Object Windows.Forms.TabPage('Hosts')
$lvHosts = New-ListView @('Hostname','MAC Address','IP Address','Vendor Class','Last Msg','Last Seen','Packets') @(160,140,110,170,80,80,60)
$tpHosts.Controls.Add($lvHosts)
$tpLog = New-Object Windows.Forms.TabPage('Log')
$txtLog = New-Object Windows.Forms.TextBox; $txtLog.Multiline = $true; $txtLog.ReadOnly = $true; $txtLog.ScrollBars = 'Vertical'; $txtLog.Dock = 'Fill'
$txtLog.Font = New-Object Drawing.Font('Consolas', 9); $txtLog.BackColor = [Drawing.Color]::White
$tpLog.Controls.Add($txtLog)
$tabs.TabPages.AddRange(@($tpLeases, $tpHosts, $tpLog))

# Right-click: delete lease
$ctx = New-Object Windows.Forms.ContextMenuStrip
$miDel = $ctx.Items.Add('Delete lease')
$miDel.Add_Click({
    foreach ($it in $lvLeases.SelectedItems) { $script:leases.Remove($it.SubItems[1].Text) }
    Save-Leases; Refresh-Lists
})
$lvLeases.ContextMenuStrip = $ctx

# ---------- Events ----------
$cmbIf.Add_SelectedIndexChanged({ Fill-Defaults })
$btnRefresh.Add_Click({ Load-Interfaces })
$btnStart.Add_Click({ Start-Dhcp; Refresh-Lists })
$btnStop.Add_Click({ Stop-Dhcp; Refresh-Lists })

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 100
$script:tick = 0
$script:nextRefresh = Get-Date
$timer.Add_Tick({
    if ($script:running -and $script:udp) {
        try {
            # at most 50 packets or 50 ms per tick, so a flood can't lock up the window
            $n = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($script:udp -and $script:udp.Available -gt 0 -and $n -lt 50 -and $sw.ElapsedMilliseconds -lt 50) {
                $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
                $data = $script:udp.Receive([ref]$ep)
                try { Handle-Packet $data } catch { Log "Error handling packet: $($_.Exception.Message)" }
                $n++
            }
        } catch { Log "Socket error: $($_.Exception.Message)" }
    }
    $script:tick++
    if ($script:saveDue -and ($script:tick % 10 -eq 0)) { $script:saveDue = $false; Save-Leases }   # at most one write a second
    if (($script:dirty -or ($script:tick % 10 -eq 0)) -and (Get-Date) -ge $script:nextRefresh) {   # refresh countdowns every second
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Refresh-Lists
        $script:nextRefresh = (Get-Date).AddMilliseconds(4 * $sw.ElapsedMilliseconds)   # long lists refresh less often
    }
})

$form.Add_FormClosing({ $timer.Stop(); if ($script:running) { Stop-Dhcp } })

# ---------- Launch ----------
# clear a rule left by a killed run, unless a server is listening now
try { if (-not (Get-NetUDPEndpoint -LocalPort 67 -ErrorAction SilentlyContinue)) { Remove-FirewallRule } } catch { }
Load-Leases
Load-Interfaces
Set-UiRunning $false
Refresh-Lists
Log 'Ready. Select an interface, check the pool settings, and press Start.'
$timer.Start()
[void]$form.ShowDialog()
