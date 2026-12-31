# Checks the server's functions: no window, socket, firewall or admin rights needed.
#   powershell -NoProfile -STA -ExecutionPolicy Bypass -File Test-DhcpServer.ps1
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'DhcpServer.ps1'), [ref]$null, [ref]$parseErrors)
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
function Log($m) { }
function Send-Reply($req, $pkt, $type) { }

$script:failed = 0
function Check([string]$name, $ok) { if ($ok) { "ok    $name" } else { "FAIL  $name"; $script:failed++ } }

$MsgNames = @{ 1='DISCOVER'; 3='REQUEST'; 7='RELEASE' }
$script:maxHosts = 1000
$script:hosts = @{}
$script:cfg = [pscustomobject]@{ ServerIP='10.0.0.1'; IfMask='255.255.255.0'; StartU=(IpToUInt '10.0.0.100'); EndU=(IpToUInt '10.0.0.200')
    Mask='255.255.255.0'; Gateway=''; Dns=@(); LeaseSecs=3600; Reserved=@{} }
$mac = 'AA:00:00:00:00:00'
function New-Lease { [pscustomobject]@{ MAC=$mac; IP='10.0.0.100'; Hostname='pc'; State='Bound'; Expires=[datetime]::UtcNow.AddHours(1) } }
function New-Packet([int]$type, [string]$ciaddr = '0.0.0.0') {
    $p = New-Object byte[] 244
    $p[0] = 1; $p[1] = 1; $p[2] = 6; $p[28] = 0xAA
    [Array]::Copy((IpBytes $ciaddr), 0, $p, 12, 4)
    [Array]::Copy([byte[]](99, 130, 83, 99, 53, 1, $type, 255), 0, $p, 236, 8)
    return ,$p
}

# the tests load only functions, so catch a syntax error anywhere else in the script
Check 'script parses' (-not $parseErrors)

# addresses and masks
Check 'accepts a full address' (Test-Ip ' 192.168.1.10 ')
foreach ($bad in '192.168.1', '5', '010.0.0.1', '256.1.1.1', '') { Check "rejects address '$bad'" (-not (Test-Ip $bad)) }
Check 'accepts a /23 mask' (Test-Mask '255.255.254.0')
foreach ($bad in '255.0.255.0', '0.0.0.0') { Check "rejects mask $bad" (-not (Test-Mask $bad)) }

# leases
$script:leases = @{ $mac = New-Lease }
Handle-Packet (New-Packet 1)
Check 'DISCOVER keeps a live lease' ($script:leases[$mac].State -eq 'Bound' -and $script:leases[$mac].Expires -gt [datetime]::UtcNow.AddMinutes(50))
Handle-Packet (New-Packet 7 '10.0.0.150')
Check 'RELEASE for another address is ignored' ($script:leases[$mac].State -eq 'Bound')
Handle-Packet (New-Packet 7 '10.0.0.100')
Check 'RELEASE for the leased address works' ($script:leases[$mac].State -eq 'Released')

# saving
$script:leaseFile = Join-Path ([IO.Path]::GetTempPath()) "dhcp-test-$PID.json"
foreach ($n in 1, 0) {
    $script:leases = @{}
    if ($n) { $script:leases[$mac] = New-Lease }
    $want = if ($n) { $script:leases[$mac].Expires }
    Save-Leases
    $script:leases = @{}
    Load-Leases
    Check "saves and loads $n lease(s)" ($script:leases.Count -eq $n -and (-not $n -or $script:leases[$mac].Expires -eq $want))
}
Set-Content $script:leaseFile '[ { "MAC": "AA", "IP": "10.0.0.1'
Load-Leases
Check 'keeps a copy of a damaged file' (Test-Path "$($script:leaseFile).bad")
Remove-Item "$($script:leaseFile)*"

# selection survives the once-a-second refresh
$lvLeases = New-Object Windows.Forms.ListView; $lvLeases.View = 'Details'; $null = $lvLeases.Handle
$lvHosts = New-Object Windows.Forms.ListView
$lblCount = New-Object Windows.Forms.Label
$script:leases = @{ $mac = New-Lease }
Refresh-Lists
$lvLeases.Items[0].Selected = $true
Refresh-Lists
Check 'refresh keeps the selected lease' ($lvLeases.SelectedItems.Count -eq 1)

if ($script:failed) { "$($script:failed) failed"; exit 1 }
'All passed'
