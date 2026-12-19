# Windows end-to-end test for Mirage Connect (docs/windows-dataplane.md, "End-to-end test").
#
# Run ONLY on a disposable Windows Server test machine (it installs the Wintun and WinDivert drivers), never on a
# build machine. As Administrator, from a folder holding a LAB build (cargo build --release --features lab) of
# mirage-connect.exe plus wintun.dll, WinDivert.dll and WinDivert64.sys:
#
#   .\windows-e2e.ps1 -Api http://<test API>:8080 -Token <unused test token> -Player <player host> -PlayerIp <its IP>
#
# It needs, reachable from this machine:
#   - a Mirage test host with this service applied, and a test API that enrolls this machine's key for it;
#   - a player machine outside this server, with SSH access from here (`ssh <player>` without a password) and
#     tests/player_probe.py copied to its home directory.
# The game here is a UDP and TCP echo bound to 0.0.0.0 on port 28015 (tcp+udp in the test service).
param(
    [Parameter(Mandatory = $true)][string]$Api,
    [Parameter(Mandatory = $true)][string]$Token,
    [Parameter(Mandatory = $true)][string]$Player,
    [Parameter(Mandatory = $true)][string]$PlayerIp,
    [Parameter(Mandatory = $true)][string]$MirageIp,
    [int]$Port = 28015
)
$ErrorActionPreference = 'Stop'
$failed = @()
function Check([string]$name, [scriptblock]$test) {
    try { $ok = & $test } catch { $ok = $false; Write-Host "  ($($_.Exception.Message))" }
    if ($ok) { Write-Host "PASS $name" } else { Write-Host "FAIL $name"; $script:failed += $name }
}
function Mc { & .\mirage-connect.exe @args 2>&1 | Out-String }
function WaitUp {
    for ($i = 0; $i -lt 90; $i++) { & .\mirage-connect.exe status *> $null; if ($LASTEXITCODE -eq 0) { return $true }; Start-Sleep -Milliseconds 500 }
    Mc status | Write-Host; return $false
}
function PlayerProbe([string]$ip) {
    ssh $Player "python3 player_probe.py probe $ip $Port" | ConvertFrom-Json
}
$peers = Join-Path $env:TEMP 'mc-e2e-peers.log'
$env:MIRAGE_CONNECT_API = $Api
$local = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress

Write-Host '== the game: UDP and TCP echo on 0.0.0.0'
$game = Start-Job -ArgumentList $Port -ScriptBlock {
    param($p)
    $u = New-Object Net.Sockets.UdpClient($p)
    $t = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $p); $t.Start()
    $log = Join-Path $env:TEMP 'mc-e2e-peers.log'
    while ($true) {
        if ($u.Available) {
            $ep = $null; $d = $u.Receive([ref]$ep); $text = [Text.Encoding]::ASCII.GetString($d)
            Add-Content $log "udp $($ep.Address) $text"
            if ($text -match '^ping-out (\S+) (\d+)$') {
                # The game itself opens a flow to the player, from its game port, outside the tunnel.
                $hello = [Text.Encoding]::ASCII.GetBytes('hello')
                [void]$u.Send($hello, $hello.Length, [Net.IPEndPoint]::new([Net.IPAddress]::Parse($Matches[1]), [int]$Matches[2]))
            } else { [void]$u.Send($d, $d.Length, $ep) }
        }
        if ($t.Pending()) {
            $c = $t.AcceptTcpClient(); Add-Content $log "tcp $($c.Client.RemoteEndPoint.Address)"
            $s = $c.GetStream(); $buf = New-Object byte[] 65536
            while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { $s.Write($buf, 0, $n) }
            $c.Close()
        }
        Start-Sleep -Milliseconds 5
    }
}
New-NetFirewallRule -DisplayName 'mc-e2e game' -Direction Inbound -Protocol UDP -LocalPort $Port -Action Allow -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'mc-e2e game tcp' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Any | Out-Null

Write-Host '== enroll and install the service'
$env:MIRAGE_CONNECT_TOKEN = $Token
Check 'enroll (token from the environment, never argv)' { (Mc enroll) -match 'service installed' }
Remove-Item Env:MIRAGE_CONNECT_TOKEN
Check 'state folder is admin-only' {
    $acl = Get-Acl "$env:ProgramData\Mirage Connect"
    $acl.AreAccessRulesProtected -and ($acl.Owner -match 'Administrators') -and
        -not ($acl.Access | Where-Object { $_.IdentityReference -notmatch 'SYSTEM|Administrators' })
}
Check 'connected' { WaitUp }
Check 'adapter weak host receive' { (Get-NetIPInterface -InterfaceAlias 'Mirage' -AddressFamily IPv4).WeakHostReceive -eq 'Enabled' }
Check 'adapter has no default route' { -not (Get-NetRoute -InterfaceAlias 'Mirage' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) }

Write-Host '== players through Mirage'
$r = PlayerProbe $MirageIp
Check 'udp reply comes from the Mirage address' { $r.udp[0].from -eq "${MirageIp}:$Port" }
Check 'tcp through the tunnel' { $r.tcp.connected }
Check 'the game saw the player address' { (Get-Content $peers) -match "udp $PlayerIp " -and -not ((Get-Content $peers) -match 'udp 100\.') }

Write-Host '== the lock'
$d = PlayerProbe $local
Check 'lock drops direct players' { -not $d.udp[0].from -and -not $d.tcp.connected }
# Review C6: a flow the game itself opened (outside the tunnel) must not let packets in past the lock. The player
# asks, through Mirage, for a "hello" from the game port; then answers it directly to this server's own address.
$job = Start-Job -ArgumentList $Player -ScriptBlock { param($pl) ssh $pl 'python3 player_probe.py reply-to-hello 40000 15' }
Start-Sleep -Seconds 2
ssh $Player "python3 player_probe.py send $MirageIp $Port 'ping-out $PlayerIp 40000'"
$hello = Receive-Job (Wait-Job $job -Timeout 20) | ConvertFrom-Json
Remove-Job $job -Force
Check 'the game opened a flow to the player' { $hello.got }
Start-Sleep -Seconds 2
Check 'an answer on that flow is still dropped by the lock (no flow state bypass)' { -not ((Get-Content $peers) -match ' spoof$') }
Mc lock off | Out-Null; [void](WaitUp)
$d = PlayerProbe $local
Check 'no-lock answers directly, from this address' { $d.udp[0].from -eq "${local}:$Port" }
Mc lock on | Out-Null; [void](WaitUp)

Write-Host '== down removes everything'
Mc down | Out-Null
Check 'adapter gone' { -not (Get-NetAdapter -Name 'Mirage' -ErrorAction SilentlyContinue) }
Check 'lock filters gone' {
    netsh wfp show filters file="$env:TEMP\mc-wfp.xml" | Out-Null
    -not ((Get-Content "$env:TEMP\mc-wfp.xml" -Raw) -match 'Mirage Connect')
}

Stop-Job $game; Remove-Job $game
Remove-NetFirewallRule -DisplayName 'mc-e2e game', 'mc-e2e game tcp'
Mc uninstall | Out-Null
if ($failed.Count -eq 0) { Write-Host 'WINDOWS E2E: ALL PASSED'; exit 0 }
Write-Host "WINDOWS E2E FAILED: $($failed -join ', ')"; exit 1
