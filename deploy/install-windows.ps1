<#
.SYNOPSIS
  Install SwarmSentinel on a Windows 10/11 PC by giving it a small Ubuntu (WSL2) to run in, then using the normal installer.

.DESCRIPTION
  SwarmSentinel's agents are Linux programs, so on Windows they run inside WSL2 (Windows' built-in Linux).
  What this means for protection: the dashboard, the AI panel and the threat feeds work fully; the host sensors
  watch the Ubuntu inside WSL2, NOT Windows itself. To watch Windows too, also install the native Windows agent on this PC
  (deploy/install-windows-agent.ps1) and point it at this hub.

  What it does, in order. Nothing is changed until you drop -CheckOnly:
    1. Checks the PC (Windows version, memory, disk, virtualization, administrator rights).
    2. Installs WSL2 and Ubuntu 24.04 if they are missing, ONLY with -AllowRestart: it turns on Windows features and needs a
       restart (run the script again after it). Without -AllowRestart it stops and changes nothing.
    3. A hub: lets the other PCs on your network reach it, so they can report to it as machines (nodes). WSL2 hides
       its Ubuntu from the network, so this sets up the way in: "mirrored" networking on Windows 11 22H2 or newer (Ubuntu
       uses this PC's own address), or a port forward on older Windows, plus firewall rules that allow port 5000 from your
       local network only. -LocalOnly skips this (the dashboard then opens on this PC only). If Tailscale is on this PC
       (or with -AllowTailscale), port 5000 is also allowed from Tailscale addresses (100.64.0.0/10), for machines at
       other locations.
    4. Turns on systemd inside Ubuntu, so the services start like on a normal Ubuntu machine.
    5. Unpacks your SwarmSentinel package inside Ubuntu and runs deploy/install.sh there.
    6. Adds a Windows scheduled task that starts WSL2 and keeps it running, because Windows stops an idle WSL2 and the
       services with it. It runs as YOU: WSL2's Ubuntu belongs to the account that installed it, so a task running as
       SYSTEM (as before 2026-12) cannot see it. It starts when you sign in; -StartBeforeSignIn asks for your Windows
       password once so it starts when the PC boots, before anyone signs in.

.PARAMETER Package
  The .tar.gz made by deploy/make-release.sh on a machine that has the repository (the repository itself is private).

.PARAMETER Role
  hub (default): dashboard, API and every agent.   node: host sensors only, reports to a hub (needs -HubUrl and -EnrollCode).

.PARAMETER LocalOnly
  A hub that only this PC uses: no network setup and no firewall rules, and the dashboard listens on this PC only.

.PARAMETER AllowTailscale
  Also let machines at other locations reach the hub over Tailscale: port 5000 from 100.64.0.0/10 (Tailscale's addresses).
  Done without asking when this PC has a Tailscale adapter; use this when Tailscale goes on later. Never forward port
  5000 on your router instead: the hub speaks plain HTTP (deploy/tls/README.md).

.PARAMETER StartBeforeSignIn
  Start the hub when the PC boots, before anyone signs in. Windows needs your password for that (asked once, stored by
  Windows' Task Scheduler, never by SwarmSentinel). Without it the hub starts when you sign in.

.PARAMETER SkipModels
  A hub normally also downloads local AI models sized to the PC's memory (about 12 GB with 16 GB of memory or more: gemma4:12b
  and hermes3), so the AI panel has local voices from the start. Add a free Groq key for the third voice a full verdict needs.
  -SkipModels leaves the download out; deploy/get-models.sh does it later.

.PARAMETER CheckOnly
  Only look and report what would happen. Changes nothing. Run this first.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File deploy\install-windows.ps1 -CheckOnly
  powershell -ExecutionPolicy Bypass -File deploy\install-windows.ps1 -Package C:\Users\me\Downloads\swarmsentinel-v1.tar.gz

.NOTES
  -CheckOnly has run on a real Windows 11 PC; the full install with network setup has not yet. It stops at the first thing
  it cannot do and says why.
#>
param(
    [string]$Package = "",
    [ValidateSet("hub", "node")][string]$Role = "hub",
    [string]$HubUrl = "",
    [string]$EnrollCode = "",
    [string]$Distro = "Ubuntu-24.04",
    [switch]$CheckOnly,
    [switch]$SkipModels,
    [switch]$LocalOnly,
    [switch]$AllowTailscale,    # also allow port 5000 from Tailscale (100.64.0.0/10); automatic when Tailscale is on this PC
    [switch]$StartBeforeSignIn,
    [switch]$AllowRestart       # needed only when WSL2 is missing: installing it turns on Windows features and needs a restart
)

$ErrorActionPreference = "Stop"
$script:Problems = @()

function Say($text)  { Write-Host $text }
function Fail($text) { Write-Host "STOP: $text" -ForegroundColor Red; exit 1 }
function Note-Problem($text) { $script:Problems += $text; Write-Host "  [!] $text" -ForegroundColor Yellow }
function Note-Ok($text) { Write-Host "  [ok] $text" -ForegroundColor Green }

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ThisPc {
    Say "1. Checking this PC"
    $build = [Environment]::OSVersion.Version.Build
    if ($build -ge 19041) { Note-Ok "Windows build $build supports WSL2" } else { Note-Problem "Windows build $build is too old for WSL2 (needs 19041 or newer)" }

    $ramGb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
    if ($ramGb -ge 16) { Note-Ok "$ramGb GB of memory: enough to run local AI models" }
    elseif ($ramGb -ge 8) { Note-Ok "$ramGb GB of memory: the dashboard and cloud AI work; local models will be small" }
    else { Note-Problem "$ramGb GB of memory is too little for WSL2 plus SwarmSentinel" }

    $freeGb = [math]::Round((Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':'))).Free / 1GB)
    if ($freeGb -ge 30) { Note-Ok "$freeGb GB free on $env:SystemDrive" } else { Note-Problem "only $freeGb GB free on $env:SystemDrive (30 GB or more recommended; local AI models are several GB each)" }

    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    # The firmware flag reads False once Windows' own hypervisor is running, so a running hypervisor also counts as "on".
    $hypervisorRunning = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
    if ($cpu.VirtualizationFirmwareEnabled -or $hypervisorRunning) { Note-Ok "virtualization is available" }
    else { Note-Problem "virtualization looks switched off in the BIOS/UEFI (WSL2 needs it; look for 'Intel VT-x' or 'SVM')" }

    Test-WslPolicy
    if ($Role -eq "hub" -and -not $LocalOnly) {
        $mode = Get-HubNetworkMode
        if ($mode -eq "mirrored") { Note-Ok "other PCs can reach the hub through WSL 'mirrored' networking (this PC's own address)" }
        else { Say "  other PCs will reach the hub through a port forward (older Windows or WSL: mirrored networking needs Windows 11 22H2 and WSL 2.0.9)" }
        $lan = Get-LanAddress
        if ($lan) { Say "  machines will report to http://$($lan):5000 (give this PC a reserved address in your router so it never changes)" }
        else { Note-Problem "no network connection with a gateway found: other PCs could not reach this hub" }
        $ts = Get-Tailscale
        if ($ts -and $ts.Address) { Note-Ok "Tailscale is on this PC: machines at other locations will report to http://$($ts.Address):5000" }
        elseif ($ts) { Say "  Tailscale is on this PC but not connected: port 5000 will be allowed from Tailscale; connect it to get its address" }
        elseif ($AllowTailscale) { Say "  -AllowTailscale: port 5000 will be allowed from Tailscale addresses once Tailscale is on this PC" }
    }

    if (Test-Administrator) { Note-Ok "running as administrator" }
    elseif ($CheckOnly) { Say "  (not administrator: fine for a check, needed for the install)" }
    else { Fail "installing needs an administrator PowerShell (right-click PowerShell, Run as administrator)" }

    $gpu = (Get-CimInstance Win32_VideoController | Where-Object { $_.Name -match "NVIDIA" } | Select-Object -First 1).Name
    if ($gpu) { Say "  graphics card: $gpu (Ollama on Windows can use it, so AI answers are much faster)" }
    else { Say "  no NVIDIA graphics card found: local AI models will run on the processor and be slower" }
}

function Get-WslVersion {
    # `wsl --version` (Store WSL) prints "WSL version: 2.3.26.0" in UTF-16; the old inbox WSL does not know --version.
    # Windows PowerShell 5.1 turns a native program's error output into a stopping error under "Stop", so relax it here.
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { return $null }
    $ErrorActionPreference = "Continue"
    try { $raw = ((& wsl.exe --version 2>$null) -join "`n") -replace "`0", "" } catch { return $null }
    if ($raw -match 'WSL[^\d\r\n]*(\d+)\.(\d+)\.(\d+)') { return [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" }
    return $null
}

function Get-HubNetworkMode {
    # Mirrored networking needs Windows 11 22H2 (build 22621) or newer and WSL 2.0.9 or newer. Older: a port forward.
    if ($LocalOnly -or $Role -ne "hub") { return "none" }
    $build = [Environment]::OSVersion.Version.Build
    $wslVersion = Get-WslVersion
    if ($build -ge 22621 -and $wslVersion -and $wslVersion -ge [version]"2.0.9") { return "mirrored" }
    return "portproxy"
}

function Test-WslPolicy {
    # An organization can turn WSL off with Intune or Group Policy (Software\Policies\WSL). Then the hub needs a Linux machine.
    foreach ($name in @("AllowWSL")) {
        $value = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\WSL" -Name $name -ErrorAction SilentlyContinue).$name
        if ($null -ne $value -and $value -eq 0) {
            Note-Problem "your organization has turned WSL off on this PC (policy $name). Run the hub on a Linux machine or VM instead; this PC can still report to it with the Windows agent (deploy/install-windows-agent.ps1)"
        }
    }
}

function Get-LanAddress {
    # The address other PCs use: the IPv4 address of the network connection that has a default gateway.
    $config = Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1
    if ($config) { return ($config.IPv4Address | Select-Object -First 1).IPAddress }
    return $null
}

$TailscaleRange = "100.64.0.0/10"     # every Tailscale address is in it (carrier-grade NAT space)
function Test-TailscaleAddress([string]$address) {
    $p = $address -split '\.'
    return ($p.Count -eq 4 -and [int]$p[0] -eq 100 -and [int]$p[1] -ge 64 -and [int]$p[1] -le 127)
}

function Get-Tailscale {
    # 2026-12-20: a node at another site reached the hub over Tailscale (tailscale ping worked) but its requests to port
    # 5000 timed out: the rule allowed LocalSubnet only, and Tailscale peers are not on the local subnet. Tailscale's
    # Windows adapter is "Tailscale Tunnel"; $null when it is not on this PC, else its name and IPv4 address (none when
    # Tailscale is installed but logged out).
    $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Tailscale' } | Select-Object -First 1
    if (-not $adapter) { return $null }
    $ip = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { Test-TailscaleAddress $_.IPAddress } | Select-Object -First 1
    return [pscustomobject]@{ Alias = $adapter.Name; Address = $(if ($ip) { $ip.IPAddress } else { $null }) }
}

function Get-WslDistros {
    # `wsl --list` writes UTF-16, which PowerShell shows with gaps between letters; strip the NUL characters first.
    $raw = (& wsl.exe --list --quiet 2>$null) -join "`n"
    return ($raw -replace "`0", "") -split "`r?`n" | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_.Trim() }
}

function Test-WslReady {
    Say "2. Checking WSL2 and Ubuntu"
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { return $false }
    $names = @(Get-WslDistros)
    if ($names -contains $Distro) { Note-Ok "$Distro is installed"; return $true }
    Note-Problem "$Distro is not installed yet"
    return $false
}

function Install-Wsl {
    Say "   installing WSL2 and $Distro (a download of about 1 GB)"
    & wsl.exe --install -d $Distro --no-launch
    if (-not (@(Get-WslDistros) -contains $Distro)) {
        Say ""
        Say "WSL2 is set up but Windows needs a restart before Ubuntu appears."
        Say "Restart the PC, then run this same command again: it carries on from here."
        exit 0
    }
}

function Invoke-InUbuntu([string]$command) {
    # Runs one shell command as root inside Ubuntu and stops the whole script if it fails.
    & wsl.exe -d $Distro -u root -- bash -c $command
    if ($LASTEXITCODE -ne 0) { Fail "this step failed inside Ubuntu: $command" }
}

function Enable-Systemd {
    Say "4. Turning on systemd inside Ubuntu (so the services start like on a normal server)"
    Invoke-InUbuntu "grep -qs 'systemd *= *true' /etc/wsl.conf || printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf"
    & wsl.exe --terminate $Distro      # the setting is read when Ubuntu starts
    Start-Sleep -Seconds 3
    Invoke-InUbuntu "systemctl is-system-running --wait >/dev/null 2>&1; systemctl --version | head -1"
}

function ConvertTo-WslPath([string]$windowsPath) {
    # C:\Users\me\file.tar.gz becomes /mnt/c/Users/me/file.tar.gz, the way WSL mounts Windows drives. Done here rather than
    # with Ubuntu's `wslpath`, because backslashes get eaten on the way into Ubuntu and the answer came back empty.
    if ($windowsPath -notmatch '^([A-Za-z]):\\(.*)$') { Fail "cannot turn this path into a WSL path (use a package on a normal drive): $windowsPath" }
    return "/mnt/" + $Matches[1].ToLower() + "/" + ($Matches[2] -replace '\\', '/')
}

function Install-SwarmSentinel {
    Say "5. Unpacking the package and running the normal installer inside Ubuntu"
    if (-not (Test-Path $Package)) { Fail "package not found: $Package (make one with deploy/make-release.sh)" }
    $linuxPath = ConvertTo-WslPath (Resolve-Path $Package).Path
    Invoke-InUbuntu "id ssai >/dev/null 2>&1 || useradd -m -s /bin/bash ssai"
    Invoke-InUbuntu "rm -rf /opt/ssai-src && mkdir -p /opt/ssai-src && tar xzf '$linuxPath' -C /opt/ssai-src"
    # The package was unpacked by root, but the installer builds as the service account (ssai), which must own the folder.
    Invoke-InUbuntu "chown -R ssai:ssai /opt/ssai-src"
    # --no-models: this script downloads the models itself just below, so -SkipModels keeps working and the step is named.
    $options = "--user ssai --role $Role --no-models"
    # Inside WSL the hub listens on this PC only by default. A hub that other PCs report to must listen on all of
    # Ubuntu's addresses; the Windows firewall rules added in step 5 limit it to your local network.
    if ($Role -eq "hub" -and -not $LocalOnly) { $options += " --bind 0.0.0.0" }
    if ($Role -eq "node") {
        if (-not $HubUrl -or -not $EnrollCode) { Fail "a node needs -HubUrl and -EnrollCode (make a code in the hub's Settings page)" }
        $options += " --hub-url '$HubUrl' --enroll-code '$EnrollCode'"
    }
    Invoke-InUbuntu "cd /opt/ssai-src/SwarmSentinel && ./deploy/install.sh $options"
    if ($Role -eq "hub" -and -not $SkipModels) {
        Say "   downloading local AI models (several GB; this is the longest step)"
        Invoke-InUbuntu "cd /opt/ssai-src/SwarmSentinel && ./deploy/get-models.sh --user ssai"
    }
}

$HubPort = 5000
$WslCreatorId = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}"     # the Hyper-V firewall's id for WSL (Microsoft's documented value)
$StartScript = Join-Path $env:ProgramData "SwarmSentinel\start-hub.ps1"

function Set-MirroredNetworking {
    # .wslconfig belongs to the user and applies to every WSL distro of that user. Keep a backup; change one line only.
    $path = Join-Path $env:USERPROFILE ".wslconfig"
    $lines = @()
    if (Test-Path $path) {
        Copy-Item $path "$path.before-swarmsentinel" -Force
        $lines = @(Get-Content $path)
    }
    if (($lines -join "`n") -match '(?im)^\s*networkingMode\s*=\s*mirrored\s*$') { Note-Ok "WSL networking is already mirrored"; return $false }
    $out = New-Object System.Collections.Generic.List[string]
    $inWsl2 = $false; $done = $false
    foreach ($line in $lines) {
        if ($line -match '^\s*\[(.+)\]\s*$') {
            if ($inWsl2 -and -not $done) { $out.Add("networkingMode=mirrored"); $done = $true }
            $inWsl2 = ($Matches[1].Trim() -ieq "wsl2")
        }
        if ($inWsl2 -and $line -match '^\s*networkingMode\s*=') { $out.Add("networkingMode=mirrored"); $done = $true; continue }
        $out.Add($line)
    }
    if (-not $done) {
        if (-not $inWsl2) { $out.Add("[wsl2]") }
        $out.Add("networkingMode=mirrored")
    }
    Set-Content -Path $path -Value $out -Encoding ascii
    Note-Ok "WSL networking set to mirrored in $path (the old file is kept as .wslconfig.before-swarmsentinel)"
    return $true
}

function Wait-HubPortFree {
    # 2026-12-20: right after `wsl --shutdown` Windows still held the old localhost connections to port 5000 (TIME_WAIT),
    # and in mirrored mode Ubuntu shares Windows' ports, so the hub failed with "Address already in use" for about a
    # minute. Wait for them to go (connections FROM this PC to a hub elsewhere use port 5000 remotely, not locally).
    for ($i = 0; $i -lt 60; $i++) {
        if (-not (Get-NetTCPConnection -LocalPort $HubPort -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Seconds 2
    }
    $owner = Get-NetTCPConnection -LocalPort $HubPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($owner) {
        $name = (Get-Process -Id $owner.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        Note-Problem "another program on Windows ($name) listens on port $HubPort; with mirrored networking the hub cannot use it until that program stops"
    }
}

function Open-HubToTailscale($ts, [string]$mode) {
    # Tailscale peers are not on the local subnet, so the local-network rules drop them silently (the node just times out).
    # Tested 2026-12-20 on a mirrored WSL hub, from a node at another site: with these two rules it connected.
    if ($mode -eq "mirrored" -and (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue)) {
        # The Hyper-V firewall cannot tie a rule to one adapter; the Windows rule below does. The name ends in -WSL: see
        # Open-HubToNetwork (Hyper-V and Windows rules cannot share a name).
        Remove-NetFirewallHyperVRule -Name "SwarmSentinel-Hub-Tailscale-WSL" -ErrorAction SilentlyContinue
        New-NetFirewallHyperVRule -Name "SwarmSentinel-Hub-Tailscale-WSL" -DisplayName "SwarmSentinel hub (TCP $HubPort, Tailscale, into WSL)" -Direction Inbound `
            -VMCreatorId $WslCreatorId -Protocol TCP -LocalPorts $HubPort -RemoteAddresses $TailscaleRange -Action Allow -ErrorAction Stop | Out-Null
        Note-Ok "Hyper-V firewall: port $HubPort allowed into WSL from Tailscale ($TailscaleRange)"
    }
    # With the adapter present the Windows rule is tied to it: only traffic that came through Tailscale matches, whatever
    # Windows calls that network, and an ISP's carrier-grade NAT (the same 100.64.0.0/10 range) on the Wi-Fi does not.
    $rule = @{ Name = "SwarmSentinel-Hub-Tailscale"; DisplayName = "SwarmSentinel hub (TCP $HubPort, Tailscale)"; Direction = "Inbound"
               Protocol = "TCP"; LocalPort = $HubPort; RemoteAddress = $TailscaleRange; Action = "Allow" }
    if ($ts) { $rule.InterfaceAlias = $ts.Alias; $rule.Profile = "Any" } else { $rule.Profile = "Domain,Private" }
    Remove-NetFirewallRule -Name "SwarmSentinel-Hub-Tailscale" -ErrorAction SilentlyContinue
    New-NetFirewallRule @rule | Out-Null
    Note-Ok "Windows firewall: port $HubPort allowed from Tailscale ($TailscaleRange$(if ($ts) { ", on the '$($ts.Alias)' adapter only" }))"
}

function Open-HubToNetwork {
    $ts = Get-Tailscale
    $useTailscale = [bool]($AllowTailscale -or $ts)
    Say "3. Letting the other PCs on your network reach the hub (port $HubPort, local network only$(if ($useTailscale) { ', plus Tailscale' }))"
    $mode = Get-HubNetworkMode
    if ($mode -eq "mirrored") {
        if (Set-MirroredNetworking) {
            Say "   restarting WSL so the new networking takes effect (every WSL distro on this PC restarts)"
            & wsl.exe --shutdown
            Start-Sleep -Seconds 5
            Wait-HubPortFree
        }
        # Mirrored mode puts Ubuntu on this PC's address, behind the Hyper-V firewall (which blocks everything coming in by
        # default): allow the one port in, from the same addresses and networks as the Windows rule below.
        # Hyper-V rules and Windows rules share one set of names (found 2026-12-20): a Windows rule overwrites a Hyper-V
        # rule of the same name, and a Hyper-V rule cannot be created while a Windows rule of that name exists ("Cannot
        # create a file when that file already exists"). Before 2026-12-20 both were called SwarmSentinel-Hub, so the
        # Hyper-V one was replaced at once and WSL relied on the Windows rule merged into the Hyper-V firewall
        # (AllowHostPolicyMerge, on by default). The Hyper-V rules now end in -WSL, so they last even where an
        # organization turns that merge off.
        if (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
            # The form Microsoft documents (learn.microsoft.com, Hyper-V firewall): one TCP port into WSL.
            Remove-NetFirewallHyperVRule -Name "SwarmSentinel-Hub-WSL" -ErrorAction SilentlyContinue
            New-NetFirewallHyperVRule -Name "SwarmSentinel-Hub-WSL" -DisplayName "SwarmSentinel hub (TCP $HubPort, local network, into WSL)" -Direction Inbound `
                -VMCreatorId $WslCreatorId -Protocol TCP -LocalPorts $HubPort -RemoteAddresses LocalSubnet -Profiles Domain,Private -Action Allow -ErrorAction Stop | Out-Null
            Note-Ok "Hyper-V firewall: port $HubPort allowed into WSL from the local network (private and domain networks only)"
        } else {
            Note-Problem "this Windows has no Hyper-V firewall commands; if other PCs cannot connect, see deploy/README.md (Windows hub)"
        }
    }
    # The Windows firewall: port 5000, from the local network only, on private and work networks (never public Wi-Fi).
    Remove-NetFirewallRule -Name "SwarmSentinel-Hub" -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name "SwarmSentinel-Hub" -DisplayName "SwarmSentinel hub (TCP $HubPort, local network)" -Direction Inbound `
        -Protocol TCP -LocalPort $HubPort -RemoteAddress LocalSubnet -Profile Domain,Private -Action Allow | Out-Null
    Note-Ok "Windows firewall: port $HubPort allowed from the local network (private and domain networks only)"
    if ($useTailscale) { Open-HubToTailscale $ts $mode }
    # Judge the network the LAN uses, not Tailscale's adapter (which Windows may list first).
    $lanProfiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { -not $ts -or $_.InterfaceAlias -ne $ts.Alias })
    if ($lanProfiles | Where-Object { "$($_.NetworkCategory)" -eq "Public" }) {
        Note-Problem "Windows calls this network Public, so the local-network rule does not apply here. If this is your office or home network, set it to Private: Settings > Network & internet > (your connection) > Private network"
    }
    if ($mode -eq "portproxy") {
        # The older NAT networking gives Ubuntu a new address at each start, so start-hub.ps1 re-points the forward every time.
        Set-Service iphlpsvc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service iphlpsvc -ErrorAction SilentlyContinue
        Note-Ok "port forward from this PC's port $HubPort into Ubuntu (renewed each time the hub starts)"
    }
}

function Add-KeepAliveTask {
    Say "6. Starting the hub with Windows and keeping WSL2 running (Windows stops an idle WSL2, and the services with it)"
    $mode = Get-HubNetworkMode
    New-Item -ItemType Directory -Force -Path (Split-Path $StartScript) | Out-Null
    # The task runs this small script as the account that owns the Ubuntu distro: start Ubuntu, renew the port forward
    # (older Windows only), then hold WSL open. Written each install, so an update changes it too.
    @"
# Written by SwarmSentinel's install-windows.ps1. Starts the hub's Ubuntu, renews the port forward, keeps WSL running.
`$distro = '$Distro'
`$mode = '$mode'
& wsl.exe -d `$distro -u root --exec /bin/true
if (`$mode -eq 'portproxy') {
    `$ip = ((& wsl.exe -d `$distro -u root --exec hostname -I) -split '\s+' | Where-Object { `$_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1)
    if (`$ip) {
        & netsh.exe interface portproxy delete v4tov4 listenport=$HubPort listenaddress=0.0.0.0 | Out-Null
        & netsh.exe interface portproxy add v4tov4 listenport=$HubPort listenaddress=0.0.0.0 connectport=$HubPort connectaddress=`$ip | Out-Null
    }
}
& wsl.exe -d `$distro -u root --exec /bin/sleep infinity
"@ | Set-Content -Path $StartScript -Encoding ascii

    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$StartScript`""
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($StartBeforeSignIn) {
        $cred = Get-Credential -UserName $me -Message "Your Windows password, so the hub can start when the PC boots (Task Scheduler keeps it, not SwarmSentinel)"
        $trigger = New-ScheduledTaskTrigger -AtStartup
        Register-ScheduledTask -TaskName "SwarmSentinel keep WSL running" -Action $action -Trigger $trigger -Settings $settings `
            -User $me -Password $cred.GetNetworkCredential().Password -RunLevel Highest -Force | Out-Null
        Note-Ok "scheduled task added: starts the hub when the PC boots"
    } else {
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $me
        $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName "SwarmSentinel keep WSL running" -Action $action -Trigger $trigger -Settings $settings `
            -Principal $principal -Force | Out-Null
        Note-Ok "scheduled task added: starts the hub when $me signs in (-StartBeforeSignIn starts it at boot instead)"
    }
    Start-ScheduledTask -TaskName "SwarmSentinel keep WSL running"
}

# ---------------------------------------------------------------------------------------------------------------------
Test-ThisPc
$ready = Test-WslReady

if ($CheckOnly) {
    Say ""
    $blockers = @($script:Problems | Where-Object { $_ -notmatch "not installed yet" })
    if ($blockers.Count -gt 0) { Say "$($blockers.Count) thing(s) to sort out first (marked [!]). Nothing was changed." }
    elseif (-not $ready) { Say "This PC is fine. The install must add WSL2 and $Distro first: that turns on Windows features and needs a RESTART (it asks for -AllowRestart). Nothing was changed." }
    else { Say "Everything needed is in place. Run again without -CheckOnly and with -Package to install." }
    exit 0
}
if ($script:Problems | Where-Object { $_ -notmatch "not installed yet" }) { Fail "fix the items marked [!] above, then run again" }
if (-not $Package) { Fail "give the package with -Package <path to swarmsentinel-*.tar.gz>" }

if (-not $ready) {
    # 2026-11-18: installing WSL2 turns on Windows features (WSL, Virtual Machine Platform: the hypervisor) and Windows then
    # needs a restart, which on some PCs is slow, asks for the BitLocker recovery key, or fails to boot. Never do that as a
    # side effect of an install or update: only when the person said so with -AllowRestart.
    $others = @(Get-WslDistros | Where-Object { $_ -match '^Ubuntu' -and $_ -ne $Distro })
    Say ""
    Write-Host "STOP: WSL2 with $Distro is not on this PC. Installing it turns on Windows features and NEEDS A RESTART." -ForegroundColor Yellow
    if ($others.Count -gt 0) {
        Say "This PC already has: $($others -join ', '). To use that instead (no restart), run again with -Distro $($others[0])"
    }
    Say "If BitLocker is on, have the recovery key ready (account.microsoft.com/devices/recoverykey)."
    Say "To go ahead with the restart, run again with -AllowRestart. Nothing was changed."
    if (-not $AllowRestart) { exit 0 }
    Install-Wsl
}
# Networking first: mirrored mode restarts WSL, and the installer's own checks should see the network it will run with.
if ($Role -eq "hub" -and -not $LocalOnly) { Open-HubToNetwork }
Enable-Systemd
Install-SwarmSentinel
Add-KeepAliveTask

Say ""
Say "Done. The dashboard is at http://localhost:5000 in your Windows browser."
if ($Role -eq "hub" -and -not $LocalOnly) {
    $lan = Get-LanAddress
    if ($lan) {
        Say "Other PCs report to this hub at:  http://$($lan):5000"
        Say "Give this PC a reserved address in your router (a DHCP reservation) so that address never changes."
    }
    $ts = Get-Tailscale
    if ($ts -and $ts.Address) {
        Say "Machines at other locations (with Tailscale on them) report to:  http://$($ts.Address):5000"
        Say "  That address stays the same. Never forward port 5000 on your router instead: the hub speaks plain HTTP."
    } elseif ($ts -or $AllowTailscale) {
        Say "Port 5000 is open to Tailscale. Connect Tailscale on this PC, then use its address (tailscale ip -4) for machines at other locations."
    }
    Say "Add each Windows PC with the Windows agent: on the dashboard, Settings > Machines shows the command, with a fresh code."
    Say "Add this PC too: the hub's own sensors watch the Ubuntu inside WSL2, not Windows."
}
Say "The report above says what protection level this PC reached."
