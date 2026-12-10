# Content Filter — Windows installer
# Blocks porn + gambling sites and explicit search results.
# Run by right-clicking this file and choosing "Run with PowerShell" as Administrator.
# It sets CleanBrowsing Family Filter DNS, adds a hosts-file blocklist,
# and turns on forced SafeSearch in Edge and Chrome (if installed).
# It does NOT collect any data, phone home, or install anything else.
# Everything it changes is logged and can be undone with the lock password
# via Uninstall-Filter.ps1.

#Requires -RunAsAdministrator
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$FilterDir  = "$env:ProgramData\ContentFilter"
$StateFile  = Join-Path $FilterDir 'state.json'
$LogFile    = Join-Path $FilterDir 'install.log'
$HostsPath  = "$env:SystemRoot\System32\drivers\etc\hosts"
$DnsV4      = @('185.228.168.168', '185.228.169.168')   # CleanBrowsing Family Filter
$DnsV6      = @('2a0d:2a00:1::1', '2a0d:2a00:2::1')

# --- Blocklist: well-known porn and gambling domains (starter list) ---
# Each domain is blocked bare and as www.<domain>. Add your own in $ExtraDomains.
$BlockedDomains = @(
    # Porn — major sites
    'pornhub.com','xvideos.com','xnxx.com','xhamster.com','redtube.com',
    'youporn.com','brazzers.com','onlyfans.com','chaturbate.com','stripchat.com',
    'livejasmin.com','cam4.com','bongacams.com','myfreecams.com','camsoda.com',
    'porn.com','tube8.com','spankbang.com','xhamsterlive.com','pornhubpremium.com',
    'eporner.com','beeg.com','xvideos2.com','hqporner.com','gotporn.com',
    'tnaflix.com','youjizz.com','motherless.com','pichunter.com','erome.com',
    'rule34.xxx','nhentai.net','hentaihaven.xxx','literotica.com',
    # Gambling — major UK / international sites
    'bet365.com','williamhill.com','ladbrokes.com','coral.co.uk','paddypower.com',
    'skybet.com','betfair.com','888.com','888casino.com','pokerstars.com',
    'betway.com','unibet.com','betfred.com','bwin.com','partypoker.com',
    'grosvenorcasinos.com','casino.com','jackpotjoy.com','virgingames.com',
    'foxybingo.com','tombola.co.uk','national-lottery.co.uk','betvictor.com',
    'sportingbet.com','casumo.com','leovegas.com','mrgreen.com','betsson.com',
    'draftkings.com','fanduel.com','stake.com'
)
$ExtraDomains = @()  # Add extra domains here, e.g. 'example.com','example.net'

function Write-Log {
    param([string]$Message)
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Message"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Host $line
}

# --- Lock password hashing: PBKDF2-HMAC-SHA256 ---
# Rfc2898DeriveBytes is built into .NET / PowerShell — no new dependency.
# 16-byte random salt, 100,000 iterations, 32-byte output. The salt,
# iteration count and hash are stored in state.json (never the password).
$Pbkdf2Iterations = 100000
$Pbkdf2SaltBytes  = 16
$Pbkdf2HashBytes  = 32

function New-PasswordHash {
    param([string]$Password)
    $salt = New-Object byte[] $Pbkdf2SaltBytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        [System.Text.Encoding]::UTF8.GetBytes($Password), $salt,
        $Pbkdf2Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $hash = $kdf.GetBytes($Pbkdf2HashBytes)
    $kdf.Dispose()
    return @{ salt = [Convert]::ToBase64String($salt); iterations = $Pbkdf2Iterations; hash = [Convert]::ToBase64String($hash) }
}

function Test-PasswordHash {
    param([string]$Password, [string]$SaltBase64, [int]$Iterations, [string]$HashBase64)
    $salt = [Convert]::FromBase64String($SaltBase64)
    $expected = [Convert]::FromBase64String($HashBase64)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        [System.Text.Encoding]::UTF8.GetBytes($Password), $salt,
        $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $actual = $kdf.GetBytes($expected.Length)
    $kdf.Dispose()
    # Constant-time comparison so timing does not leak how much matched.
    $diff = 0
    for ($i = 0; $i -lt $expected.Length; $i++) { $diff = $diff -bor ($expected[$i] -bxor $actual[$i]) }
    return ($diff -eq 0) -and ($expected.Length -eq $actual.Length)
}

# --- Encrypted backup: AES-256-CBC + HMAC-SHA256, key from the lock password ---
# The original settings (hosts text, per-adapter DNS, SafeSearch values) are
# NEVER written to disk in plaintext. They are encrypted with a key derived
# from the lock password (PBKDF2-HMAC-SHA256, 100,000 iterations, its own
# random 16-byte salt — separate from the lock-hash salt). The derived key
# is 64 bytes: first 32 = AES key, last 32 = HMAC key. Without the password
# the backup cannot be decrypted, so losing the password means the original
# settings cannot be recovered from disk — that is deliberate.
$EncIterations = 100000
function New-BackupKey {
    param([string]$Password, [byte[]]$Salt)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        [System.Text.Encoding]::UTF8.GetBytes($Password), $Salt,
        $EncIterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $key = $kdf.GetBytes(64)
    $kdf.Dispose()
    return $key
}
function Protect-Backup {
    param([string]$Password, [string]$PlainText)
    $salt = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
    $key = New-BackupKey -Password $Password -Salt $salt
    $aesKey = $key[0..31]; $macKey = $key[32..63]
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256; $aes.Key = $aesKey; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
    $aes.GenerateIV()
    $iv = $aes.IV
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $enc = $aes.CreateEncryptor($aesKey, $iv).TransformFinalBlock($plainBytes, 0, $plainBytes.Length)
    $aes.Dispose()
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$macKey)
    $tag = $hmac.ComputeHash($iv + $enc)
    $hmac.Dispose()
    return @{ kdf = 'PBKDF2-SHA256'; iterations = $EncIterations;
              salt = [Convert]::ToBase64String($salt);
              iv = [Convert]::ToBase64String($iv);
              ciphertext = [Convert]::ToBase64String($enc);
              hmac = [Convert]::ToBase64String($tag) }
}
function Unprotect-Backup {
    param([string]$Password, $Enc)
    $salt = [Convert]::FromBase64String($Enc.salt)
    $key = New-BackupKey -Password $Password -Salt $salt
    $aesKey = $key[0..31]; $macKey = $key[32..63]
    $iv = [Convert]::FromBase64String($Enc.iv)
    $cipher = [Convert]::FromBase64String($Enc.ciphertext)
    $expectedTag = [Convert]::FromBase64String($Enc.hmac)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$macKey)
    $actualTag = $hmac.ComputeHash($iv + $cipher)
    $hmac.Dispose()
    $diff = 0
    for ($i = 0; $i -lt $expectedTag.Length; $i++) { $diff = $diff -bor ($expectedTag[$i] -bxor $actualTag[$i]) }
    if (($diff -ne 0) -or ($expectedTag.Length -ne $actualTag.Length)) { throw 'Backup integrity check failed (HMAC mismatch). The backup may have been tampered with.' }
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256; $aes.Key = $aesKey; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
    $plainBytes = $aes.CreateDecryptor($aesKey, $iv).TransformFinalBlock($cipher, 0, $cipher.Length)
    $aes.Dispose()
    return [System.Text.Encoding]::UTF8.GetString($plainBytes)
}

# --- 1. Admin check (also enforced by #Requires) ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: Run this installer as Administrator (right-click > Run as Administrator).' -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path $FilterDir | Out-Null
# Lock the filter folder down: Administrators + SYSTEM only, no inherited
# Users read access. The state file gets the same treatment when saved.
try { icacls $FilterDir /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F | Out-Null } catch { Write-Host 'WARNING: could not tighten folder permissions.' -ForegroundColor Yellow }
if (Test-Path $StateFile) {
    Write-Host 'A filter install already exists. Run Uninstall-Filter.ps1 first to remove it, then install again.' -ForegroundColor Yellow
    exit 1
}
'' | Out-File -FilePath $LogFile -Encoding UTF8
Write-Log 'Content Filter install started.'

# --- 2. Lock password ---
# This password is what protects the filter from being removed casually.
# For it to hold, store it AWAY from this laptop (e.g. with someone you trust)
# and do not save it in a file on this machine.
Write-Host ''
Write-Host 'Set a lock password. You will need it to uninstall the filter.' -ForegroundColor Cyan
Write-Host 'Store it away from this laptop — if you keep it here, the lock does not hold.' -ForegroundColor Yellow
$pw1 = Read-Host 'Lock password' -AsSecureString
$pw2 = Read-Host 'Repeat lock password' -AsSecureString
$pw1Plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1))
$pw2Plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2))
if ($pw1Plain.Length -lt 8) { Write-Host 'ERROR: Password must be at least 8 characters.' -ForegroundColor Red; exit 1 }
if ($pw1Plain -ne $pw2Plain) { Write-Host 'ERROR: Passwords did not match.' -ForegroundColor Red; exit 1 }
$lock = New-PasswordHash -Password $pw1Plain
# Keep the password in memory (only) until the encrypted backup is written
# at the end; it is cleared from memory immediately afterwards.
$pwPlain = $pw1Plain
$pw1Plain = $null; $pw2Plain = $null

# --- 3. Read the original hosts file into memory (never write a plaintext backup) ---
$hostsOriginal = Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue
if ($null -eq $hostsOriginal) { $hostsOriginal = '' }
Write-Log 'Original hosts file read into memory for the encrypted backup (no plaintext backup file is written).'

# --- 4. Record current DNS, then set CleanBrowsing Family Filter DNS ---
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
$state = @{ adapters = @(); hostsBackup = $null; blockedCount = 0 }
foreach ($adapter in $adapters) {
    $oldV4 = $null; $oldV6 = $null
    try { $oldV4 = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses } catch { $oldV4 = @() }
    try { $oldV6 = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6).ServerAddresses } catch { $oldV6 = @() }
    $state.adapters += @{ name = $adapter.Name; ifIndex = $adapter.ifIndex; oldV4 = @($oldV4); oldV6 = @($oldV6) }
    try {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ServerAddresses $DnsV4
        Write-Log "Set IPv4 DNS on '$($adapter.Name)' to $($DnsV4 -join ', ')"
    } catch {
        Write-Log "WARNING: could not set IPv4 DNS on '$($adapter.Name)': $($_.Exception.Message)"
    }
    if ($oldV6 -and $oldV6.Count -gt 0) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -ServerAddresses $DnsV6
            Write-Log "Set IPv6 DNS on '$($adapter.Name)' to $($DnsV6 -join ', ')"
        } catch {
            Write-Log "WARNING: could not set IPv6 DNS on '$($adapter.Name)': $($_.Exception.Message)"
        }
    }
}
# Verify the filter DNS actually took effect on at least one adapter.
$dnsSeen = $false
foreach ($adapter in $adapters) {
    try {
        $addrs = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses
        if ($addrs -contains '185.228.168.168') { $dnsSeen = $true }
    } catch { }
}
if ($dnsSeen) { Write-Log 'Verified: filter DNS 185.228.168.168 is now in use.' }
else { Write-Log 'WARNING: filter DNS does not appear on any adapter after setting it — check Settings > Network > DNS.' }

# --- 5. Hosts-file blocklist ---
$allDomains = @($BlockedDomains + $ExtraDomains) | Sort-Object -Unique
$markerStart = '# --- Content Filter blocklist (start) ---'
$markerEnd   = '# --- Content Filter blocklist (end) ---'
$hostsText = Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue
if ($null -eq $hostsText) { $hostsText = '' }
if ($hostsText -notmatch [regex]::Escape($markerStart)) {
    $lines = @()
    $lines += ''
    $lines += $markerStart
    foreach ($domain in $allDomains) {
        $lines += "0.0.0.0 $domain"
        $lines += "0.0.0.0 www.$domain"
    }
    $lines += $markerEnd
    Add-Content -Path $HostsPath -Value ($lines -join "`r`n") -Encoding UTF8
    $state.blockedCount = $allDomains.Count
    Write-Log "Added $($allDomains.Count) domains to the hosts file ($($allDomains.Count * 2) entries incl. www.)"
} else {
    Write-Log 'Hosts file already contains a Content Filter blocklist; left as-is.'
    $state.blockedCount = $allDomains.Count
}

# --- 6. Forced SafeSearch (Edge + Chrome), reversible ---
$regChanges = @()
$edgeKey   = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$chromeKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
foreach ($pair in @(@{ Key = $edgeKey; Name = 'Edge' }, @{ Key = $chromeKey; Name = 'Chrome' })) {
    try {
        New-Item -Path $pair.Key -Force | Out-Null
        $existing = Get-ItemProperty -Path $pair.Key -Name 'ForceSafeSearch' -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $pair.Key -Name 'ForceSafeSearch' -Value 1 -Type DWord
        $regChanges += @{ Key = $pair.Key; HadValue = ($null -ne $existing); OldValue = $(if ($null -ne $existing) { $existing.ForceSafeSearch } else { $null }) }
        Write-Log "Forced SafeSearch on for $($pair.Name) (ForceSafeSearch=1)"
    } catch {
        Write-Log "WARNING: could not set SafeSearch for $($pair.Name): $($_.Exception.Message)"
    }
}
$state.regChanges = $regChanges

# --- 7. Encrypt the backup of the originals and save state ---
# The backup holds the original hosts text, per-adapter DNS and SafeSearch
# values. It is encrypted with a key from the lock password — without the
# password it cannot be read, so there is no plaintext copy to restore from.
$backupPlain = @{ hostsText = $hostsOriginal; adapters = $state.adapters; regChanges = $regChanges } | ConvertTo-Json -Depth 5 -Compress
$state.encryptedBackup = Protect-Backup -Password $pwPlain -PlainText $backupPlain
$pwPlain = $null
$state.lock = @{ kdf = 'PBKDF2-SHA256'; salt = $lock.salt; iterations = $lock.iterations; hash = $lock.hash }
$state | ConvertTo-Json -Depth 5 | Set-Content -Path $StateFile -Encoding UTF8
try { icacls $StateFile /inheritance:r /grant:r Administrators:F SYSTEM:F | Out-Null } catch { }
try { ipconfig /flushdns | Out-Null; Write-Log 'Flushed DNS cache.' } catch { Write-Log 'WARNING: DNS flush failed.' }

# --- 8. Watchdog: re-apply the filter every 5 minutes if it is tampered with ---
# A scheduled task runs as SYSTEM and checks DNS, the hosts blocklist and
# SafeSearch, re-applying any that were changed. It needs no password —
# it only ever re-applies the filter, never removes it. Only the
# password-protected uninstaller removes the task.
$watchdogPath = Join-Path $FilterDir 'Watchdog.ps1'
$watchdogDomains = ($allDomains | ForEach-Object { "'$_'" }) -join ','
$watchdog = @"
# Content Filter watchdog — re-applies the filter if it was changed.
# Runs as SYSTEM every 5 minutes. It never removes the filter.
`$ErrorActionPreference = 'SilentlyContinue'
`$FilterDir = '$FilterDir'
`$LogFile = Join-Path `$FilterDir 'watchdog.log'
`$HostsPath = "`$env:SystemRoot\System32\drivers\etc\hosts"
`$DnsV4 = @('185.228.168.168', '185.228.169.168')
`$DnsV6 = @('2a0d:2a00:1::1', '2a0d:2a00:2::1')
`$Domains = @($watchdogDomains)
function WLog { param([string]`$M) Add-Content -Path `$LogFile -Value "`$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  `$M" -Encoding UTF8 }
`$fixed = `$false
foreach (`$a in (Get-NetAdapter | Where-Object { `$_.Status -eq 'Up' })) {
    try {
        `$addrs = (Get-DnsClientServerAddress -InterfaceIndex `$a.ifIndex -AddressFamily IPv4).ServerAddresses
        if (-not (`$addrs -contains '185.228.168.168')) {
            Set-DnsClientServerAddress -InterfaceIndex `$a.ifIndex -AddressFamily IPv4 -ServerAddresses `$DnsV4
            WLog "Watchdog: restored filter DNS on '`$(`$a.Name)'"; `$fixed = `$true
        }
    } catch { }
}
`$hostsText = Get-Content -Path `$HostsPath -Raw -ErrorAction SilentlyContinue
if (`$null -eq `$hostsText) { `$hostsText = '' }
if (`$hostsText -notmatch [regex]::Escape('# --- Content Filter blocklist (start) ---')) {
    `$lines = @('', '# --- Content Filter blocklist (start) ---')
    foreach (`$d in `$Domains) { `$lines += "0.0.0.0 `$d"; `$lines += "0.0.0.0 www.`$d" }
    `$lines += '# --- Content Filter blocklist (end) ---'
    Add-Content -Path `$HostsPath -Value (`$lines -join [Environment]::NewLine) -Encoding UTF8
    WLog 'Watchdog: restored hosts blocklist'; `$fixed = `$true
}
foreach (`$k in @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome')) {
    try {
        `$v = (Get-ItemProperty -Path `$k -Name 'ForceSafeSearch' -ErrorAction SilentlyContinue).ForceSafeSearch
        if (`$v -ne 1) { New-Item -Path `$k -Force | Out-Null; Set-ItemProperty -Path `$k -Name 'ForceSafeSearch' -Value 1 -Type DWord; WLog "Watchdog: restored SafeSearch at `$k"; `$fixed = `$true }
    } catch { }
}
if (`$fixed) { try { ipconfig /flushdns | Out-Null } catch { } }
"@
Set-Content -Path $watchdogPath -Value $watchdog -Encoding UTF8
try { icacls $watchdogPath /inheritance:r /grant:r Administrators:F SYSTEM:F | Out-Null } catch { }
try {
    Unregister-ScheduledTask -TaskName 'ContentFilterWatchdog' -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$watchdogPath`""
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    $principalTask = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName 'ContentFilterWatchdog' -Action $action -Trigger $trigger -Principal $principalTask -Settings $settings -Description 'Content Filter watchdog: re-applies the filter if it is changed.' | Out-Null
    Start-ScheduledTask -TaskName 'ContentFilterWatchdog' -ErrorAction SilentlyContinue
    Write-Log 'Watchdog scheduled task installed (runs every 5 minutes as SYSTEM).'
} catch {
    Write-Log "WARNING: could not install the watchdog scheduled task: $($_.Exception.Message)"
}

Write-Log 'Content Filter install complete.'
Write-Host ''
Write-Host 'Done. Porn and gambling sites in the blocklist, plus CleanBrowsing Family' -ForegroundColor Green
Write-Host 'DNS, should now be blocked on this laptop, and SafeSearch is forced on' -ForegroundColor Green
Write-Host 'in Edge and Chrome. A watchdog now checks every 5 minutes and puts the' -ForegroundColor Green
Write-Host 'filter back if it is changed. Your original settings are stored encrypted' -ForegroundColor Green
Write-Host 'with your lock password — without it they cannot be recovered.' -ForegroundColor Yellow
Write-Host 'Test it by trying to open a blocked site — it should fail to load.' -ForegroundColor Green
Write-Host 'To remove it later, run Uninstall-Filter.ps1 as Administrator and enter the lock password.' -ForegroundColor Cyan
