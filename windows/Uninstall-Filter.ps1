# Content Filter — Windows uninstaller
# Run by right-clicking this file and choosing "Run with PowerShell" as Administrator.
# Requires the lock password set during install. Restores the DNS settings,
# hosts file and SafeSearch registry values recorded at install time.
# It does NOT collect any data or phone home.

#Requires -RunAsAdministrator
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$FilterDir = "$env:ProgramData\ContentFilter"
$StateFile = Join-Path $FilterDir 'state.json'
$LogFile   = Join-Path $FilterDir 'install.log'
$HostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"

function Write-Log {
    param([string]$Message)
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Message"
    if (Test-Path $LogFile) { Add-Content -Path $LogFile -Value $line -Encoding UTF8 }
    Write-Host $line
}

# --- Lock password check: PBKDF2-HMAC-SHA256, same KDF as the installer ---
# Rfc2898DeriveBytes is built into .NET / PowerShell — no new dependency.
# Salt, iteration count and hash come from state.json; never the password.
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

# --- Decrypt the encrypted backup (AES-256-CBC + HMAC-SHA256) ---
# Key derived from the lock password, PBKDF2-HMAC-SHA256, 100,000
# iterations, the backup's own salt. HMAC is verified before decrypting.
function Unprotect-Backup {
    param([string]$Password, $Enc)
    $salt = [Convert]::FromBase64String($Enc.salt)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        [System.Text.Encoding]::UTF8.GetBytes($Password), $salt,
        [int]$Enc.iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $key = $kdf.GetBytes(64)
    $kdf.Dispose()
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

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: Run this uninstaller as Administrator (right-click > Run as Administrator).' -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $StateFile)) {
    Write-Host 'No Content Filter install found (no state file). Nothing to remove.' -ForegroundColor Yellow
    exit 1
}

$state = Get-Content -Path $StateFile -Raw | ConvertFrom-Json

# Installs made before Dec 2026 stored a salted SHA-256 hash with no
# iteration count. This uninstaller cannot verify those: uninstall with
# the version of Uninstall-Filter.ps1 that came with that install, then
# run the current installer again for a fresh install.
if ($null -eq $state.lock.iterations) {
    Write-Host 'ERROR: This install was made with the old password hashing (salted SHA-256).' -ForegroundColor Red
    Write-Host 'This uninstaller cannot check that password. Uninstall with the old version of' -ForegroundColor Yellow
    Write-Host 'Uninstall-Filter.ps1 that matches the install, then run the current installer again.' -ForegroundColor Yellow
    exit 1
}

# --- Verify the lock password (3 attempts) ---
$ok = $false
$verifiedPassword = $null
for ($attempt = 1; $attempt -le 3; $attempt++) {
    $pw = Read-Host 'Lock password' -AsSecureString
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
    $match = Test-PasswordHash -Password $plain -SaltBase64 $state.lock.salt -Iterations $state.lock.iterations -HashBase64 $state.lock.hash
    if ($match) { $ok = $true; $verifiedPassword = $plain; break }
    $plain = $null
    Write-Host "Wrong password ($attempt of 3)." -ForegroundColor Red
}
if (-not $ok) {
    Write-Host 'ERROR: Wrong password. The filter stays installed.' -ForegroundColor Red
    exit 1
}

Write-Log 'Content Filter uninstall started (password verified).'

# --- 0. Remove the watchdog FIRST, or it will put the filter straight back ---
try { Unregister-ScheduledTask -TaskName 'ContentFilterWatchdog' -Confirm:$false -ErrorAction Stop; Write-Log 'Removed watchdog scheduled task.' } catch { Write-Log 'Watchdog scheduled task was not present (or could not be removed).' }
Remove-Item -Path (Join-Path $FilterDir 'Watchdog.ps1') -Force -ErrorAction SilentlyContinue

# --- 0b. Decrypt the backup of the originals (no plaintext backup exists) ---
if ($null -eq $state.encryptedBackup) {
    Write-Host 'ERROR: No encrypted backup found in the state file. This install predates' -ForegroundColor Red
    Write-Host 'encrypted backups — uninstall with the version of Uninstall-Filter.ps1 that' -ForegroundColor Yellow
    Write-Host 'came with that install, then run the current installer again.' -ForegroundColor Yellow
    exit 1
}
try {
    $backupJson = Unprotect-Backup -Password $verifiedPassword -Enc $state.encryptedBackup
    $backup = $backupJson | ConvertFrom-Json
} catch {
    Write-Host "ERROR: Could not decrypt the backup of your original settings: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'The filter stays installed. Do not delete the state file — without the' -ForegroundColor Yellow
    Write-Host 'correct password the original settings cannot be recovered.' -ForegroundColor Yellow
    exit 1
}
$verifiedPassword = $null
$state.adapters = $backup.adapters
$state.regChanges = $backup.regChanges

# --- 1. Restore DNS on each adapter recorded at install ---
# BUG FIX (2026-12-09): the previous version called ResetServerAddresses
# once and claimed success even if it silently failed, and it always
# reset to DHCP even when the adapter originally had a static DNS.
# This version restores the recorded static DNS when there was one,
# otherwise resets to DHCP, then VERIFIES no adapter still uses the
# filter DNS, retries with netsh if it does, and warns loudly.
$filterDns = @('185.228.168.168', '185.228.169.168', '2a0d:2a00:1::1', '2a0d:2a00:2::1')
function Test-FilterDnsStillInUse {
    foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
        foreach ($fam in @('IPv4', 'IPv6')) {
            try {
                $addrs = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily $fam -ErrorAction SilentlyContinue).ServerAddresses
                foreach ($addr in $addrs) { if ($filterDns -contains $addr) { return $true } }
            } catch { }
        }
    }
    return $false
}
function Reset-AdapterDns {
    param($Adapter)
    $restored = $false
    # Restore the original static DNS if the installer recorded one.
    if ($Adapter.oldV4 -and $Adapter.oldV4.Count -gt 0) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $Adapter.ifIndex -AddressFamily IPv4 -ServerAddresses @($Adapter.oldV4)
            Write-Log "Restored IPv4 DNS on '$($Adapter.name)' to $($Adapter.oldV4 -join ', ')"
            $restored = $true
        } catch { Write-Log "WARNING: could not restore IPv4 DNS on '$($Adapter.name)': $($_.Exception.Message)" }
    }
    if ($Adapter.oldV6 -and $Adapter.oldV6.Count -gt 0) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $Adapter.ifIndex -AddressFamily IPv6 -ServerAddresses @($Adapter.oldV6)
            Write-Log "Restored IPv6 DNS on '$($Adapter.name)' to $($Adapter.oldV6 -join ', ')"
            $restored = $true
        } catch { Write-Log "WARNING: could not restore IPv6 DNS on '$($Adapter.name)': $($_.Exception.Message)" }
    }
    if (-not $restored) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $Adapter.ifIndex -ResetServerAddresses
            Write-Log "Reset DNS to automatic (DHCP) on '$($Adapter.name)'"
        } catch {
            Write-Log "WARNING: could not reset DNS on '$($Adapter.name)': $($_.Exception.Message)"
            # Fallback: netsh, which sometimes succeeds where the cmdlet does not.
            try { netsh interface ip set dns name="$($Adapter.name)" source=dhcp | Out-Null; Write-Log "Reset DNS via netsh on '$($Adapter.name)'" } catch { }
        }
    }
}
foreach ($adapter in $state.adapters) {
    Reset-AdapterDns -Adapter $adapter
}
# Belt and braces: any currently-Up adapter the installer did not record
# (e.g. plugged in / renamed since install) that is still on filter DNS.
foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
    $recorded = $state.adapters | Where-Object { $_.ifIndex -eq $a.ifIndex }
    if ($recorded) { continue }
    try {
        $addrs = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        if ($addrs | Where-Object { $filterDns -contains $_ }) {
            Write-Log "Found filter DNS on unrecorded adapter '$($a.Name)'; resetting it to DHCP."
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        }
    } catch { Write-Log "WARNING: could not check/reset DNS on '$($a.Name)': $($_.Exception.Message)" }
}
try { ipconfig /flushdns | Out-Null } catch { }
Start-Sleep -Seconds 2
if (Test-FilterDnsStillInUse) {
    Write-Log 'WARNING: Filter DNS (185.228.168.168) is STILL in use after the first restore — retrying.'
    foreach ($adapter in $state.adapters) { Reset-AdapterDns -Adapter $adapter }
    try { ipconfig /flushdns | Out-Null } catch { }
    Start-Sleep -Seconds 2
}
$dnsStillFilter = Test-FilterDnsStillInUse
if ($dnsStillFilter) {
    Write-Log 'WARNING: uninstall finished but filter DNS is STILL in use — manual fix needed: set the adapter DNS back to automatic in Settings > Network, or run: netsh interface ip set dns name="<adapter>" source=dhcp'
    Write-Host ''
    Write-Host 'WARNING: DNS is STILL set to the CleanBrowsing filter (185.228.168.168).' -ForegroundColor Red
    Write-Host 'The hosts blocklist has been removed, but blocked sites may still fail until DNS is fixed.' -ForegroundColor Red
    Write-Host 'Set the adapter DNS back to Automatic in Settings > Network, then restart the laptop.' -ForegroundColor Yellow
} else {
    Write-Log 'Verified: filter DNS (185.228.168.168 / 185.228.169.168) is no longer in use on any active adapter.'
}

# --- 2. Restore the hosts file from the decrypted backup ---
if ($null -ne $backup.hostsText) {
    Set-Content -Path $HostsPath -Value $backup.hostsText -Encoding UTF8 -NoNewline
    Write-Log 'Restored hosts file from the decrypted backup.'
} else {
    # Fallback: strip just the blocklist section between the markers.
    $text = Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue
    if ($text -match '(?s)# --- Content Filter blocklist \(start\) ---.*?# --- Content Filter blocklist \(end\) ---\r?\n?') {
        $text = $text -replace '(?s)# --- Content Filter blocklist \(start\) ---.*?# --- Content Filter blocklist \(end\) ---\r?\n?', ''
        Set-Content -Path $HostsPath -Value $text -Encoding UTF8
        Write-Log 'Removed Content Filter blocklist section from hosts file (no backup text found).'
    } else {
        Write-Log 'WARNING: No hosts backup found and no blocklist section in hosts file.'
    }
}

# --- 3. Revert SafeSearch registry changes ---
foreach ($change in $state.regChanges) {
    try {
        if ($change.HadValue) {
            Set-ItemProperty -Path $change.Key -Name 'ForceSafeSearch' -Value $change.OldValue -Type DWord
            Write-Log "Restored ForceSafeSearch to $($change.OldValue) at $($change.Key)"
        } else {
            Remove-ItemProperty -Path $change.Key -Name 'ForceSafeSearch' -ErrorAction SilentlyContinue
            Write-Log "Removed ForceSafeSearch at $($change.Key)"
        }
    } catch {
        Write-Log "WARNING: could not revert SafeSearch at $($change.Key): $($_.Exception.Message)"
    }
}

try { ipconfig /flushdns | Out-Null; Write-Log 'Flushed DNS cache.' } catch { }

# --- 4. Remove state (keep the log) ---
Remove-Item -Path $StateFile -Force -ErrorAction SilentlyContinue
if ($dnsStillFilter) {
    Write-Log 'Content Filter uninstall complete WITH DNS WARNING still outstanding.'
    Write-Host ''
    Write-Host 'Uninstall finished WITH A WARNING (see above): the filter DNS is still in use.' -ForegroundColor Red
} else {
    Write-Log 'Content Filter uninstall complete.'
    Write-Host ''
    Write-Host 'Done. The filter is removed and your network settings are back to how they were.' -ForegroundColor Green
    Write-Host 'Verified: no active adapter is still using the filter DNS. Close your browser completely and reopen it before testing a previously blocked site.' -ForegroundColor Green
}
