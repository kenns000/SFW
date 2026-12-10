# Content Filter — Windows

A simple filter for a Windows laptop. It blocks porn and gambling sites, and
forces SafeSearch on in Edge and Chrome so explicit search results are hidden.

It does **not** collect any data, phone home, or install any software. It only
changes settings on your own laptop, and everything it changes is logged and
reversible with the lock password.

## What it blocks

- **Porn:** a starter list of well-known sites (Pornhub, Xvideos, XNXX,
  XHamster, RedTube, YouPorn, Brazzers, OnlyFans, Chaturbate, Stripchat,
  LiveJasmin, Cam4, BongaCams and others), blocked in the hosts file and by DNS.
- **Gambling:** a starter list of well-known sites (bet365, William Hill,
  Ladbrokes, Coral, Paddy Power, Sky Bet, Betfair, 888, PokerStars, Betway,
  Unibet, Betfred and others), blocked the same way.
- **Explicit search results:** forced SafeSearch in Microsoft Edge and Google
  Chrome, plus CleanBrowsing Family Filter DNS, which blocks adult and gambling
  categories at the DNS level even for sites not in the hosts list.

You can add more domains in `Install-Filter.ps1` — look for `$ExtraDomains`
near the top of the file and add entries like `'example.com'`.

## How to install

1. Copy `Install-Filter.ps1` and `Uninstall-Filter.ps1` to the Windows laptop.
2. Right-click `Install-Filter.ps1` and choose **Run with PowerShell**.
   If it asks, choose **Run as Administrator** — it must run as admin to change
   network settings and the hosts file.
3. When asked, set a **lock password** (at least 8 characters). You will need
   it to remove the filter later.
   - **Important:** for the lock to hold, store the password away from the
     laptop — for example with someone you trust. If the password is saved on
     the laptop, the lock does not hold.
   - The password itself is never stored. Only a PBKDF2-HMAC-SHA256 hash of
     it is kept in `C:\ProgramData\ContentFilter\state.json`, with a random
     16-byte salt and 100,000 iterations — see "Honest limits" below for what
     that does and does not protect against.
4. The script will:
   - Read your hosts file and record your current DNS settings and
     SafeSearch values, then **encrypt that backup with your lock
     password** (AES-256, key from PBKDF2, 100,000 iterations). No
     plaintext copy of your original settings is left on disk.
   - Set DNS on all active adapters to CleanBrowsing Family Filter:
     `185.228.168.168` and `185.228.169.168`
     (IPv6 `2a0d:2a00:1::1` / `2a0d:2a00:2::1` where IPv6 is in use)
   - Add the blocklist to the hosts file
   - Force SafeSearch on in Edge and Chrome
   - Install a watchdog (a scheduled task running every 5 minutes as
     SYSTEM) that puts the filter back if DNS, the hosts blocklist or
     SafeSearch is changed
   - Save a log at `C:\ProgramData\ContentFilter\install.log`, and the
     lock (PBKDF2 hash) plus the encrypted backup in
     `C:\ProgramData\ContentFilter\state.json`, with admin-only
     permissions

## How to test it

- Try opening a blocked site, e.g. pornhub.com — it should fail to load.
- Try a Google search for an explicit term — results should be filtered.
- Try opening a normal site, e.g. bbc.co.uk — it should still load fine.

If a blocked site still loads, close the browser completely and reopen it, or
restart the laptop — the browser may be holding an old DNS result.

## How to uninstall

1. Right-click `Uninstall-Filter.ps1` and choose **Run with PowerShell** as
   Administrator.
2. Enter the lock password (3 attempts).
3. It removes the watchdog scheduled task first, then decrypts the backup
   of your original settings with the password and restores them: your
   original DNS settings (your original static DNS if you had one,
   otherwise back to automatic/DHCP), the backed-up hosts file, and the
   SafeSearch registry settings. It then **verifies** no active adapter
   is still using the filter DNS (`185.228.168.168`) — if one is, it
   retries and says so loudly instead of claiming success. (Fixed
   2026-12-09: the same bug found on Ubuntu, where uninstall could
   restore the hosts file but leave the filter DNS in place, so blocked
   sites stayed blocked.)

## If you lose the lock password

**Recovery is deliberately hard — that is the point of this version.**
There is no plaintext backup of your original settings anywhere on the
laptop: the only copy is encrypted with your lock password, and the
watchdog will put the filter back if you change DNS, the hosts file or
SafeSearch by hand. Without the password you cannot uninstall it with
the script, and you cannot recover your original DNS / hosts settings
from disk.

What you *can* still do without the password is the destructive route:
stop and delete the watchdog task, set DNS back to automatic by hand,
and delete the hosts blocklist entries by hand — but you will have lost
your original settings in the process and will need to rebuild them
manually (or reset the network settings from scratch). A determined
admin on their own machine can always do that; the lock raises the bar
so casual / impulse removal is hard, it does not make removal
impossible.

**So: store the password somewhere safe and away from the laptop**
— a sealed envelope, or with someone you trust. Do not rely on
remembering it, and do not save it in a file on the laptop.

After uninstall, close the browser completely and reopen it before
testing a previously blocked site — a cached failed lookup can make a
site look blocked even after DNS is back.

Without the password, the filter cannot be removed with this script.

> **Breaking change (Dec 2026):** the lock password is now hashed with
> PBKDF2-HMAC-SHA256 (100,000 iterations, random 16-byte salt), replacing
> the old salted SHA-256 hash. The new uninstaller cannot check a password
> from an install made with the old hashing. If your install predates this
> change, uninstall it with the old version of `Uninstall-Filter.ps1` that
> came with that install, then run the current installer again for a fresh
> install.

## Honest limits

- **If you lose the lock password, recovery is deliberately hard.**
  Your original settings exist only in an encrypted backup (AES-256,
  key from your password), and the watchdog re-applies the filter if
  you change it by hand. See "If you lose the lock password" above.
  Store the password away from the laptop.
- **It is not impossible for a determined admin to remove it.**
  On your own machine, as admin, you can always stop the watchdog,
  set DNS back by hand and delete the hosts entries — losing your
  original settings in the process. The lock makes casual / impulse
  removal hard; it does not make removal impossible.
- **The lock password hash is a deterrent, not unbreakable.** The password
  is stored only as a PBKDF2-HMAC-SHA256 hash (100,000 iterations, random
  16-byte salt, 32-byte output) in `state.json`. PBKDF2 is deliberately
  slow, so guessing is expensive — but an admin who has the state file and
  enough time could still brute-force a weak password. A strong, long
  password is what makes the lock hold; a short or guessable one will not.
- **An admin who holds the password can remove it.** That is why the password
  must be held away from the laptop. No filter is bypass-proof if you are the
  admin and hold the password.
- **VPNs and mobile data bypass it.** A VPN changes DNS, and tethering to a
  phone uses the phone's connection, not the laptop's DNS. The iPhone filter
  (next step) covers the phone side.
- **It does not monitor browsing.** It blocks sites and search results; it
  does not record what you visit, and nobody is notified.
- **It is a starter blocklist, not every site on the internet.** DNS filtering
  (CleanBrowsing) covers most of the rest, but new sites appear all the time.
  Add domains you find to `$ExtraDomains` and re-run the installer.
- **Apps with built-in browsers or their own DNS** (some apps, some VPNs) may
  not respect the laptop DNS. Browser-based use is covered best.

## Files

- `Install-Filter.ps1` — installer (run as Administrator)
- `Uninstall-Filter.ps1` — uninstaller, needs the lock password
- `README.md` — this file
