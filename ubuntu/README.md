# Content Filter — Ubuntu

A simple filter for an Ubuntu machine — built so you can try it on a VM
first before putting it on your Windows laptop. It blocks porn and gambling
sites, and forces SafeSearch on in Chrome and Edge so explicit search
results are hidden.

It does **not** collect any data, phone home, or install any software. It
only changes settings on your own machine, and everything it changes is
logged and reversible with the lock password.

## What it blocks

- **Porn:** a starter list of well-known sites (Pornhub, Xvideos, XNXX,
  XHamster, RedTube, YouPorn, Brazzers, OnlyFans, Chaturbate, Stripchat,
  LiveJasmin, Cam4, BongaCams and others), blocked in the hosts file and by DNS.
- **Gambling:** a starter list of well-known sites (bet365, William Hill,
  Ladbrokes, Coral, Paddy Power, Sky Bet, Betfair, 888, PokerStars, Betway,
  Unibet, Betfred and others), blocked the same way.
- **Explicit search results:** forced SafeSearch in Google Chrome and
  Microsoft Edge, plus CleanBrowsing Family Filter DNS, which blocks adult
  and gambling categories at the DNS level even for sites not in the hosts list.

The same 65-domain blocklist as the Windows version is used here, so the
two versions match. You can add more domains in `install-filter.sh` — look
for `EXTRA_DOMAINS` near the top of the file and add entries like
`example.com`.

## How to install

1. Copy `install-filter.sh` and `uninstall-filter.sh` to the Ubuntu machine.
2. Run as root:

   ```bash
   sudo bash install-filter.sh
   ```

3. When asked, set a **lock password** (at least 8 characters). You will need
   it to remove the filter later.
   - **Important:** for the lock to hold, store the password away from the
     machine — for example with someone you trust. If the password is saved
     on the machine, the lock does not hold.
4. The script will:
   - Record your current settings, then **encrypt that backup with your
     lock password** (AES-256-CBC, key from PBKDF2, 100,000 iterations,
     HMAC-checked). No plaintext copy of your original settings is left
     on disk — the staged originals are packed into a tarball, encrypted,
     and the plaintext staging area deleted.
   - Detect how DNS is managed and record your current settings:
     NetworkManager (Ubuntu desktop) if it is running, otherwise
     systemd-resolved, otherwise `/etc/resolv.conf`
   - Set DNS to CleanBrowsing Family Filter: `185.228.168.168` and
     `185.228.169.168` (IPv6 `2a0d:2a00:1::1` / `2a0d:2a00:2::1` where
     IPv6 is in use)
   - Add the blocklist to `/etc/hosts`
   - Force SafeSearch on in Chrome and Edge (if installed) via a managed
     policy file — Firefox has no equivalent managed SafeSearch setting on
     Linux, so it relies on DNS and its own SafeSearch setting
   - Install a watchdog (a systemd timer, or cron if systemd is not
     available) that checks every 5 minutes and puts the filter back if
     DNS, the hosts blocklist or SafeSearch is changed
   - Save a log at `/var/lib/content-filter/install.log` and the lock
     (PBKDF2 hash only, never the password) plus the encrypted backup at
     `/var/lib/content-filter/state.json` / `backup.enc`, root-only
     permissions (700 / 600)

### Lock password hashing (PBKDF2)

The lock password is stored as a PBKDF2-HMAC-SHA256 hash: a random
16-byte salt, 100,000 iterations, SHA-256, 32-byte output. The salt,
iteration count and hash are all stored in `state.json`; the password
itself is never stored. PBKDF2 is used (via `python3`
`hashlib.pbkdf2_hmac`, which the scripts already use for JSON, falling
back to `openssl kdf` if python3 is unavailable) because it is
deliberately slow — a plain salted SHA-256 hash lets an attacker try
billions of guesses a second, while PBKDF2 makes each guess far more
expensive.

**Breaking change:** this replaces the old salted SHA-256 hash. An
install made with the old hash cannot be uninstalled with the new
`uninstall-filter.sh` — it cannot verify the old hash — so an old
install needs a fresh install with the current installer (which sets a
new PBKDF2 lock password). No live install is affected by this change:
Emmanuel's VM was reverted from snapshot, so there is no existing
install to migrate.

Honestly, PBKDF2 is still only a deterrent, not a guarantee: an admin
who has the state file and enough time could still brute-force a weak
password. What makes the lock hold is a strong password — long and
not guessable — stored away from the machine.

## How to test it

- Try opening a blocked site, e.g. pornhub.com — it should fail to load.
  You can also check without a browser:

  ```bash
  getent hosts pornhub.com
  # should print 0.0.0.0 pornhub.com
  getent hosts bbc.co.uk
  # should print a real address, not 0.0.0.0
  ```

- Try a Google search for an explicit term — results should be filtered.
- Try opening a normal site, e.g. bbc.co.uk — it should still load fine.

If a blocked site still loads, close the browser completely and reopen it,
or restart the machine — the browser may be holding an old DNS result.

## How to uninstall

```bash
sudo bash uninstall-filter.sh
```

Enter the lock password (3 attempts). It removes the watchdog first,
then decrypts the backup of your original settings with the password
and restores them: your original DNS settings, the backed-up hosts
file, and the SafeSearch policy files. It then **verifies** no
connection is still using the filter DNS (`185.228.168.168`) — if it
is, it retries and says so loudly instead of claiming success. (Fixed
2026-12-09: an earlier version restored the hosts file but could leave
the filter DNS in place, so blocked sites stayed blocked after
uninstall.)

## If you lose the lock password

**Recovery is deliberately hard — that is the point of this version.**
There is no plaintext backup of your original settings anywhere on the
machine: the only copy is encrypted with your lock password, and the
watchdog will put the filter back if you change DNS, the hosts file or
SafeSearch by hand. Without the password you cannot uninstall it with
the script, and you cannot recover your original DNS / hosts settings
from disk.

What you *can* still do without the password is the destructive route:
stop and delete the watchdog timer/service (or cron entry), set DNS
back to automatic by hand, and delete the hosts blocklist entries by
hand — but you will have lost your original settings in the process
and will need to rebuild them manually (or reset the network settings
from scratch). A determined root user on their own machine can always
do that; the lock raises the bar so casual / impulse removal is hard,
it does not make removal impossible.

**So: store the password somewhere safe and away from the machine**
— a sealed envelope, or with someone you trust. Do not rely on
remembering it, and do not save it in a file on the machine.

After uninstall, check it yourself before trusting it:

```bash
resolvectl status
# should no longer show 185.228.168.168 anywhere
grep -i "pornhub\|bet365" /etc/hosts
# should print nothing
```

Then close the browser completely and reopen it — a cached failed lookup
can make a site look blocked even after DNS is back.

Without the password, the filter cannot be removed with this script.

## Honest limits

- **If you lose the lock password, recovery is deliberately hard.**
  Your original settings exist only in an encrypted backup (AES-256,
  key from your password), and the watchdog re-applies the filter if
  you change it by hand. See "If you lose the lock password" above.
  Store the password away from the machine.
- **It is not impossible for a determined root user to remove it.**
  On your own machine, as root, you can always stop the watchdog, set
  DNS back by hand and delete the hosts entries — losing your original
  settings in the process. The lock makes casual / impulse removal
  hard; it does not make removal impossible.
- **An admin / root user who holds the password can remove it.** That is why
  the password must be held away from the machine. No filter is bypass-proof
  if you are root and hold the password.
- **The lock password hash is a deterrent, not a guarantee.** It is stored
  as PBKDF2-HMAC-SHA256 (16-byte salt, 100,000 iterations, 32-byte
  output), which is deliberately slow, but an admin with the state file
  and enough time could still brute-force a weak password. A strong
  password is what makes it hold — see "Lock password hashing (PBKDF2)"
  above.
- **VPNs and mobile data bypass it.** A VPN changes DNS, and tethering to a
  phone uses the phone's connection, not the machine's DNS. The iPhone filter
  (next step) covers the phone side.
- **It does not monitor browsing.** It blocks sites and search results; it
  does not record what you visit, and nobody is notified.
- **It is a starter blocklist, not every site on the internet.** DNS filtering
  (CleanBrowsing) covers most of the rest, but new sites appear all the time.
  Add domains you find to `EXTRA_DOMAINS` and re-run the installer.
- **Apps with built-in browsers or their own DNS** (some apps, some VPNs) may
  not respect the system DNS. Browser-based use is covered best.
- **Firefox SafeSearch is not forced by policy** on Linux — it relies on DNS
  filtering and its own SafeSearch setting. Chrome and Edge are forced.

## Files

- `install-filter.sh` — installer (run with `sudo bash install-filter.sh`)
- `uninstall-filter.sh` — uninstaller, needs the lock password
- `README.md` — this file
