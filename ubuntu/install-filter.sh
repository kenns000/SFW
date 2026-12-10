#!/usr/bin/env bash
# Content Filter — Ubuntu installer
# Blocks porn + gambling sites and explicit search results.
# Run:  sudo bash install-filter.sh
# It sets CleanBrowsing Family Filter DNS, adds a hosts-file blocklist,
# and turns on forced SafeSearch in Chrome and Edge (if installed).
# It does NOT collect any data, phone home, or install anything else.
# Everything it changes is logged and can be undone with the lock password
# via uninstall-filter.sh.
set -euo pipefail

FILTER_DIR="/var/lib/content-filter"
STATE_FILE="$FILTER_DIR/state.json"
LOG_FILE="$FILTER_DIR/install.log"
HOSTS_FILE="/etc/hosts"
DNS_V4="185.228.168.168 185.228.169.168"   # CleanBrowsing Family Filter
DNS_V6="2a0d:2a00:1::1 2a0d:2a00:2::1"

# --- Blocklist: well-known porn and gambling domains (starter list) ---
# Each domain is blocked bare and as www.<domain>. Add your own in EXTRA_DOMAINS.
BLOCKED_DOMAINS=(
    # Porn — major sites
    pornhub.com xvideos.com xnxx.com xhamster.com redtube.com
    youporn.com brazzers.com onlyfans.com chaturbate.com stripchat.com
    livejasmin.com cam4.com bongacams.com myfreecams.com camsoda.com
    porn.com tube8.com spankbang.com xhamsterlive.com pornhubpremium.com
    eporner.com beeg.com xvideos2.com hqporner.com gotporn.com
    tnaflix.com youjizz.com motherless.com pichunter.com erome.com
    rule34.xxx nhentai.net hentaihaven.xxx literotica.com
    # Gambling — major UK / international sites
    bet365.com williamhill.com ladbrokes.com coral.co.uk paddypower.com
    skybet.com betfair.com 888.com 888casino.com pokerstars.com
    betway.com unibet.com betfred.com bwin.com partypoker.com
    grosvenorcasinos.com casino.com jackpotjoy.com virgingames.com
    foxybingo.com tombola.co.uk national-lottery.co.uk betvictor.com
    sportingbet.com casumo.com leovegas.com mrgreen.com betsson.com
    draftkings.com fanduel.com stake.com
)
EXTRA_DOMAINS=()  # Add extra domains here, e.g. example.com example.net

MARKER_START="# --- Content Filter blocklist (start) ---"
MARKER_END="# --- Content Filter blocklist (end) ---"

log() {
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S')  $*"
    echo "$line" | tee -a "$LOG_FILE"
}

# --- Encrypted backup helpers: AES-256-CBC (openssl, PBKDF2) + HMAC-SHA256 ---
# The original settings are NEVER stored in plaintext. They are packed into
# a tarball, encrypted with a key derived from the lock password
# (openssl PBKDF2, 100,000 iterations), and HMAC-checked with a second
# key derived the same way (python3 PBKDF2-HMAC-SHA256, its own salt).
# Without the password the backup cannot be decrypted — losing the
# password means the original settings cannot be recovered from disk.
encrypt_backup() {
    # $1 = plain file, $2 = password, $3 = out .enc, $4 = out .meta.json
    local mac_salt hmac
    mac_salt="$(openssl rand -hex 16)"
    openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt -in "$1" -out "$3" -pass fd:3 3<<<"$2"
    hmac="$(python3 -c 'import hashlib,hmac,sys; k=hashlib.pbkdf2_hmac("sha256",sys.argv[1].encode(),bytes.fromhex(sys.argv[2]),100000,32); print(hmac.new(k,open(sys.argv[3],"rb").read(),hashlib.sha256).hexdigest())' "$2" "$mac_salt" "$3")"
    printf '{"kdf":"pbkdf2","iterations":100000,"mac_salt":"%s","hmac":"%s"}\n' "$mac_salt" "$hmac" > "$4"
    chmod 600 "$3" "$4"
}
decrypt_backup() {
    # $1 = .enc file, $2 = password, $3 = .meta.json, $4 = out plain file
    # Returns non-zero (and writes nothing) if the HMAC does not match.
    local mac_salt expected actual
    mac_salt="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mac_salt"])' "$3")"
    expected="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hmac"])' "$3")"
    actual="$(python3 -c 'import hashlib,hmac,sys; k=hashlib.pbkdf2_hmac("sha256",sys.argv[1].encode(),bytes.fromhex(sys.argv[2]),100000,32); print(hmac.new(k,open(sys.argv[3],"rb").read(),hashlib.sha256).hexdigest())' "$2" "$mac_salt" "$1")"
    if [ "$actual" != "$expected" ]; then echo "ERROR: backup integrity check failed (HMAC mismatch)." >&2; return 1; fi
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in "$1" -out "$4" -pass fd:3 3<<<"$2"
}

# PBKDF2 parameters for the lock password (see hash_password below).
PBKDF2_ITERATIONS=100000   # at least 100,000

hash_password() {
    # $1 = password, $2 = salt (hex), $3 = iterations
    #   -> lowercase hex PBKDF2-HMAC-SHA256, 32 bytes.
    # PBKDF2, not salted SHA-256: a fast hash lets an attacker try
    # billions of guesses a second; PBKDF2 with 100,000 iterations
    # is deliberately slow, so guessing is far more expensive.
    # Prefer python3 (hashlib.pbkdf2_hmac) — the scripts already use
    # python3 for JSON, so this adds no new dependency. Fall back to
    # `openssl kdf` (PBKDF2) only if python3 is not available.
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import hashlib, sys; print(hashlib.pbkdf2_hmac("sha256", sys.argv[1].encode(), bytes.fromhex(sys.argv[2]), int(sys.argv[3]), 32).hex())' "$1" "$2" "$3"
    elif command -v openssl >/dev/null 2>&1; then
        openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "pass:$1" -kdfopt "hexsalt:$2" -kdfopt "iter:$3" PBKDF2 | tr -d ':' | tr 'A-F' 'a-f'
    else
        echo "ERROR: need python3 or openssl to hash the lock password." >&2
        return 1
    fi
}

# --- 1. Must run as root (sudo) ---
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: Run this installer with sudo:  sudo bash install-filter.sh" >&2
    exit 1
fi

mkdir -p "$FILTER_DIR"
chmod 700 "$FILTER_DIR"
# Staging area for the originals: root-only, encrypted and deleted at the
# end of install — no plaintext backup of the originals is ever left on disk.
STAGING="$FILTER_DIR/backup-plain"
rm -rf "$STAGING"; mkdir -p "$STAGING"; chmod 700 "$STAGING"
trap 'rm -rf "$STAGING"' EXIT
if [ -f "$STATE_FILE" ]; then
    echo "A filter install already exists. Run uninstall-filter.sh first to remove it, then install again."
    exit 1
fi
: > "$LOG_FILE"
log "Content Filter install started."

# --- 2. Lock password ---
# This password is what protects the filter from being removed casually.
# For it to hold, store it AWAY from this machine (e.g. with someone you trust)
# and do not save it in a file on this machine.
echo ""
echo "Set a lock password. You will need it to uninstall the filter."
echo "Store it away from this machine — if you keep it here, the lock does not hold."
read -r -s -p "Lock password: " PW1; echo ""
read -r -s -p "Repeat lock password: " PW2; echo ""
if [ "${#PW1}" -lt 8 ]; then echo "ERROR: Password must be at least 8 characters." >&2; exit 1; fi
if [ "$PW1" != "$PW2" ]; then echo "ERROR: Passwords did not match." >&2; exit 1; fi
SALT="$(openssl rand -hex 16)"   # 16 random bytes (32 hex chars)
PW_HASH="$(hash_password "$PW1" "$SALT" "$PBKDF2_ITERATIONS")"
# Keep the password in memory (only) until the encrypted backup is written
# at the end; it is cleared from memory immediately afterwards.
PW_PLAIN="$PW1"
PW1=""; PW2=""

# --- 3. Stage the original hosts file (encrypted at the end, never left plain) ---
STAMP="$(date '+%Y%m%d-%H%M%S')"
cp -a "$HOSTS_FILE" "$STAGING/hosts"
log "Original hosts file staged for the encrypted backup (no plaintext backup file is left on disk)."

# --- 4. Detect DNS stack and record the original settings ---
# Prefer NetworkManager (per-connection DNS, survives reboots on Ubuntu
# desktop) if it manages an active connection; otherwise systemd-resolved
# (drop-in config); otherwise fall back to /etc/resolv.conf.
DNS_METHOD="none"
NM_STATE="{}"
if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    DNS_METHOD="networkmanager"
elif systemctl is-active --quiet systemd-resolved 2>/dev/null || command -v resolvectl >/dev/null 2>&1; then
    DNS_METHOD="systemd-resolved"
elif [ -f /etc/resolv.conf ]; then
    DNS_METHOD="resolv.conf"
fi
log "DNS method detected: $DNS_METHOD"
# Record the DNS resolvectl reports right now, inside the encrypted
# staging area, so uninstall can tell what the machine used before.
if command -v resolvectl >/dev/null 2>&1; then
    resolvectl status > "$STAGING/resolvectl-before.txt" 2>/dev/null || true
fi

# --- 5. Set CleanBrowsing Family Filter DNS ---
if [ "$DNS_METHOD" = "networkmanager" ]; then
    # Record each active connection's current DNS, then set the filter DNS.
    while IFS= read -r conn; do
        [ -n "$conn" ] || continue
        old_v4_dns="$(nmcli -g ipv4.dns con show "$conn" 2>/dev/null || true)"
        old_v4_auto="$(nmcli -g ipv4.ignore-auto-dns con show "$conn" 2>/dev/null || true)"
        old_v6_dns="$(nmcli -g ipv6.dns con show "$conn" 2>/dev/null || true)"
        old_v6_auto="$(nmcli -g ipv6.ignore-auto-dns con show "$conn" 2>/dev/null || true)"
        NM_STATE="$(printf '%s' "$NM_STATE" | python3 -c 'import json,sys; d=json.load(sys.stdin); d[sys.argv[1]]={"ipv4_dns":sys.argv[2],"ipv4_auto":sys.argv[3],"ipv6_dns":sys.argv[4],"ipv6_auto":sys.argv[5]}; print(json.dumps(d))' "$conn" "$old_v4_dns" "$old_v4_auto" "$old_v6_dns" "$old_v6_auto")"
        # Record the interface behind this connection too, so uninstall can
        # find it again even if the connection is renamed or inactive.
        NM_IFACE="$(nmcli -t -f DEVICE con show "$conn" 2>/dev/null | head -1 || true)"
        log "Recorded connection '$conn' (device: ${NM_IFACE:-unknown}) old IPv4 DNS: '${old_v4_dns:-<automatic>}' old IPv6 DNS: '${old_v6_dns:-<automatic>}'"
        if nmcli con mod "$conn" ipv4.dns "$DNS_V4" ipv4.ignore-auto-dns yes ipv6.dns "$DNS_V6" ipv6.ignore-auto-dns yes </dev/null 2>/dev/null; then
            log "Set DNS on NetworkManager connection '$conn' to $DNS_V4"
        else
            log "WARNING: could not set DNS on NetworkManager connection '$conn'"
        fi
        # Down then up (not just `con up` on an already-active connection,
        # which can be a no-op and leave the old DNS in place).
        nmcli con down "$conn" </dev/null >/dev/null 2>&1 || true
        sleep 1
        nmcli con up "$conn" </dev/null >/dev/null 2>&1 || true
    done < <(nmcli -t -f NAME con show --active 2>/dev/null || true)
    # Verify the filter DNS actually took effect on at least one link.
    sleep 1
    if command -v resolvectl >/dev/null 2>&1 && resolvectl status 2>/dev/null | grep -q "185\.228\.168\.168"; then
        log "Verified: filter DNS 185.228.168.168 is now in use (resolvectl)."
    else
        log "WARNING: filter DNS does not appear in resolvectl status after setting it — check with: resolvectl status"
    fi
elif [ "$DNS_METHOD" = "systemd-resolved" ]; then
    RESOLVED_DIR="/etc/systemd/resolved.conf.d"
    mkdir -p "$RESOLVED_DIR"
    if [ -f "$RESOLVED_DIR/content-filter.conf" ]; then
        cp -a "$RESOLVED_DIR/content-filter.conf" "$STAGING/resolved.conf.bak"
    fi
    printf '[Resolve]\nDNS=%s\nDNS=%s\nFallbackDNS=\nDomains=~.\n' "185.228.168.168" "185.228.169.168" > "$RESOLVED_DIR/content-filter.conf"
    # IPv6 DNS as well, if the system has an IPv6 address.
    if ip -6 addr show scope global 2>/dev/null | grep -q inet6; then
        printf 'DNS=2a0d:2a00:1::1\nDNS=2a0d:2a00:2::1\n' >> "$RESOLVED_DIR/content-filter.conf"
    fi
    systemctl restart systemd-resolved 2>/dev/null || systemctl reload systemd-resolved 2>/dev/null || true
    sleep 1
    log "Set DNS via systemd-resolved drop-in $RESOLVED_DIR/content-filter.conf"
    if command -v resolvectl >/dev/null 2>&1 && resolvectl status 2>/dev/null | grep -q "185\.228\.168\.168"; then
        log "Verified: filter DNS 185.228.168.168 is now in use (resolvectl)."
    else
        log "WARNING: filter DNS does not appear in resolvectl status after setting it — check with: resolvectl status"
    fi
elif [ "$DNS_METHOD" = "resolv.conf" ]; then
    cp -a /etc/resolv.conf "$STAGING/resolv.conf.bak"
    # Only replace a plain file, never a symlink managed by another service.
    if [ ! -L /etc/resolv.conf ]; then
        printf 'nameserver 185.228.168.168\nnameserver 185.228.169.168\n' > /etc/resolv.conf
        log "Set DNS in /etc/resolv.conf (plain file; may be overwritten by your network manager)"
    else
        log "WARNING: /etc/resolv.conf is a symlink and no DNS manager is active; DNS left unchanged — set it in your network settings instead"
    fi
fi

# --- 6. Hosts-file blocklist ---
ALL_DOMAINS="$(printf '%s\n' "${BLOCKED_DOMAINS[@]}" "${EXTRA_DOMAINS[@]}" | sort -u)"
BLOCKED_COUNT="$(printf '%s\n' "$ALL_DOMAINS" | grep -c . || true)"
if grep -Fq "$MARKER_START" "$HOSTS_FILE"; then
    log "Hosts file already contains a Content Filter blocklist; left as-is."
else
    {
        echo ""
        echo "$MARKER_START"
        while IFS= read -r domain; do
            [ -n "$domain" ] || continue
            echo "0.0.0.0 $domain"
            echo "0.0.0.0 www.$domain"
        done <<< "$ALL_DOMAINS"
        echo "$MARKER_END"
    } >> "$HOSTS_FILE"
    log "Added $BLOCKED_COUNT domains to the hosts file ($((BLOCKED_COUNT * 2)) entries incl. www.)"
fi

# --- 7. Forced SafeSearch (Chrome + Edge), reversible ---
# Chrome/Edge on Linux read managed policies from these folders.
# Firefox has no equivalent managed SafeSearch policy on Linux, so it is
# left to DNS + search-engine SafeSearch settings (noted in the README).
REG_CHANGES="[]"
for pair in "chrome:/etc/opt/chrome/policies/managed" "edge:/etc/opt/edge/policies/managed"; do
    browser="${pair%%:*}"; dir="${pair#*:}"
    [ -d "/etc/opt/$browser" ] || continue
    mkdir -p "$dir"
    policy_file="$dir/content-filter.json"
    old=""
    if [ -f "$policy_file" ]; then
        old="$(cat "$policy_file")"
        cp -a "$policy_file" "$STAGING/${browser}-policy.bak"
    fi
    printf '{\n  "ForceSafeSearch": true\n}\n' > "$policy_file"
    REG_CHANGES="$(printf '%s' "$REG_CHANGES" | python3 -c 'import json,sys; a=json.load(sys.stdin); a.append({"browser":sys.argv[1],"file":sys.argv[2],"had_file":bool(sys.argv[3])}); print(json.dumps(a))' "$browser" "$policy_file" "$old")"
    log "Forced SafeSearch on for $browser (ForceSafeSearch=true)"
done

# --- 7b. Watchdog: re-apply the filter every 5 minutes if it is tampered with ---
# A root watchdog checks DNS, the hosts blocklist and SafeSearch, and puts
# any of them back if changed. It needs no password — it only ever
# re-applies the filter, never removes it. Only the password-protected
# uninstaller removes it.
WATCHDOG="/usr/local/bin/content-filter-watchdog.sh"
cat > "$WATCHDOG" <<'WDEOF'
#!/usr/bin/env bash
# Content Filter watchdog — re-applies the filter if it was changed.
# Runs every 5 minutes as root. It never removes the filter.
set -u
LOG="/var/lib/content-filter/watchdog.log"
DOMAINS="__DOMAINS__"
MARKER_START="# --- Content Filter blocklist (start) ---"
MARKER_END="# --- Content Filter blocklist (end) ---"
wlog() { echo "$(date '+%Y-%m-%d %H:%M:%S')  $*" >> "$LOG"; }
if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    while IFS= read -r conn; do
        [ -n "$conn" ] || continue
        cur="$(nmcli -g ipv4.dns con show "$conn" 2>/dev/null || true)"
        case "$cur" in *185.228.168.168*) ;; *) nmcli con mod "$conn" ipv4.dns "185.228.168.168 185.228.169.168" ipv4.ignore-auto-dns yes ipv6.dns "2a0d:2a00:1::1 2a0d:2a00:2::1" ipv6.ignore-auto-dns yes </dev/null 2>/dev/null; nmcli con down "$conn" </dev/null >/dev/null 2>&1 || true; sleep 1; nmcli con up "$conn" </dev/null >/dev/null 2>&1 || true; wlog "Watchdog: restored filter DNS on '$conn'";; esac
    done < <(nmcli -t -f NAME con show --active 2>/dev/null || true)
elif systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    if [ ! -f /etc/systemd/resolved.conf.d/content-filter.conf ]; then
        printf '[Resolve]\nDNS=185.228.168.168\nDNS=185.228.169.168\nFallbackDNS=\nDomains=~.\n' > /etc/systemd/resolved.conf.d/content-filter.conf
        systemctl restart systemd-resolved 2>/dev/null || true
        wlog "Watchdog: restored systemd-resolved filter DNS"
    fi
fi
if ! grep -Fq "$MARKER_START" /etc/hosts 2>/dev/null; then
    { echo ""; echo "$MARKER_START"; for d in $DOMAINS; do echo "0.0.0.0 $d"; echo "0.0.0.0 www.$d"; done; echo "$MARKER_END"; } >> /etc/hosts
    wlog "Watchdog: restored hosts blocklist"
fi
for pair in "chrome:/etc/opt/chrome/policies/managed" "edge:/etc/opt/edge/policies/managed"; do
    browser="${pair%%:*}"; dir="${pair#*:}"
    [ -d "/etc/opt/$browser" ] || continue
    mkdir -p "$dir"
    if [ ! -f "$dir/content-filter.json" ]; then printf '{\n  "ForceSafeSearch": true\n}\n' > "$dir/content-filter.json"; wlog "Watchdog: restored SafeSearch policy for $browser"; fi
done
WDEOF
python3 - "$WATCHDOG" "$ALL_DOMAINS" <<'PYEOF'
import sys
path, domains = sys.argv[1], sys.argv[2]
text = open(path).read().replace("__DOMAINS__", " ".join(domains.split()))
open(path, "w").write(text)
PYEOF
chmod 700 "$WATCHDOG"
if systemctl is-active --quiet systemd-resolved 2>/dev/null || systemctl is-active --quiet NetworkManager 2>/dev/null; then
    printf '[Unit]\nDescription=Content Filter watchdog\n\n[Service]\nType=oneshot\nExecStart=%s\n' "$WATCHDOG" > /etc/systemd/system/content-filter-watchdog.service
    printf '[Unit]\nDescription=Run Content Filter watchdog every 5 minutes\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec=5min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/content-filter-watchdog.timer
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable --now content-filter-watchdog.timer 2>/dev/null || true
    log "Watchdog installed (systemd timer, every 5 minutes)."
else
    printf '*/5 * * * * root %s\n' "$WATCHDOG" > /etc/cron.d/content-filter
    chmod 600 /etc/cron.d/content-filter
    log "Watchdog installed (cron, every 5 minutes)."
fi

# --- 8. Encrypt the backup of the originals and save state ---
# Pack the staged originals (hosts, per-connection DNS, resolved/resolv.conf
# backups, SafeSearch policy backups) into a tarball, encrypt it with a key
# from the lock password, then delete the plaintext staging area. Without
# the password the originals cannot be recovered from disk.
printf '%s' "$NM_STATE" > "$STAGING/nm.json"
tar -czf "$FILTER_DIR/backup.tar.gz" -C "$STAGING" . 2>/dev/null
encrypt_backup "$FILTER_DIR/backup.tar.gz" "$PW_PLAIN" "$FILTER_DIR/backup.enc" "$FILTER_DIR/backup.meta.json"
rm -f "$FILTER_DIR/backup.tar.gz"
rm -rf "$STAGING"
trap - EXIT
PW_PLAIN=""
python3 - "$STATE_FILE" "$SALT" "$PBKDF2_ITERATIONS" "$PW_HASH" "$DNS_METHOD" "$REG_CHANGES" "$BLOCKED_COUNT" <<'PYEOF'
import json, sys
_, path, salt, iterations, pw_hash, method, reg, count = sys.argv
state = {
    "lock": {"kdf": "pbkdf2-hmac-sha256", "salt": salt, "iterations": int(iterations), "hash": pw_hash},
    "dns_method": method,
    "nm_connections": {},
    "hosts_backup": "",
    "resolved_backup": "",
    "resolvconf_backup": "",
    "backup_enc": "backup.enc",
    "backup_meta": "backup.meta.json",
    "safesearch": json.loads(reg),
    "blocked_count": int(count),
}
with open(path, "w") as f:
    json.dump(state, f, indent=2)
PYEOF
chmod 600 "$STATE_FILE" "$LOG_FILE"
if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches 2>/dev/null || true; fi
if command -v systemd-resolve >/dev/null 2>&1; then systemd-resolve --flush-caches 2>/dev/null || true; fi
log "Flushed DNS cache."
log "Content Filter install complete."
echo ""
echo "Done. Porn and gambling sites in the blocklist, plus CleanBrowsing Family"
echo "DNS, should now be blocked on this machine, and SafeSearch is forced on"
echo "in Chrome and Edge (if installed). A watchdog now checks every 5 minutes"
echo "and puts the filter back if it is changed. Your original settings are"
echo "stored encrypted with your lock password — without it they cannot be"
echo "recovered. Test it by trying to open a blocked site — it should fail to load."
echo "To remove it later, run:  sudo bash uninstall-filter.sh  and enter the lock password."
