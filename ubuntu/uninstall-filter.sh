#!/usr/bin/env bash
# Content Filter — Ubuntu uninstaller
# Run:  sudo bash uninstall-filter.sh
# Requires the lock password set during install. Restores the DNS settings,
# hosts file and SafeSearch policies recorded at install time.
# It does NOT collect any data or phone home.
#
# BUG FIX (2026-12-09): the previous version restored the hosts file but
# could leave DNS on CleanBrowsing (185.228.168.168) — resolvectl then
# still showed the filter DNS on the link and blocked sites stayed
# blocked. It logged "Restored DNS" even when the nmcli restore had
# silently failed, and it only tried the single DNS method recorded at
# install time. This version:
#   * restores DNS through BOTH NetworkManager and systemd-resolved,
#     regardless of the recorded method, so a method mismatch cannot
#     leave the filter DNS behind;
#   * never feeds the restore loop from a pipe (commands inside a
#     pipe-fed `while read` loop can consume the loop's input, and
#     nmcli calls are run with stdin from /dev/null);
#   * VERIFIES after restoring that no adapter/link still uses
#     185.228.168.168 / 185.228.169.168, retries the other method if
#     it does, and says so loudly instead of claiming success.
set -euo pipefail

FILTER_DIR="/var/lib/content-filter"
STATE_FILE="$FILTER_DIR/state.json"
LOG_FILE="$FILTER_DIR/install.log"
HOSTS_FILE="/etc/hosts"

FILTER_DNS_V4="185.228.168.168 185.228.169.168"
FILTER_DNS_V6="2a0d:2a00:1::1 2a0d:2a00:2::1"

MARKER_START="# --- Content Filter blocklist (start) ---"
MARKER_END="# --- Content Filter blocklist (end) ---"

log() {
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S')  $*"
    if [ -f "$LOG_FILE" ]; then echo "$line" >> "$LOG_FILE"; fi
    echo "$line"
}

# PBKDF2 parameters for the lock password (see hash_password below).
# Must match install-filter.sh: PBKDF2-HMAC-SHA256, 32-byte output.
# The iteration count is read from the state file at uninstall time.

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

# Return 0 if the filter DNS is still in use anywhere, 1 if it is gone.
dns_still_filter() {
    local out=""
    if command -v resolvectl >/dev/null 2>&1; then
        out="$(resolvectl status 2>/dev/null || true)"
        if printf '%s' "$out" | grep -q "185\.228\.168\.168\|185\.228\.169\.168"; then return 0; fi
    fi
    if command -v nmcli >/dev/null 2>&1; then
        out="$(nmcli -t -f NAME,IP4.DNS,IP6.DNS dev show 2>/dev/null || true)"
        if printf '%s' "$out" | grep -q "185\.228\.168\.168\|185\.228\.169\.168"; then return 0; fi
        # Also check the stored per-connection settings, not just live ones.
        out="$(nmcli -t -f NAME,ipv4.dns,ipv6.dns con show 2>/dev/null || true)"
        if printf '%s' "$out" | grep -q "185\.228\.168\.168\|185\.228\.169\.168"; then return 0; fi
    fi
    if [ -f /etc/systemd/resolved.conf.d/content-filter.conf ]; then return 0; fi
    return 1
}

# Clear the filter DNS from one NetworkManager connection and re-apply it.
# $1 = connection name, $2 = recorded ipv4 dns (may be empty),
# $3 = recorded ipv4 ignore-auto-dns, $4 = recorded ipv6 dns,
# $5 = recorded ipv6 ignore-auto-dns
restore_nm_connection() {
    local conn="$1" v4_dns="$2" v4_auto="$3" v6_dns="$4" v6_auto="$5"
    if [ -n "$v4_dns" ]; then
        if nmcli con mod "$conn" ipv4.dns "$v4_dns" ipv4.ignore-auto-dns "${v4_auto:-no}" </dev/null 2>/dev/null; then
            log "Restored IPv4 DNS on NetworkManager connection '$conn' to $v4_dns"
        else
            log "WARNING: could not restore IPv4 DNS on '$conn' (nmcli con mod failed)"
        fi
    else
        if nmcli con mod "$conn" ipv4.dns "" ipv4.ignore-auto-dns no </dev/null 2>/dev/null; then
            log "Cleared IPv4 DNS on NetworkManager connection '$conn' (back to automatic/DHCP)"
        else
            log "WARNING: could not clear IPv4 DNS on '$conn' (nmcli con mod failed)"
        fi
    fi
    if [ -n "$v6_dns" ]; then
        nmcli con mod "$conn" ipv6.dns "$v6_dns" ipv6.ignore-auto-dns "${v6_auto:-no}" </dev/null 2>/dev/null || \
            log "WARNING: could not restore IPv6 DNS on '$conn'"
    else
        nmcli con mod "$conn" ipv6.dns "" ipv6.ignore-auto-dns no </dev/null 2>/dev/null || \
            log "WARNING: could not clear IPv6 DNS on '$conn'"
    fi
    # `nmcli con up` on an already-active connection can be a no-op in
    # some NetworkManager versions, leaving the old DNS in place — that
    # is very likely how the old bug happened. Down then up forces a
    # fresh DHCP lease / DNS, and `device reapply` is tried as well.
    nmcli con down "$conn" </dev/null >/dev/null 2>&1 || true
    sleep 1
    nmcli con up "$conn" </dev/null >/dev/null 2>&1 || \
        nmcli device reapply "$(nmcli -t -f DEVICE,CONNECTION dev status 2>/dev/null | awk -F: -v c="$conn" '$2==c {print $1; exit}')" </dev/null >/dev/null 2>&1 || true
}

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: Run this uninstaller with sudo:  sudo bash uninstall-filter.sh" >&2
    exit 1
fi

if [ ! -f "$STATE_FILE" ]; then
    echo "No Content Filter install found (no state file). Nothing to remove."
    exit 1
fi

SALT="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'"))["lock"]["salt"])')"
EXPECTED="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'"))["lock"]["hash"])')"
LOCK_KDF="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'")).get("lock", {}).get("kdf", ""))')"
ITERATIONS="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'")).get("lock", {}).get("iterations", ""))')"

# Breaking change: installs made with the old salted SHA-256 hash store
# no KDF/iterations, and this uninstaller cannot verify them. Such an
# install needs a fresh install with the current installer (which sets a
# new PBKDF2 lock), not an uninstall with this script.
if [ "$LOCK_KDF" != "pbkdf2-hmac-sha256" ] || [ -z "$ITERATIONS" ]; then
    echo "ERROR: This install was made with the old salted SHA-256 lock hash," >&2
    echo "which this uninstaller cannot verify. It needs a fresh install" >&2
    echo "with the current installer (which sets a new PBKDF2 lock password)," >&2
    echo "or manual removal of the DNS / hosts / SafeSearch changes." >&2
    exit 1
fi

# --- Verify the lock password (3 attempts) ---
OK=0
PW_PLAIN=""
for attempt in 1 2 3; do
    read -r -s -p "Lock password: " PW; echo ""
    if [ "$(hash_password "$PW" "$SALT" "$ITERATIONS")" = "$EXPECTED" ]; then OK=1; PW_PLAIN="$PW"; PW=""; break; fi
    PW=""
    echo "Wrong password ($attempt of 3)."
done
if [ "$OK" -ne 1 ]; then
    echo "ERROR: Wrong password. The filter stays installed." >&2
    exit 1
fi

log "Content Filter uninstall started (password verified)."

# --- 0. Remove the watchdog FIRST, or it will put the filter straight back ---
systemctl stop content-filter-watchdog.timer content-filter-watchdog.service 2>/dev/null || true
systemctl disable content-filter-watchdog.timer 2>/dev/null || true
rm -f /etc/systemd/system/content-filter-watchdog.timer /etc/systemd/system/content-filter-watchdog.service
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/cron.d/content-filter /usr/local/bin/content-filter-watchdog.sh
log "Removed watchdog."

# --- 0b. Decrypt the backup of the originals (no plaintext backup exists) ---
BACKUP_ENC="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'")).get("backup_enc",""))')"
BACKUP_META="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'")).get("backup_meta",""))')"
if [ -z "$BACKUP_ENC" ] || [ ! -f "$FILTER_DIR/$BACKUP_ENC" ]; then
    echo "ERROR: No encrypted backup found. This install predates encrypted backups —" >&2
    echo "uninstall with the version of uninstall-filter.sh that came with that install," >&2
    echo "then run the current installer again." >&2
    exit 1
fi
STAGING="$(mktemp -d)"; chmod 700 "$STAGING"
trap 'rm -rf "$STAGING"' EXIT
if ! decrypt_backup "$FILTER_DIR/$BACKUP_ENC" "$PW_PLAIN" "$FILTER_DIR/$BACKUP_META" "$STAGING/backup.tar.gz"; then
    echo "ERROR: Could not decrypt the backup of your original settings." >&2
    echo "The filter stays installed. Do not delete the state file — without the" >&2
    echo "correct password the original settings cannot be recovered." >&2
    exit 1
fi
PW_PLAIN=""
tar -xzf "$STAGING/backup.tar.gz" -C "$STAGING" 2>/dev/null
rm -f "$STAGING/backup.tar.gz"
log "Decrypted backup of original settings."

DNS_METHOD="$(python3 -c 'import json; print(json.load(open("'"$STATE_FILE"'"))["dns_method"])')"
log "DNS method recorded at install: $DNS_METHOD"

# --- 1. Restore DNS — BOTH methods, regardless of what was recorded ---
# (a) NetworkManager: restore every recorded connection, then sweep any
#     other connection that still has the filter DNS stored on it.
#     The recorded list is written to a temp file first — NOT piped into
#     the loop — so commands inside the loop cannot eat the loop input.
NM_LIST="$(mktemp)"
python3 - "$STAGING/nm.json" <<'PYEOF' > "$NM_LIST" || true
import json, sys
state = json.load(open(sys.argv[1]))
for conn, vals in state.items():
    print(f"{conn}\t{vals.get('ipv4_dns','')}\t{vals.get('ipv4_auto','no')}\t{vals.get('ipv6_dns','')}\t{vals.get('ipv6_auto','no')}")
PYEOF
if command -v nmcli >/dev/null 2>&1; then
    while IFS=$'\t' read -r conn v4_dns v4_auto v6_dns v6_auto; do
        [ -n "$conn" ] || continue
        restore_nm_connection "$conn" "$v4_dns" "$v4_auto" "$v6_dns" "$v6_auto"
    done < "$NM_LIST"
    # Sweep: any connection (active or not) still carrying the filter DNS.
    while IFS=: read -r conn _rest; do
        [ -n "$conn" ] || continue
        if grep -Fxq "$conn" <(cut -f1 "$NM_LIST" 2>/dev/null || true); then continue; fi
        stored="$(nmcli -t -f ipv4.dns,ipv6.dns con show "$conn" 2>/dev/null || true)"
        if printf '%s' "$stored" | grep -q "185\.228\.168\.168\|185\.228\.169\.168"; then
            log "Found filter DNS still stored on unrecorded connection '$conn'; clearing it."
            restore_nm_connection "$conn" "" "no" "" "no"
        fi
    done < <(nmcli -t -f NAME con show 2>/dev/null || true)
fi
rm -f "$NM_LIST"

# (b) systemd-resolved: always remove the drop-in if it is there, whether
#     or not the install recorded this method (a method mismatch at
#     install time is exactly what could leave it behind).
if [ -f /etc/systemd/resolved.conf.d/content-filter.conf ]; then
    if [ -f "$STAGING/resolved.conf.bak" ]; then
        cp -a "$STAGING/resolved.conf.bak" /etc/systemd/resolved.conf.d/content-filter.conf
        log "Restored previous systemd-resolved drop-in"
    else
        rm -f /etc/systemd/resolved.conf.d/content-filter.conf
        log "Removed systemd-resolved drop-in"
    fi
fi
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    systemctl restart systemd-resolved 2>/dev/null || systemctl reload systemd-resolved 2>/dev/null || true
    sleep 1
fi

# (c) Plain /etc/resolv.conf: restore from the decrypted backup if there is one.
if [ -f "$STAGING/resolv.conf.bak" ] && [ ! -L /etc/resolv.conf ]; then
    cp -a "$STAGING/resolv.conf.bak" /etc/resolv.conf
    log "Restored /etc/resolv.conf from backup"
fi

# --- 1b. VERIFY DNS is really gone; retry the other method if not ---
if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches 2>/dev/null || true; fi
if command -v systemd-resolve >/dev/null 2>&1; then systemd-resolve --flush-caches 2>/dev/null || true; fi
sleep 1
if dns_still_filter; then
    log "WARNING: Filter DNS (185.228.168.168) is STILL in use after the first restore — retrying."
    # Retry: force every active NM connection back to automatic DNS and
    # restart systemd-resolved again.
    if command -v nmcli >/dev/null 2>&1; then
        while IFS= read -r conn; do
            [ -n "$conn" ] || continue
            nmcli con mod "$conn" ipv4.dns "" ipv4.ignore-auto-dns no ipv6.dns "" ipv6.ignore-auto-dns no </dev/null 2>/dev/null || true
            nmcli con down "$conn" </dev/null >/dev/null 2>&1 || true
            sleep 1
            nmcli con up "$conn" </dev/null >/dev/null 2>&1 || true
        done < <(nmcli -t -f NAME con show --active 2>/dev/null || true)
    fi
    rm -f /etc/systemd/resolved.conf.d/content-filter.conf
    systemctl restart systemd-resolved 2>/dev/null || true
    sleep 2
    if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches 2>/dev/null || true; fi
fi
if dns_still_filter; then
    echo ""
    echo "WARNING: DNS is STILL set to the CleanBrowsing filter (185.228.168.168)."
    echo "The hosts blocklist has been removed, but blocked sites may still fail"
    echo "until DNS is fixed. Run:  resolvectl status  — and check which link"
    echo "still lists 185.228.168.168, then in NetworkManager set that"
    echo "connection's DNS back to Automatic, or remove"
    echo "/etc/systemd/resolved.conf.d/content-filter.conf and restart"
    echo "systemd-resolved. Do NOT claim the uninstall is complete."
    log "WARNING: uninstall finished but filter DNS is STILL in use — manual fix needed (see above)."
else
    log "Verified: filter DNS (185.228.168.168 / 185.228.169.168) is no longer in use."
fi

# --- 2. Restore the hosts file from the decrypted backup ---
if [ -f "$STAGING/hosts" ]; then
    cp -a "$STAGING/hosts" "$HOSTS_FILE"
    log "Restored hosts file from the decrypted backup"
else
    # Fallback: strip just the blocklist section between the markers.
    if grep -Fq "$MARKER_START" "$HOSTS_FILE"; then
        python3 - "$HOSTS_FILE" <<'PYEOF'
import re, sys
path = sys.argv[1]
text = open(path).read()
text = re.sub(r"\n?# --- Content Filter blocklist \(start\) ---.*?# --- Content Filter blocklist \(end\) ---\n?", "", text, flags=re.S)
open(path, "w").write(text)
PYEOF
        log "Removed Content Filter blocklist section from hosts file (no backup found)."
    else
        log "WARNING: No hosts backup found and no blocklist section in hosts file."
    fi
fi

# --- 3. Revert SafeSearch policies ---
# (Temp file, not a pipe, for the same stdin-eating reason as above.)
SS_LIST="$(mktemp)"
python3 - "$STATE_FILE" <<'PYEOF' > "$SS_LIST" || true
import json, sys
state = json.load(open(sys.argv[1]))
for c in state.get("safesearch", []):
    print(f"{c['browser']}\t{c['file']}\t{int(c['had_file'])}")
PYEOF
while IFS=$'\t' read -r browser file had_file; do
    [ -n "$browser" ] || continue
    if [ "$had_file" = "1" ]; then
        if [ -f "$STAGING/${browser}-policy.bak" ]; then cp -a "$STAGING/${browser}-policy.bak" "$file"; fi
    else
        rm -f "$file"
    fi
    log "Reverted SafeSearch policy for $browser"
done < "$SS_LIST"
rm -f "$SS_LIST"

if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches 2>/dev/null || true; fi
if command -v systemd-resolve >/dev/null 2>&1; then systemd-resolve --flush-caches 2>/dev/null || true; fi

# --- 4. Remove state and the encrypted backup (keep the log) ---
rm -f "$STATE_FILE" "$FILTER_DIR/backup.enc" "$FILTER_DIR/backup.meta.json"
if dns_still_filter; then
    echo ""
    echo "Uninstall finished WITH A WARNING (see above): the filter DNS is still in use."
    echo "Close your browser completely and check again with:  resolvectl status"
    log "Content Filter uninstall complete WITH DNS WARNING still outstanding."
else
    log "Content Filter uninstall complete."
    echo ""
    echo "Done. The filter is removed and your network settings are back to how they were."
    echo "Verified: no adapter is still using the filter DNS. Close your browser"
    echo "completely and reopen it before testing a previously blocked site."
fi
