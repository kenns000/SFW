# SFW

A locked content filter for Windows and Ubuntu: blocks porn, gambling and explicit search results.

- Windows: `windows/` — PowerShell installer and uninstaller
- Ubuntu: `ubuntu/` — shell installer and uninstaller

Both use CleanBrowsing Family Filter DNS, a 65-site hosts blocklist, and forced SafeSearch. A lock password (PBKDF2, 100,000 iterations) is set at install; the original DNS and hosts settings are encrypted with that password, and a watchdog re-applies the filter every 5 minutes if it is tampered with.

Read the README in each folder before installing. Test on a VM / from a snapshot first. If you lose the lock password, recovery is deliberately hard — the original settings are unrecoverable without it.

No licence file: you may look, but not copy, reuse or modify.
