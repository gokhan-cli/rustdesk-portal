#!/bin/bash
# Daily encrypted backup. The server holds only the public recipient key, so
# archives cannot be read from this machine once the identity is moved away.
set -euo pipefail
umask 077

DEST=/var/backups/rustdesk
RECIPIENT=/etc/rustdesk-backup/recipient
KEEP=14

WORK=$(mktemp -d "$DEST/.work.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

WORK="$WORK" python3 -I - <<'PY'
import os, sqlite3
work = os.environ["WORK"]
for name, path in (
    ("portal.db", "/var/lib/rustdesk-portal/portal.db"),
    ("rustdeskapi.db", "/var/lib/rustdesk-api/data/rustdeskapi.db"),
    ("db_v2.sqlite3", "/var/lib/rustdesk-server/db_v2.sqlite3"),
):
    source = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    target_path = os.path.join(work, name)
    target = sqlite3.connect(target_path)
    source.backup(target)
    result = target.execute("PRAGMA integrity_check").fetchone()[0]
    if result != "ok":
        raise SystemExit(f"{name}: integrity_check failed: {result}")
    target.close()
    source.close()
PY

cp -p /var/lib/rustdesk-server/id_ed25519 /var/lib/rustdesk-server/id_ed25519.pub "$WORK/"
cp -p /var/lib/rustdesk-api/conf/config.yaml "$WORK/"

STAMP=$(date +%Y%m%d-%H%M%S)
OUT="$DEST/rustdesk-$STAMP.tar.age"
tar -C "$WORK" -cf - . | age -R "$RECIPIENT" -o "$OUT.partial"
mv "$OUT.partial" "$OUT"

ls -1t "$DEST"/rustdesk-*.tar.age | tail -n +$((KEEP + 1)) | xargs -r rm -f
echo "backup written: $OUT"
