#!/bin/sh
# OnFailure handler: rustdesk-alert@<unit>.service
unit="$1"
tail=$(journalctl -u "$unit" -n 12 --no-pager -o cat 2>/dev/null | tail -c 1500)
exec /usr/bin/python3 -I /opt/rustdesk-portal/tg.py "🔴 $unit başarısız oldu – $(hostname)

$tail"
