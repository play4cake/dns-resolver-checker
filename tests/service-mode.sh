#!/bin/sh
# EN: Service mode: a problem must disappear from the status after it is fixed, and --healthcheck must be happy.
#   Takes about 70 seconds (60 is the smallest interval).
# RU: Режим сервиса: исправленная проблема должна пропасть из статуса, а --healthcheck должен быть доволен.
#   Занимает около 70 секунд (60 - самый маленький интервал).
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export STATUS_DIR="$tmp/www" START_DELAY=0
python3 -m http.server 18111 --bind 127.0.0.1 --directory "$tmp" >/dev/null 2>&1 & web=$!
printf 'demo tcp 127.0.0.1 18112\n' > "$tmp/t.conf"
sh dns-resolver-checker.sh -i 60 -q -c "$tmp/t.conf" --status 18113 targets >"$tmp/log" 2>&1 & svc=$!
trap 'kill "$svc" "$web" ${web2:-} 2>/dev/null; rm -rf "$tmp"' EXIT
sleep 8
curl -fsS http://127.0.0.1:18113/status.json | grep -q '"targets":\["demo"\]' || { echo "FAIL: problem not found"; cat "$tmp/log"; exit 1; }
python3 -m http.server 18112 --bind 127.0.0.1 --directory "$tmp" >/dev/null 2>&1 & web2=$!
sleep 62
curl -fsS http://127.0.0.1:18113/status.json | grep -q '"ok":true' || { echo "FAIL: old problem is still there"; cat "$tmp/log"; exit 1; }
STATUS_LISTEN=18113 sh dns-resolver-checker.sh --healthcheck
echo "ok: service mode"
