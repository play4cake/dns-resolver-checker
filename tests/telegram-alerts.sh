#!/bin/sh
# EN: Alerts and their limits against a fake Bot API, in English and Russian, in every shell that is installed.
#   A closed local port plays the role of a broken server. Nothing is sent to the real Telegram.
# RU: Алерты и их ограничения на поддельном Bot API, на английском и русском, в каждой установленной оболочке.
#   Роль сломанного сервера играет закрытый локальный порт. В настоящий Telegram ничего не отправляется.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
port=8099
python3 tests/mock_bot_api.py "$port" "$tmp/tg.log" & mock=$!
trap 'kill "$mock" 2>/dev/null; rm -rf "$tmp"' EXIT
sleep 1
export TG_BOT_TOKEN=1:test TG_CHAT_ID=1 HOST_LABEL=ci TG_API_URL="http://127.0.0.1:$port" TG_MIN_GAP=0
printf 'demo tcp 127.0.0.1 9\n' > "$tmp/bad.conf"
: > "$tmp/good.conf"

# EN: arguments: SHELL LANG - broken twice (confirmed), then fixed twice
# RU: аргументы: ОБОЛОЧКА ЯЗЫК - дважды сломано (подтверждено), потом дважды исправлено
run() {
  rm -rf "$tmp/state" "$tmp/tg.log"; : > "$tmp/tg.log"
  for c in bad bad good good; do
    $1 dns-resolver-checker.sh --lang "$2" --telegram -q -c "$tmp/$c.conf" --state-dir "$tmp/state" targets >/dev/null || true
  done
}
expect() { [ "$(grep -c '^===' "$tmp/tg.log")" -eq "$1" ] || { echo "FAIL: expected $1 messages"; cat "$tmp/tg.log"; exit 1; }; }

for shell in "sh" "bash" "busybox sh"; do
  command -v "${shell%% *}" >/dev/null 2>&1 || continue
  for lang in en ru; do
    case "$lang" in en) new="new problems" fixed="all fixed" ;; ru) new="новые проблемы" fixed="всё исправилось" ;; esac
    TG_OK_MESSAGES=0 run "$shell" "$lang"
    expect 1; grep -q "^🔴.*$new" "$tmp/tg.log"
    TG_OK_MESSAGES=1 run "$shell" "$lang"
    expect 3; grep -q '^▶' "$tmp/tg.log"; grep -q "^🔴.*$new" "$tmp/tg.log"; grep -q "^🟢.*$fixed" "$tmp/tg.log"
    echo "ok: $shell, $lang"
  done
done
[ "${SHOW:-0}" = 1 ] && cat "$tmp/tg.log"

# EN: limits: one run at a time, so we can change the clock of the saved state in between
# RU: ограничения: по одному прогону, чтобы между ними менять время в сохранённом состоянии
one() { sh dns-resolver-checker.sh --telegram -q -c "$tmp/$1.conf" --state-dir "$tmp/state" targets >/dev/null 2>&1 || true; }
fresh() { rm -rf "$tmp/state"; : > "$tmp/tg.log"; }

# EN: the same set again: silent for a day
# RU: тот же набор снова: сутки молчим
fresh; one bad; one bad; expect 1; one good; one good; one bad; one bad; expect 1
awk '{ print $1, $2 - 90000 }' "$tmp/state/sent_sig" > "$tmp/sig"; cp "$tmp/sig" "$tmp/state/sent_sig"
one bad; expect 2   # a day is over and it is still broken · сутки прошли, а всё ещё сломано
one bad; expect 2
echo "ok: TG_SAME_HOURS"

fresh; printf 'demo2 tcp 127.0.0.1 9\n' > "$tmp/bad2.conf"; export TG_MIN_GAP=3600
one bad; one bad; expect 1; one bad2; one bad2; expect 1   # too early for the next message · для следующего сообщения рано
echo 0 > "$tmp/state/sent_at"; one bad2; expect 2; grep -q demo2 "$tmp/tg.log"
echo "ok: TG_MIN_GAP"

export TG_MIN_GAP=0; fresh; url=$TG_API_URL
export TG_API_URL="http://127.0.0.1:1"; one bad; one bad; expect 0   # Telegram is down ... · Telegram недоступен ...
export TG_API_URL="$url"; one bad; expect 1   # ... and the message is not lost · ... и сообщение не теряется
echo "ok: Telegram is down"

# EN: optional gateway (telegram-visord) in front of the bot; the mock serves /v1/send on the same port
# RU: необязательный шлюз (telegram-visord) перед ботом; заглушка отдаёт /v1/send на том же порту
vexpect() { [ "$(grep -c '^=== VISOR' "$tmp/tg.log")" -eq "$1" ] || { echo "FAIL: expected $1 gateway messages"; cat "$tmp/tg.log"; exit 1; }; }
export TV_URL="http://127.0.0.1:$port" TV_TOKEN=tv-test TV_FALLBACK_AFTER=600
fresh; rm -f "$tmp/tg.log.visor-code"; one bad; one bad
vexpect 1; expect 1; grep -q '^=== VISOR crit silent=false' "$tmp/tg.log" || grep -q '^=== VISOR warn silent=false' "$tmp/tg.log"
grep -q 'new problems' "$tmp/tg.log"
echo "ok: gateway takes the problem (level warn/crit, not silent)"

fresh; echo 401 > "$tmp/tg.log.visor-code"; one bad; one bad
vexpect 0; expect 1
echo "ok: key rejected (401) - straight to the bot"

fresh; echo 503 > "$tmp/tg.log.visor-code"; one bad; one bad
expect 0; [ -s "$tmp/state/visor_down" ]
echo "ok: gateway down - nothing sent yet, the down mark is saved"
echo $(( $(date +%s) - 700 )) > "$tmp/state/visor_down"; one bad
expect 1; vexpect 0; grep -q 'bypassing the gateway: down for 11 min' "$tmp/tg.log"; [ ! -e "$tmp/state/visor_down" ]
echo "ok: down longer than TV_FALLBACK_AFTER - the bot with a note, the mark is cleared"

fresh; echo 400 > "$tmp/tg.log.visor-code"; one bad; one bad; expect 0
one bad; expect 0
echo "ok: 400 - dropped, not retried"

rm -f "$tmp/tg.log.visor-code"; fresh
( unset TG_BOT_TOKEN TG_CHAT_ID; sh dns-resolver-checker.sh --telegram -q -c "$tmp/bad.conf" --state-dir "$tmp/state" targets >/dev/null 2>&1 || true
  sh dns-resolver-checker.sh --telegram -q -c "$tmp/bad.conf" --state-dir "$tmp/state" targets >/dev/null 2>&1 || true )
vexpect 1
( unset TG_BOT_TOKEN TG_CHAT_ID; sh dns-resolver-checker.sh --test-telegram >/dev/null 2>&1 ); vexpect 2
grep -q '^=== VISOR info silent=true' "$tmp/tg.log"
echo "ok: gateway only, no bot: alerts and a quiet test message"
unset TV_URL TV_TOKEN TV_FALLBACK_AFTER
