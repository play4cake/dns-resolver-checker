#!/bin/sh
# EN: dns-resolver-checker - finds out how your provider blocks things: DNS interception and spoofing, DPI by SNI,
#   IP blocking, connections that freeze after ~16 KB, replaced certificates. It can also watch your own servers.
#   POSIX sh: busybox ash (Alpine, routers), dash, bash. Needs curl and drill (or dig).
#   Read-only: it installs nothing and changes nothing.
#   Docs: README.md. License: MIT.
# RU: dns-resolver-checker - узнаёт, как ваш провайдер блокирует: перехват и подмена DNS, DPI по SNI,
#   блок по IP, соединения, которые зависают после ~16 КБ, подменённые сертификаты. Может следить и за вашими серверами.
#   POSIX sh: busybox ash (Alpine, роутеры), dash, bash. Нужны curl и drill (или dig).
#   Только чтение: ничего не устанавливает и ничего не меняет.
#   Документация: README.md. Лицензия: MIT.
#
# shellcheck disable=SC2015,SC2046,SC2086,SC2317,SC2329
# EN: Word splitting is on purpose here (set -- $(...), space-separated lists); globbing is off (set -f).
#   SC2317, SC2329: dns_row / site_row / target_row are called indirectly, through par_run. SC2015: "a && b || die" is meant that way.
# RU: Разбиение на слова здесь нарочно (set -- $(...), списки через пробел); подстановка имён файлов выключена (set -f).
#   SC2317, SC2329: dns_row / site_row / target_row вызываются косвенно, через par_run. SC2015: «a && b || die» так и задумано.

set -f

VERSION="1.4.0"
UI_LANG="${UI_LANG:-en}"             # output language: en or ru · язык вывода: en или ru
TIMEOUT="${TIMEOUT:-8}"              # total timeout of one request, seconds · общий таймаут одного запроса, секунды
CT=4                                 # TCP connect timeout, seconds · таймаут подключения TCP, секунды
PARALLEL="${PARALLEL:-4}"            # how many checks run at the same time · сколько проверок идёт одновременно
# EN: [IP:]PORT of the status page (service mode), empty = off
# RU: [IP:]ПОРТ страницы статуса (режим сервиса), пусто = выключено
STATUS_LISTEN="${STATUS_LISTEN:-}"
# EN: Status files, --healthcheck reads them too. The folder must be ours alone, see status_dir_ok.
# RU: Файлы статуса, их читает и --healthcheck. Папка должна быть только нашей, см. status_dir_ok.
if [ -z "${STATUS_DIR:-}" ]; then
  uid=$(id -u)
  if [ "$uid" = 0 ] && [ -d /run ]; then STATUS_DIR=/run/dns-resolver-checker
  elif [ -n "${XDG_RUNTIME_DIR:-}" ]; then STATUS_DIR="$XDG_RUNTIME_DIR/dns-resolver-checker"
  else STATUS_DIR="/tmp/dns-resolver-checker-$uid"; fi
fi
# EN: 1 = also send "fixed" and "monitoring started"
# RU: 1 = слать также «исправилось» и «мониторинг запущен»
TG_OK_MESSAGES="${TG_OK_MESSAGES:-0}"
# EN: at most one message per this many seconds, the rest waits for the next run
# RU: не больше одного сообщения за столько секунд, остальное ждёт следующего прогона
TG_MIN_GAP="${TG_MIN_GAP:-3600}"
# EN: don't repeat the same set of problems for this many hours
# RU: не повторять тот же набор проблем столько часов
TG_SAME_HOURS="${TG_SAME_HOURS:-24}"
# EN: Optional alert gateway (telegram-visord): with TV_URL and TV_TOKEN a message goes there first (POST ${TV_URL}/v1/send);
#   the bot is the fallback when the key is rejected or the gateway is down for longer than TV_FALLBACK_AFTER seconds.
# RU: Необязательный шлюз алертов (telegram-visord): с TV_URL и TV_TOKEN сообщение сначала идёт туда (POST ${TV_URL}/v1/send);
#   бот запасной: если ключ отвергнут или шлюз недоступен дольше TV_FALLBACK_AFTER секунд.
TV_URL="${TV_URL:-}"; TV_TOKEN="${TV_TOKEN:-}"; TV_FALLBACK_AFTER="${TV_FALLBACK_AFTER:-600}"
# EN: service mode: first check after this many seconds (0 = right away)
# RU: режим сервиса: первая проверка через столько секунд (0 = сразу)
START_DELAY="${START_DELAY:-300}"
ALIGN="${ALIGN:-0}"                     # 1 = check by the clock, see --align · 1 = проверка по часам, см. --align
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"

DNS_SERVERS="${DNS_SERVERS:-Cloudflare|1.1.1.1 Cloudflare|1.0.0.1 Google|8.8.8.8 Google|8.8.4.4 Quad9|9.9.9.9 Quad9|9.9.9.10 AdGuard|94.140.14.14 AdGuard|94.140.15.15 NextDNS|45.90.28.65 NextDNS|45.90.30.65 Yandex|77.88.8.8 Yandex|77.88.8.1}"
# EN: Pages bigger than 20 KB where possible: on a smaller one the 16 KB freeze can't be seen.
# RU: Где возможно, страницы больше 20 КБ: на меньшей зависание на 16 КБ не увидеть.
SITES="${SITES:-www.youtube.com discord.com www.instagram.com www.facebook.com x.com www.linkedin.com www.whatsapp.com soundcloud.com en.wikipedia.org/wiki/Internet www.digitalocean.com api.telegram.org play.google.com/store/games github.com raw.githubusercontent.com/torvalds/linux/master/CREDITS}"
MAX_BYTES=131072          # read at most this much of every page · читать от каждой страницы не больше этого
CONTROL_SITES="example.com ya.ru"
# EN: TEST-NET-1 (RFC 5737): there is no DNS server there, any answer = interception
# RU: TEST-NET-1 (RFC 5737): там нет DNS-сервера, любой ответ = перехват
BOGUS_DNS="192.0.2.53"

CATS="intercept nodns dnsspoof dpi ipblock freeze mitm legal other targets"   # problem categories · категории проблем

# EN: pick EN [RU] -> $T in the output language; t - the same, printed
# RU: pick EN [RU] -> $T на языке вывода; t - то же, но с печатью
pick() { if [ "$UI_LANG" = ru ] && [ $# -ge 2 ]; then T=$2; else T=$1; fi; }
t()    { pick "$@"; printf '%s' "$T"; }
die()  { pick "$@"; printf 'dns-resolver-checker: %s\n' "$T" >&2; exit 2; }
# EN: echo in dash turns "\033" in data into a real escape code, so everything goes through printf
# RU: echo в dash превращает "\033" в данных в настоящий управляющий код, поэтому всё печатается через printf
say()  { printf '%s\n' "$*"; }
warn_log() { pick "$@"; printf 'dns-resolver-checker: %s\n' "$T" >&2; }

usage_en() {
  cat <<EOF
dns-resolver-checker $VERSION - how does your provider block things?

Usage: dns-resolver-checker [options] [sections...]

Sections (all by default):
  dns       public resolvers, DNS interception by the provider
  sites     blocked sites: DNS spoofing, DPI by SNI, IP blocking, freeze after ~16 KB, MITM, HTTP 451
  targets   your own servers from targets.conf: SSH (with banner), TCP ports, HTTPS

Options:
  -l, --lang en|ru    output language (default: en; same as UI_LANG=ru)
  -c, --config FILE   file with your servers (default: \$DNS_RESOLVER_TARGETS, targets.conf next to
                      the script, /etc/dns-resolver-checker/targets.conf)
  -t, --timeout SEC   total timeout of one request (default: $TIMEOUT)
  -q, --quiet         no tables, only the summary
  -p, --parallel N    how many checks run at the same time (default: $PARALLEL, 1 = one by one)
      --no-color      no colors (same as NO_COLOR=1; no colors without a terminal)
  -h, --help          this help
  -V, --version       version

Monitoring:
  -i, --interval SEC  service mode: repeat the check every SEC seconds (3600 = once an hour, 60 at least)
      --start-delay SEC  service mode: first check SEC seconds after the start (default: $START_DELAY, so your
                      services can come up after a reboot; 0 = right away)
      --align         service mode: check by the clock, at multiples of the interval from 00:00 UTC
                      (3600 = at :00), so several hosts check at the same moment (same as ALIGN=1)
      --telegram      send new problems to Telegram: at most once per TG_MIN_GAP seconds (3600), the same set
                      at most once per TG_SAME_HOURS hours (24); "fixed" and "started" only with
                      TG_OK_MESSAGES=1. Needs TG_BOT_TOKEN and TG_CHAT_ID; HOST_LABEL is the host name
      --confirm N     1 or 2 (default: 2): how many runs in a row a problem must last before the alert
      --state-dir DIR where to keep the state (default: \$STATE_DIR, /var/lib/dns-resolver-checker
                      or ~/.local/state/dns-resolver-checker)
      --test-telegram send a test message and exit
      --status [IP:]PORT  small status page in service mode, for example 127.0.0.1:1111 (only a port = 127.0.0.1):
                      /status.json, /status.txt, / (needs httpd from busybox)
      --healthcheck   for a container HEALTHCHECK: 0 = the last check is fresh and the status page answers

Variables: UI_LANG  SITES="a.com b.org"  DNS_SERVERS="Name|IP ..."  TIMEOUT  NO_COLOR  DNS_RESOLVER_TARGETS
           TG_BOT_TOKEN  TG_CHAT_ID  HOST_LABEL  TG_API_URL (your own Bot API address)  STATE_DIR  PARALLEL
           TV_URL  TV_TOKEN  TV_FALLBACK_AFTER (optional alert gateway telegram-visord, the bot is the fallback)
           STATUS_LISTEN  STATUS_DIR  TG_OK_MESSAGES  TG_MIN_GAP  TG_SAME_HOURS  START_DELAY  ALIGN

Exit codes (single run): 0 - no problems, 1 - blocking or problems found, 2 - could not start.
EOF
}

usage_ru() {
  cat <<EOF
dns-resolver-checker $VERSION - как именно блокирует ваш провайдер?

Использование: dns-resolver-checker [опции] [разделы...]

Разделы (по умолчанию все):
  dns       публичные резолверы, перехват DNS провайдером
  sites     блокировки сайтов: подмена DNS, DPI по SNI, блок по IP, зависание после ~16 КБ, MITM, HTTP 451
  targets   свои серверы из targets.conf: SSH (с баннером), TCP-порты, HTTPS

Опции:
  -l, --lang en|ru    язык вывода (по умолчанию en; то же самое: UI_LANG=ru)
  -c, --config FILE   файл со своими серверами (по умолчанию: \$DNS_RESOLVER_TARGETS, targets.conf рядом
                      со скриптом, /etc/dns-resolver-checker/targets.conf)
  -t, --timeout SEC   общий таймаут одного запроса (по умолчанию $TIMEOUT)
  -q, --quiet         без таблиц, только итог
  -p, --parallel N    сколько проверок одновременно (по умолчанию $PARALLEL, 1 = по очереди)
      --no-color      без цвета (то же самое: NO_COLOR=1; без терминала цвета нет)
  -h, --help          эта справка
  -V, --version       версия

Мониторинг:
  -i, --interval SEC  режим сервиса: повторять проверку каждые SEC секунд (3600 = раз в час, не меньше 60)
      --start-delay SEC  режим сервиса: первая проверка через SEC секунд после запуска (по умолчанию $START_DELAY,
                      чтобы сервисы успели подняться после перезагрузки; 0 = сразу)
      --align         режим сервиса: проверять по часам, в моменты, кратные интервалу от 00:00 UTC
                      (3600 = ровно в :00), чтобы несколько хостов проверяли одновременно (то же: ALIGN=1)
      --telegram      писать в Telegram о новых проблемах: не чаще раза в TG_MIN_GAP секунд (3600), тот же
                      набор не чаще раза в TG_SAME_HOURS часов (24); "исправилось" и "запущен" только
                      при TG_OK_MESSAGES=1. Нужны TG_BOT_TOKEN и TG_CHAT_ID; HOST_LABEL - имя хоста
      --confirm N     1 или 2 (по умолчанию 2): сколько прогонов подряд держится проблема до алерта
      --state-dir DIR где хранить состояние (по умолчанию \$STATE_DIR, /var/lib/dns-resolver-checker
                      или ~/.local/state/dns-resolver-checker)
      --test-telegram отправить тестовое сообщение и выйти
      --status [IP:]PORT  мини-статус в режиме сервиса, например 127.0.0.1:1111 (только порт = 127.0.0.1):
                      /status.json, /status.txt, / (нужен httpd из busybox)
      --healthcheck   для HEALTHCHECK контейнера: 0 = последняя проверка свежая и статус отвечает

Переменные: UI_LANG  SITES="a.com b.org"  DNS_SERVERS="Имя|IP ..."  TIMEOUT  NO_COLOR  DNS_RESOLVER_TARGETS
            TG_BOT_TOKEN  TG_CHAT_ID  HOST_LABEL  TG_API_URL (свой адрес Bot API)  STATE_DIR  PARALLEL
            TV_URL  TV_TOKEN  TV_FALLBACK_AFTER (необязательный шлюз алертов telegram-visord, бот - запасной путь)
            STATUS_LISTEN  STATUS_DIR  TG_OK_MESSAGES  TG_MIN_GAP  TG_SAME_HOURS  START_DELAY  ALIGN

Коды выхода (разовый запуск): 0 - проблем нет, 1 - найдены блокировки или проблемы, 2 - не удалось запустить.
EOF
}

# --- arguments · аргументы --------------------------------------------------------
need_value() { [ "$1" -ge 2 ] || die "$2 needs a value (see --help)" "после $2 нужно значение (см. --help)"; }
CONF="${DNS_RESOLVER_TARGETS:-}"
CONF_EXPLICIT=0; [ -n "$CONF" ] && CONF_EXPLICIT=1
SECTIONS=""
QUIET=0; INTERVAL=""; TELEGRAM=0; TEST_TG=0; CONFIRM=2; HEALTHCHECK=0; SHOW_HELP=0
STATE_DIR="${STATE_DIR:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)     SHOW_HELP=1 ;;
    -V|--version)  say "dns-resolver-checker $VERSION"; exit 0 ;;
    -l|--lang)     need_value $# "$1"; UI_LANG=$2; shift ;;
    -c|--config)   need_value $# "$1"; CONF=$2; CONF_EXPLICIT=1; shift ;;
    -t|--timeout)  need_value $# "$1"; TIMEOUT=$2; shift ;;
    -q|--quiet)    QUIET=1 ;;
    -p|--parallel) need_value $# "$1"; PARALLEL=$2; shift ;;
    --status)      need_value $# "$1"; STATUS_LISTEN=$2; shift ;;
    --healthcheck) HEALTHCHECK=1 ;;
    -i|--interval) need_value $# "$1"; INTERVAL=$2; shift ;;
    --start-delay) need_value $# "$1"; START_DELAY=$2; shift ;;
    --align)       ALIGN=1 ;;
    --telegram)    TELEGRAM=1 ;;
    --confirm)     need_value $# "$1"; CONFIRM=$2; shift ;;
    --state-dir)   need_value $# "$1"; STATE_DIR=$2; shift ;;
    --test-telegram) TEST_TG=1 ;;
    --no-color)    NO_COLOR=1 ;;
    dns|sites|targets) SECTIONS="$SECTIONS $1" ;;
    *)             die "unknown argument: $1 (see --help)" "неизвестный аргумент: $1 (см. --help)" ;;
  esac
  shift
done
case "$UI_LANG" in en|ru) ;; *) UI_LANG=en; die "--lang / UI_LANG: en or ru" ;; esac
if [ "$SHOW_HELP" = 1 ]; then "usage_$UI_LANG"; exit 0; fi

# EN: --healthcheck checks nothing on the network, it only reads the file written by the running service:
#     "fresh_until=EPOCH listen=IP:PORT" - the last check is at most 2 intervals old, the status page (if on) answers
# RU: --healthcheck ничего не проверяет в сети, только читает файл, который пишет работающий сервис:
#     "fresh_until=EPOCH listen=IP:PORT" - последняя проверка не старше 2 интервалов, страница статуса (если включена) отвечает
if [ "$HEALTHCHECK" = 1 ]; then
  h=$(cat "$STATUS_DIR/health" 2>/dev/null) || { say "unhealthy: no $STATUS_DIR/health (is the service running?)"; exit 1; }
  fu=""; li=""
  for kv in $h; do case "$kv" in fresh_until=*) fu=${kv#*=} ;; listen=*) li=${kv#*=} ;; esac; done
  now=$(date +%s)
  [ -n "$fu" ] && [ "$now" -le "$fu" ] || { say "unhealthy: the last check is too old"; exit 1; }
  if [ -n "$li" ]; then
    case "$li" in 0.0.0.0:*|:*) li="127.0.0.1:${li##*:}" ;; esac
    # EN: status.txt and not status.json: txt is there from the start, json only after the first check
    # RU: status.txt, а не status.json: txt есть с самого начала, а json только после первой проверки
    curl -fs -m 3 -o /dev/null "http://$li/status.txt" || { say "unhealthy: no answer from the status page on $li"; exit 1; }
  fi
  say "healthy"; exit 0
fi

case "$TIMEOUT" in ''|*[!0-9]*|0*) die "--timeout: whole seconds, more than 0" "--timeout: целое число секунд больше 0" ;; esac
case "$PARALLEL" in ''|*[!0-9]*|0*) die "--parallel: a whole number, more than 0" "--parallel: целое число больше 0" ;; esac
if [ -n "$INTERVAL" ]; then
  case "$INTERVAL" in *[!0-9]*|0*) die "--interval: whole seconds" "--interval: целое число секунд" ;; esac
  [ "$INTERVAL" -ge 60 ] || die "--interval: 60 seconds at least" "--interval: не меньше 60 секунд"
fi
case "$CONFIRM" in 1|2) ;; *) die "--confirm: 1 or 2" "--confirm: 1 или 2" ;; esac
case "$TG_OK_MESSAGES" in 0|1) ;; *) die "TG_OK_MESSAGES: 0 or 1" "TG_OK_MESSAGES: 0 или 1" ;; esac
case "$TG_MIN_GAP" in ''|*[!0-9]*|0?*) die "TG_MIN_GAP: whole seconds" "TG_MIN_GAP: целое число секунд" ;; esac
case "$TG_SAME_HOURS" in ''|*[!0-9]*|0?*) die "TG_SAME_HOURS: whole hours" "TG_SAME_HOURS: целое число часов" ;; esac
case "$START_DELAY" in ''|*[!0-9]*|0?*) die "--start-delay: whole seconds" "--start-delay: целое число секунд" ;; esac
case "$ALIGN" in 0|1) ;; *) die "ALIGN: 0 or 1" "ALIGN: 0 или 1" ;; esac
[ "$ALIGN" = 1 ] && [ -z "$INTERVAL" ] && die "--align works only together with --interval" "--align работает только вместе с --interval"
if [ -n "$STATUS_LISTEN" ]; then
  # EN: only a port = not open to the outside
  # RU: только порт = наружу не открыто
  case "$STATUS_LISTEN" in *:*) ;; *) STATUS_LISTEN="127.0.0.1:$STATUS_LISTEN" ;; esac
  case "${STATUS_LISTEN##*:}" in ''|*[!0-9]*) die "--status: [IP:]PORT" ;; esac
fi
if [ "$TELEGRAM" = 1 ] || [ "$TEST_TG" = 1 ]; then
  case "$TV_FALLBACK_AFTER" in ''|*[!0-9]*) die "TV_FALLBACK_AFTER: whole seconds" "TV_FALLBACK_AFTER: целое число секунд" ;; esac
  { [ -n "${TG_BOT_TOKEN:-}" ] && [ -n "${TG_CHAT_ID:-}" ]; } || { [ -n "$TV_URL" ] && [ -n "$TV_TOKEN" ]; } \
    || die "Telegram needs TG_BOT_TOKEN and TG_CHAT_ID (or the gateway: TV_URL and TV_TOKEN)" "для Telegram нужны TG_BOT_TOKEN и TG_CHAT_ID (или шлюз: TV_URL и TV_TOKEN)"
fi
if [ "$TELEGRAM" = 1 ] && [ -z "$STATE_DIR" ]; then
  if [ -w /var/lib ] || [ -w /var/lib/dns-resolver-checker ]; then STATE_DIR=/var/lib/dns-resolver-checker
  else STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/dns-resolver-checker"; fi
fi
[ -n "$SECTIONS" ] || SECTIONS="dns sites targets"

PKG_HINT="OpenWrt: opkg install curl drill | Alpine: apk add curl drill | Rocky/Alma/Fedora: dnf install curl ldns-utils | Debian/Ubuntu: apt install curl ldnsutils"
command -v curl >/dev/null 2>&1 || die "curl not found. $PKG_HINT" "нет curl. $PKG_HINT"
# EN: DNS client: drill (ldns, small) or dig (bind). drill has no timeout of its own, so it runs under timeout.
# RU: Клиент DNS: drill (ldns, маленький) или dig (bind). У drill нет своего таймаута, поэтому он запускается через timeout.
if command -v drill >/dev/null 2>&1; then DNSC=drill
elif command -v dig >/dev/null 2>&1; then DNSC=dig
else die "drill or dig not found. $PKG_HINT" "нет drill или dig. $PKG_HINT"; fi
TO3=""; command -v timeout >/dev/null 2>&1 && TO3="timeout 3"
HTTPD=""
if [ -n "$STATUS_LISTEN" ]; then
  if command -v busybox-extras >/dev/null 2>&1 && busybox-extras --list 2>/dev/null | grep -qx httpd; then HTTPD="busybox-extras httpd"
  elif command -v busybox >/dev/null 2>&1 && busybox --list 2>/dev/null | grep -qx httpd; then HTTPD="busybox httpd"
  else warn_log "no httpd from busybox (Alpine: apk add busybox-extras), the status page is off" \
                "нет httpd из busybox (Alpine: apk add busybox-extras), статус по HTTP выключен"; fi
fi

# --- your servers · ваши серверы --------------------------------------------------
if [ -z "$CONF" ]; then
  for f in "$(dirname "$0")/targets.conf" /etc/dns-resolver-checker/targets.conf; do
    [ -r "$f" ] && { CONF=$f; break; }
  done
elif [ ! -r "$CONF" ]; then
  [ "$CONF_EXPLICIT" = 1 ] && die "can't read the file with your servers: $CONF" "не читается файл со своими серверами: $CONF"
fi
TARGETS=""
if [ -n "$CONF" ] && [ -r "$CONF" ]; then
  # EN: "name|check|host|parameter" for every line; a mistake stops the script, otherwise that server is not watched
  # RU: "имя|проверка|хост|параметр" для каждой строки; ошибка останавливает скрипт, иначе этот сервер остался бы без проверки
  TARGETS=$(tr -d '\r' < "$CONF" | sed 's/#.*//' | awk '
    function bad() { printf "ERROR:%d", NR; exit }
    NF == 0 { next }
    {
      p = (NF >= 4) ? $4 : "-"
      if (NF < 3 || NF > 4 || $0 ~ /\|/ || $2 !~ /^(ssh|tcp|https)$/) bad()
      if ($2 == "ssh" && p == "-") p = 22
      if ($2 != "https" && (p !~ /^[1-9][0-9]*$/ || p + 0 > 65535)) bad()
      printf "%s|%s|%s|%s ", $1, $2, $3, p
    }')
  case "$TARGETS" in *ERROR:*) die "$CONF, line ${TARGETS##*ERROR:}: expected NAME ssh|tcp|https HOST [PORT or IP]" \
                                   "$CONF, строка ${TARGETS##*ERROR:}: ожидается ИМЯ ssh|tcp|https ХОСТ [ПОРТ или IP]" ;; esac
fi

# --- colors · цвета ---------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RED=$(printf '\033[31m'); C_GREEN=$(printf '\033[32m'); C_BLUE=$(printf '\033[36m')
  C_ORANGE=$(printf '\033[33m'); C_RESET=$(printf '\033[0m')
else
  C_RED=""; C_GREEN=""; C_BLUE=""; C_ORANGE=""; C_RESET=""
fi
# EN: every function takes EN [RU]
# RU: каждая функция принимает EN [RU]
ok()    { pick "$@"; printf '%s%s%s' "$C_GREEN" "$T" "$C_RESET"; }
bad()   { pick "$@"; printf '%s%s%s' "$C_RED" "$T" "$C_RESET"; }
warn()  { pick "$@"; printf '%s%s%s' "$C_ORANGE" "$T" "$C_RESET"; }
title() { pick "$@"; printf '\n%s--- %s ---%s\n' "$C_BLUE" "$T" "$C_RESET"; }

umask 077
TMPROOT=$(mktemp -d 2>/dev/null) || { TMPROOT="/tmp/dns-resolver-checker.$$"; mkdir "$TMPROOT" || die "can't create a temporary folder" "не создать временный каталог"; }
TMPD="$TMPROOT/run"; mkdir "$TMPD"
HTTPD_PID=""
trap 'rm -rf "$TMPROOT"; [ -n "$HTTPD_PID" ] && kill "$HTTPD_PID" 2>/dev/null' EXIT
trap 'exit 130' INT TERM
# EN: problem categories for the summary; for your own servers the reason is in the table, only the name is counted
# RU: категории проблем для сводки; для своих серверов причина видна в таблице, считается только имя
NO_NOTE=0
note() { [ "$NO_NOTE" = 1 ] || say "$2" >> "$TMPD/$1"; }

# --- table · таблица -------------------------------------------------------------
# EN: columns are separated by 2+ spaces (no double spaces inside a value)
#   Width is in characters: busybox awk counts length() in bytes, so there we skip UTF-8 continuation
#   bytes (0x80-0xBF). gawk and mawk in a UTF-8 locale count characters on their own.
# RU: столбцы разделены двумя и более пробелами (внутри значения двойных пробелов нет)
#   Ширина в символах: busybox awk считает length() в байтах, поэтому там пропускаем байты продолжения
#   UTF-8 (0x80-0xBF). gawk и mawk в локали UTF-8 сами считают символы.
column_t() {
  awk -F'  +' '
  # EN: one Cyrillic letter: 2 = awk counts bytes
  # RU: одна русская буква: 2 = awk считает байты
  BEGIN { BYTES = (length("\320\266") == 2) }
  function w(s,   n, i, c, L) {
    gsub(/\033\[[0-9;]*m/, "", s)
    if (!BYTES) return length(s)
    n = 0; L = length(s)
    for (i = 1; i <= L; i++) { c = substr(s, i, 1); if (c < "\200" || c > "\277") n++ }
    return n
  }
  {
    for (i = 1; i <= NF; i++) if (w($i) > max[i]) max[i] = w($i)
    row[NR] = $0
  }
  END {
    for (r = 1; r <= NR; r++) {
      n = split(row[r], cols, /  +/)
      for (c = 1; c <= n; c++) {
        printf "%s", cols[c]
        if (c < n) for (p = 0; p < max[c] - w(cols[c]) + 3; p++) printf " "
      }
      printf "\n"
    }
  }'
}

# --- helpers · вспомогательное ----------------------------------------------------
gt0()   { awk -v v="${1:-0}" 'BEGIN { exit !(v + 0 > 0) }'; }
first() { set -- $1; say "${1:-}"; }
kb()    { awk -v b="${1:-0}" -v u="$(t KB КБ)" 'BEGIN { printf "%.0f %s", b / 1024, u }'; }
# EN: "fake IP" of a local proxy
# RU: «фиктивный IP» локального прокси
is_fakeip() { case "$1" in 198.18.*|198.19.*) return 0 ;; esac; return 1; }
is_bogon() {   # addresses where providers keep their stub pages · адреса, где провайдеры держат страницы-заглушки
  case "$1" in
    0.*|10.*|127.*|169.254.*|192.168.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
  esac
  return 1
}

# EN: dnsq SERVER(empty = system) NAME TYPE [CLASS] -> full answer of drill / dig. The formats match: answer lines are
#   "name TTL class type data", then ";; Query time: N msec"; the status is "rcode:" in drill and "status:" in dig.
#   UDP packets do get lost, so a query without an answer is repeated once.
# RU: dnsq СЕРВЕР(пусто = системный) ИМЯ ТИП [КЛАСС] -> полный ответ drill / dig. Форматы совпадают: строки ответа
#   "name TTL class type data", затем ";; Query time: N msec"; статус в drill - "rcode:", в dig - "status:".
#   Пакеты UDP иногда теряются, поэтому запрос без ответа повторяется один раз.
DNS_TRIES=2
dnsq_once() {
  if [ "$DNSC" = drill ]; then $TO3 drill ${1:+"@$1"} "$2" "$3" ${4:-} 2>/dev/null
  else dig ${1:+"@$1"} +time=2 +tries=1 "$2" "$3" ${4:-} 2>/dev/null; fi
}
dnsq() {
  dtry=0
  while [ "$dtry" -lt "$DNS_TRIES" ]; do
    dout=$(dnsq_once "$@"); dtry=$((dtry + 1))
    case "$dout" in *"status: "*|*"rcode: "*) break ;; esac
  done
  say "$dout"
}

# EN: dns_query SERVER(empty = system) NAME TYPE [CLASS] -> "STATUS MS ANSWER1,ANSWER2"; only harmless characters
# RU: dns_query СЕРВЕР(пусто = системный) ИМЯ ТИП [КЛАСС] -> "СТАТУС МС ОТВЕТ1,ОТВЕТ2"; только безопасные символы
dns_query() {
  dnsq "$@" | awk -v t="$3" '
    /(status|rcode): / { if (st == "") { st = $0; sub(/.*(status|rcode): /, "", st); sub(/,.*/, "", st) } }
    /^;; Query time: / { qt = $4 }
    !/^;/ && NF >= 5 && $4 == t { gsub(/[^A-Za-z0-9.:_-]/, "", $5); if ($5 != "") a = a (a ? "," : "") substr($5, 1, 60) }
    END { gsub(/[^A-Z]/, "", st); gsub(/[^0-9]/, "", qt)
          printf "%s %s %s\n", (st ? st : "TIMEOUT"), (qt != "" ? qt : "-"), (a ? a : "-") }'
}

# EN: egress SERVER(empty = system) -> the address this resolver uses to talk to the internet
# RU: egress СЕРВЕР(пусто = системный) -> адрес, с которого этот резолвер выходит в интернет
egress() {
  set -- $(dns_query "$1" o-o.myaddr.l.google.com TXT)
  printf '%s\n' "$3" | tr ',' '\n' | grep -E '^[0-9a-fA-F]+[.:][0-9a-fA-F.:]+$' | head -n1
}

# EN: identity PROVIDER IP EGRESS -> ok:<what> | bad:<why> | unknown (no answer is not a proof) | na
# RU: identity ПРОВАЙДЕР IP EGRESS -> ok:<что> | bad:<почему> | unknown (нет ответа - ещё не доказательство) | na
identity() {
  case "$1" in
    Cloudflare|Quad9)
      # EN: Cloudflare gives its data center, "FRA" or "fra06"; Quad9 gives "res123.ams" or "res100.ams1.rrdns.pch.net"
      # RU: Cloudflare отдаёт свой дата-центр, "FRA" или "fra06"; Quad9 отдаёт "res123.ams" или "res100.ams1.rrdns.pch.net"
      case "$1" in Cloudflare) re='^[A-Za-z]{3}[0-9]*$' ;; *) re='^res[0-9]+\.|pch\.net|quad9' ;; esac
      set -- $(dns_query "$2" id.server TXT CH)
      case "$1" in TIMEOUT|SERVFAIL) say unknown; return ;; esac
      id=${3%%,*}
      if printf '%s' "$id" | grep -Eq "$re"; then say "ok:$id"; else say "bad:id.server=$id"; fi ;;
    Google)
      case "$3" in
        # EN: networks of Google Public DNS, see https://www.gstatic.com/ipranges/publicdns.json
        # RU: сети Google Public DNS, см. https://www.gstatic.com/ipranges/publicdns.json
        172.253.*|74.125.*|172.217.*|173.194.*|108.177.*|142.250.*|209.85.*|192.178.*|192.179.*|74.114.*|\
        34.64.*|34.101.*|34.116.*|34.153.*|\
        2404:6800:*|2001:4860:*|2607:f8b0:*|2a00:1450:*|2800:3f0:*|2c0f:fb50:*|2404:f340:*|2600:1900:*) say "ok:$(t "Google network" "сеть Google")" ;;
        "") say unknown ;;
        *)  say "bad:$(t "egress is not Google" "egress не Google")" ;;
      esac ;;
    *) say na ;;
  esac
}

st_col() {
  case "$1" in
    NOERROR) ok "NOERROR" ;;
    TIMEOUT) bad "no answer" "нет ответа" ;;
    *)       warn "$1" ;;
  esac
}

# EN: DNS-over-HTTPS (the provider can't see it). All names go in ONE curl call over one TLS connection.
#   doh_batch NAMES... -> files $TMPD/doh.NAME (IPv4 separated by spaces); no file = DoH gave no answer for this name.
#   1.1.1.1 first, then 8.8.8.8 for the names without an answer.
# RU: DNS-over-HTTPS (провайдер его не видит). Все имена идут ОДНИМ вызовом curl по одному соединению TLS.
#   doh_batch ИМЕНА... -> файлы $TMPD/doh.ИМЯ (IPv4 через пробел); нет файла = DoH не дал ответа для этого имени.
#   Сначала 1.1.1.1, потом 8.8.8.8 для имён без ответа.
# EN: output of curl with -w '\n@@%{url}\n' -> files doh.NAME (only for answers with "Status")
# RU: вывод curl с -w '\n@@%{url}\n' -> файлы doh.ИМЯ (только для ответов со "Status")
doh_parse() {
  awk -v d="$TMPD" '
    /^@@/ { u = $0; sub(/.*name=/, "", u); sub(/&.*/, "", u)
            if (seen && u ~ /^[A-Za-z0-9._-]+$/) { f = d "/doh." u; printf "%s", ips > f; close(f) }
            ips = ""; seen = 0; next }
    { s = $0; gsub(/ /, "", s); if (s ~ /"Status"/) seen = 1
      while (match(s, /"type":1,"TTL":[0-9]+,"data":"[0-9.]+"/)) {
        m = substr(s, RSTART, RLENGTH); sub(/.*"data":"/, "", m); sub(/"$/, "", m)
        ips = ips m " "; s = substr(s, RSTART + RLENGTH) } }'
}
doh_get() {   # arguments: URL_PREFIX NAMES... · аргументы: НАЧАЛО_URL ИМЕНА...
  pre=$1; shift
  for n in "$@"; do printf 'url = "%s?name=%s&type=A"\n' "$pre" "$n"; done |
    curl -s -K - --connect-timeout "$CT" -m 25 -H 'accept: application/dns-json' -w '\n@@%{url_effective}\n' 2>/dev/null | doh_parse
}
doh_batch() {
  for srv in https://1.1.1.1/dns-query https://8.8.8.8/resolve; do
    miss=""; for n in "$@"; do [ -f "$TMPD/doh.$n" ] || miss="$miss $n"; done
    [ -n "$miss" ] || return 0
    # EN: one name first: don't wait for every name if DoH is blocked
    # RU: сначала одно имя: чтобы не ждать каждое, если DoH заблокирован
    rm -f "$TMPD/doh.example.com"; doh_get "$srv" example.com
    [ -f "$TMPD/doh.example.com" ] && doh_get "$srv" $miss
  done
}
doh_a() { cat "$TMPD/doh.$1" 2>/dev/null; }
# EN: system DNS -> "STATUS IP IP ..." (IPv4)
# RU: системный DNS -> "СТАТУС IP IP ..." (IPv4)
sys_a() {
  set -- $(dns_query "" "$1" A)
  printf '%s ' "$1"; printf '%s\n' "$3" | tr ',' '\n' | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | tr '\n' ' '
}

# --- in parallel · параллельно ---------------------------------------------------
# EN: par_run FUNCTION ITEMS...
#   At most $PARALLEL at a time, the output keeps the original order. We wait only for our OWN pids
#   (in service mode httpd runs in the background, and "wait" without arguments would wait for it too).
# RU: par_run ФУНКЦИЯ ЭЛЕМЕНТЫ...
#   Не больше $PARALLEL одновременно, порядок вывода исходный. Ждём только СВОИ pid
#   (в режиме сервиса httpd работает в фоне, и "wait" без аргументов ждал бы и его).
par_run() {
  pf=$1; shift; pi=0; pids=""; pn=0
  for it in "$@"; do
    pi=$((pi + 1))
    "$pf" "$it" > "$TMPD/par.$pi" 2>/dev/null &
    pids="$pids $!"; pn=$((pn + 1))
    if [ "$pn" -ge "$PARALLEL" ]; then wait $pids; pids=""; pn=0; fi
  done
  [ -n "$pids" ] && wait $pids
  pj=1
  while [ "$pj" -le "$pi" ]; do cat "$TMPD/par.$pj"; rm -f "$TMPD/par.$pj"; pj=$((pj + 1)); done
}

# EN: probe HOST[:port][/path] IP(empty or "-" = normal DNS) [-k] -> "EXIT HTTP_CODE T_TCP T_TLS BYTES"
#   Only the first $MAX_BYTES of a page are read: head closes the pipe, and curl stops with code 23.
# RU: probe ХОСТ[:порт][/путь] IP(пусто или "-" = обычный DNS) [-k] -> "КОД_ВЫХОДА КОД_HTTP T_TCP T_TLS БАЙТЫ"
#   Читаются только первые $MAX_BYTES страницы: head закрывает канал, и curl останавливается с кодом 23.
probe() {
  hp=$1; h=${hp%%/*}; pth=${hp#"$h"}; [ -z "$pth" ] && pth=/
  prt=443; case "$h" in *:*) prt=${h##*:}; h=${h%%:*} ;; esac
  via=""; if [ -n "$2" ] && [ "$2" != "-" ]; then via="--resolve $h:$prt:$2"; fi
  set -- $( { {
      curl -s -o /proc/self/fd/3 ${3:-} $via --connect-timeout "$CT" -m "$TIMEOUT" -A "$UA" \
        -w '%{http_code} %{time_connect} %{time_appconnect} %{size_download}' "https://$h:$prt$pth" 3>&1 >&4 2>/dev/null
      printf ' %s' "$?" >&4
    } | head -c "$MAX_BYTES" >/dev/null; } 4>&1 )
  if [ $# -eq 5 ]; then rc=$5; else rc=99; set -- 000 0 0 0; fi
  [ "$rc" = 23 ] && [ "${4%%.*}" -ge 65536 ] && rc=0
  say "$rc $1 $2 $3 ${4%%.*}"
}

# EN: sni_check HOST IP: TLS to the same IP with the harmless name example.com
# RU: sni_check ХОСТ IP: TLS к тому же IP с безобидным именем example.com
sni_check() {
  if [ -z "$2" ] || [ "$2" = "-" ]; then bad "TLS is reset or frozen (curl $ec)" "сброс/зависание TLS (curl $ec)"; note dpi "$1"; return; fi
  set -- "$1" "$2" $(probe example.com "$2" -k)
  if gt0 "$6" || [ "$4" != "000" ]; then bad "DPI by SNI: this IP answers to another name" "DPI по SNI: с чужим именем этот IP отвечает"; note dpi "$1"
  else bad "TLS fails with any name: probably blocked by IP" "TLS не проходит ни с каким именем: вероятно блок по IP"; note ipblock "$1"; fi
}

# EN: net_verdict HOST[/path] IP -> verdict about network and TLS; exit code 0 = the site is available
# RU: net_verdict ХОСТ[/путь] IP -> вердикт о сети и TLS; код выхода 0 = сайт доступен
net_verdict() {
  set -- "$1" "$2" $(probe "$1" "$2")
  h=${1%%/*}; ip=$2; ec=$3; code=$4; tc=$5; ta=$6; sz=$7
  size=""; [ "$sz" -ge 1024 ] && size=", $(kb "$sz")"
  case "$ec" in
    0)
      case "$code" in
        2*|3*) ok "available ($code$size)" "доступен ($code$size)"; return 0 ;;
        451)   bad "blocked by law (HTTP 451)" "БЛОК по закону (HTTP 451)"; note legal "$h" ;;
        4*)    ok "available (answer $code$size)" "доступен (ответ $code$size)"; return 0 ;;
        *)     warn "the server answered $code" "сервер ответил $code"; note other "$h ($code)" ;;
      esac ;;
    6)  bad "name does not resolve" "не резолвится"; note other "$h" ;;
    7)  bad "TCP refused: blocked by IP or the port is closed" "TCP отказ: блок по IP или порт закрыт"; note ipblock "$h" ;;
    60) bad "WRONG certificate (MITM, a stub page or self-signed)" "ЧУЖОЙ сертификат (MITM, заглушка или самоподписанный)"; note mitm "$h" ;;
    16|28|35|52|55|56)
      if ! gt0 "$tc"; then bad "no TCP connection: blocked by IP or the host is down" "TCP не устанавливается: блок по IP или хост лежит"; note ipblock "$h"
      elif ! gt0 "$ta"; then sni_check "$h" "$ip"
      elif gt0 "$sz" && [ "$sz" -lt 65536 ]; then bad "FREEZE after $(kb "$sz") (looks like DPI)" "ЗАВИСАНИЕ после $(kb "$sz") (похоже на ТСПУ)"; note freeze "$h"
      elif gt0 "$sz"; then warn "slow: timeout after $(kb "$sz")" "медленно: таймаут после $(kb "$sz")"
      else bad "TLS is fine, but no answer (curl $ec)" "TLS прошёл, ответа нет (curl $ec)"; note other "$h"; fi ;;
    *)  warn "curl error $ec" "ошибка curl $ec"; note other "$h (curl $ec)" ;;
  esac
  return 1
}

# EN: dns_verdict SITE[/path] (uses $sys, $sysst and $doh) -> verdict about the provider's DNS
# RU: dns_verdict САЙТ[/путь] (использует $sys, $sysst и $doh) -> вердикт о DNS провайдера
dns_verdict() {
  n=${1%%/*}
  if [ ! -f "$TMPD/doh.$n" ]; then warn "nothing to compare with: no DoH" "сравнить не с чем: DoH недоступен"; return; fi
  if [ -z "$doh" ]; then warn "no such name in DoH" "в DoH нет такого имени"; return; fi
  if [ -z "$sys" ]; then
    case "$sysst" in
      TIMEOUT|SERVFAIL) bad "no answer from the provider's DNS ($sysst)" "DNS провайдера не ответил ($sysst)"; note other "$n (DNS $sysst)" ;;
      *) bad "SPOOFED: the provider gives no IP ($sysst)" "ПОДМЕНА: провайдер не отдаёт IP ($sysst)"; note dnsspoof "$n" ;;
    esac
    return
  fi
  for a in $sys; do
    if is_fakeip "$a"; then warn "fake IP $a from a local proxy, not checked" "фиктивный IP $a от локального прокси, не проверить"; return; fi
    if is_bogon "$a"; then bad "SPOOFED: stub address $a" "ПОДМЕНА: заглушка $a"; note dnsspoof "$n"; return; fi
  done
  for a in $sys; do
    for b in $doh; do [ "$a" = "$b" ] && { ok "ok" "ок"; return; }; done
  done
  s1=$(first "$sys")
  set -- $(probe "$1" "$s1")
  case "$1" in
    0)  ok "ok (another CDN address, valid certificate)" "ок (другой IP CDN, сертификат валиден)" ;;
    60) bad "SPOOFED: wrong certificate on $s1" "ПОДМЕНА: на $s1 чужой сертификат"; note dnsspoof "$n" ;;
    *)  warn "another IP $s1, could not check it" "другой IP $s1, проверить не удалось" ;;
  esac
}

# EN: TCP + banner: curl telnet:// if it is there, nc otherwise
# RU: TCP + баннер: curl telnet://, если он есть, иначе nc
HAVE_TELNET=0; curl -V 2>/dev/null | grep -q telnet && HAVE_TELNET=1
# EN: the small nc of some routers can't do it
# RU: маленький nc в некоторых роутерах этого не умеет
HAVE_NC=0; nc --help 2>&1 | grep -q -e '-z' && HAVE_NC=1
tcp_banner() {   # arguments: IP PORT -> "T_TCP|BANNER" · аргументы: IP ПОРТ -> "T_TCP|БАННЕР"
  if [ "$HAVE_TELNET" = 1 ]; then
    out=$(sleep 4 | curl -s --connect-timeout "$CT" -m 4 -w '\n@@%{time_connect}' "telnet://$1:$2" 2>/dev/null)
    tcv=$(printf '%s\n' "$out" | sed -n 's/^@@//p' | tail -n1)
    # EN: printable ASCII only (busybox tr does not know [:print:], so sed with a range)
    # RU: только печатные символы ASCII (tr из busybox не знает [:print:], поэтому sed с диапазоном)
    bn=$(printf '%s\n' "$out" | grep -v '^@@' | head -n1 | LC_ALL=C sed 's/[^ -~]//g' | cut -c1-40)
  elif [ "$HAVE_NC" = 1 ]; then
    bn=$(sleep 4 | nc -w 4 "$1" "$2" 2>/dev/null | head -n1 | LC_ALL=C sed 's/[^ -~]//g' | cut -c1-40)
    if [ -n "$bn" ] || nc -z -w 3 "$1" "$2" >/dev/null 2>&1; then tcv=1; else tcv=0; fi
  else
    tcv=0; bn=""
  fi
  say "${tcv:-0}|$bn"
}
# EN: arguments: IP PORT -> exit code 0 if the port accepts a connection
# RU: аргументы: IP ПОРТ -> код выхода 0, если порт принимает соединение
tcp_open() {
  if [ "$HAVE_TELNET" = 1 ]; then
    tcv=$(curl -s -o /dev/null --connect-timeout "$CT" -m 3 -w '%{time_connect}' "telnet://$1:$2" </dev/null 2>/dev/null)
    gt0 "$tcv"
  else
    nc -z -w 3 "$1" "$2" >/dev/null 2>&1
  fi
}

# =================================================================================
# EN: one row of the resolver table (runs in parallel, only appends to shared files)
# RU: одна строка таблицы резолверов (работает параллельно, в общие файлы только дописывает)
dns_row() {
  name=${1%%|*}; ip=${1#*|}
  set -- $(dns_query "$ip" example.com A)
  st=$1; qt=$2; eg=""; idv="na"
  if [ "$st" != "TIMEOUT" ]; then eg=$(egress "$ip"); idv=$(identity "$name" "$ip" "$eg"); fi
  [ -n "$eg" ] && say "$name $eg" >> "$TMPD/egress"
  case "$idv" in
    ok:*)  say "$name" >> "$TMPD/real"; idc=$(ok "yes, ${idv#ok:}" "да, ${idv#ok:}") ;;
    bad:*) idc=$(bad "NO: ${idv#bad:}" "НЕТ: ${idv#bad:}"); note intercept "$(t "$name $ip is not real (${idv#bad:})" "$name $ip не настоящий (${idv#bad:})")" ;;
    unknown) idc=$(warn "could not check" "проверить не удалось") ;;
    *)     idc="-" ;;
  esac
  [ "$st" = TIMEOUT ] || say "$name" >> "$TMPD/answered"
  say "$name  $ip  $(st_col "$st")  $qt  ${eg:--}  $idc"
}

section_dns() {
  title "DNS: resolvers (UDP 53, query example.com)" "DNS: резолверы (UDP 53, запрос example.com)"
  sysns=$(awk '/^nameserver/ { print $2; exit }' /etc/resolv.conf 2>/dev/null)
  : > "$TMPD/egress"
  # EN: the query to the "empty" address runs in the background while the resolvers are checked (saves 3 s)
  # RU: запрос к «пустому» адресу идёт в фоне, пока проверяются резолверы (экономит 3 с)
  ( DNS_TRIES=1; b=$(dns_query "$BOGUS_DNS" example.com A); say "${b%% *}" > "$TMPD/bogus" ) &
  bogus_pid=$!
  {
    t "Resolver  IP  Answer  ms  Egress (address it uses)  Real" "Резолвер  IP  Ответ  мс  Egress (с какого адреса ходит)  Подлинность"; echo
    set -- $(dns_query "" example.com A)
    eg0=$(egress "")
    say "$(t System Системный)  ${sysns:--}  $(st_col "$1")  $2  ${eg0:--}  -"
    par_run dns_row $DNS_SERVERS
  } | column_t

  title "DNS interception by the provider" "Перехват DNS провайдером"
  wait "$bogus_pid" 2>/dev/null
  bst=$(cat "$TMPD/bogus" 2>/dev/null); bst=${bst:-TIMEOUT}
  if [ "$bst" != "TIMEOUT" ]; then
    say "  $(bad YES ДА): $(t "$BOGUS_DNS answered ($bst), but there is no DNS there. All UDP 53 goes to somebody else's DNS" "ответил $BOGUS_DNS ($bst), а DNS там нет. Весь UDP 53 заворачивается на чужой DNS")"
    note intercept "$(t "answer from $BOGUS_DNS (no DNS there)" "ответ с $BOGUS_DNS (там DNS нет)")"
  else
    say "  $(ok no нет): $(t "$BOGUS_DNS is silent, UDP 53 is not redirected" "$BOGUS_DNS молчит, UDP 53 не заворачивается")"
  fi
  dup=$(awk '{ k = $2 SUBSEP $1; if (!(k in s)) { s[k] = 1; n[$2]++; w[$2] = w[$2] " " $1 } } END { for (e in n) if (n[e] >= 2) print e " <-" w[e] }' "$TMPD/egress")
  if [ -n "$dup" ]; then
    say "  $(bad YES ДА): $(t "different DNS providers use ONE address:" "разные провайдеры DNS выходят в интернет с ОДНОГО адреса:")"
    printf '%s\n' "$dup" | sed 's/^/    /'
    note intercept "$(t "different resolvers share one egress address" "общий egress у разных резолверов")"
  elif [ "$(cut -d' ' -f1 "$TMPD/egress" | sort -u | wc -l)" -ge 2 ]; then
    say "  $(ok no нет): $(t "every DNS provider has its own egress address" "у каждого провайдера DNS свой egress-адрес")"
  fi
  if [ ! -s "$TMPD/answered" ]; then
    say "  $(bad "No public resolver answered: UDP 53 is blocked, or there is no internet" "Не ответил ни один публичный резолвер: UDP 53 закрыт или нет интернета")"
    note nodns "$(t "none of the public resolvers answers" "не отвечает ни один публичный резолвер")"
  elif [ ! -s "$TMPD/intercept" ] && [ -s "$TMPD/real" ]; then
    say "  $(ok "Confirmed as real:" "Подлинность подтверждена:") $(sort -u "$TMPD/real" | tr '\n' ' ')"
  fi
}

site_row() {
  site=$1; n=${site%%/*}
  sys=$(sys_a "$n"); sysst=${sys%% *}; sys=${sys#* }; doh=$(doh_a "$n")
  dv=$(dns_verdict "$site")
  tip=$(first "$doh"); [ -z "$tip" ] && tip=$(first "$sys")
  if [ -z "$tip" ]; then nv=$(bad "no IP in any DNS" "нет IP ни в одном DNS"); note other "$(t "$n (no IP)" "$n (нет IP)")"; else nv=$(net_verdict "$site" "$tip"); fi
  say "$n  $dv  $nv"
}

section_sites() {
  title "Blocked sites (HTTPS)" "Блокировки сайтов (HTTPS)"
  alive=0
  for c in $CONTROL_SITES; do
    set -- $(probe "$c" "")
    [ "$1" = 0 ] && { alive=1; break; }
  done
  if [ "$alive" = 0 ]; then
    say "  $(bad "No HTTPS even to the control sites ($CONTROL_SITES)" "Нет HTTPS даже до контрольных сайтов ($CONTROL_SITES)"): $(t "no internet, or everything is blocked. Site checks are skipped" "интернета нет или режется всё. Проверка сайтов пропущена")"
    note other "$(t "no HTTPS to the control sites" "нет HTTPS до контрольных сайтов")"
    return
  fi
  set --; for c in $SITES; do set -- "$@" "${c%%/*}"; done
  doh_batch "$@"
  [ -n "$(doh_a example.com)" ] || say "  $(warn "DoH (1.1.1.1 and 8.8.8.8) is not available" "DoH (1.1.1.1 и 8.8.8.8) недоступен"): $(t "DNS spoofing can't be checked, the network is checked by the IP from the system DNS" "подмену DNS проверить нельзя, сеть проверяется по IP от системного DNS")"
  {
    t "Site  Provider's DNS  Network / TLS (by the IP from DoH)" "Сайт  DNS провайдера  Сеть / TLS (по IP из DoH)"; echo
    par_run site_row $SITES
  } | column_t
}

section_targets() {
  title "Your servers${CONF:+ ($CONF)}" "Свои серверы${CONF:+ ($CONF)}"
  if [ -z "$TARGETS" ]; then
    say "  $(t "no servers listed, skipped (example: targets.example.conf, option -c)" "список пуст, раздел пропущен (пример: targets.example.conf, опция -c)")"
    return
  fi
  {
    t "Server  Check  Address  Result" "Сервер  Проверка  Адрес  Результат"; echo
    par_run target_row $TARGETS
  } | column_t
}

target_row() {
  oldifs=$IFS; IFS='|'; set -- $1; IFS=$oldifs
  name=$1; kind=$2; host=$3; arg=$4
  NO_NOTE=0; cant=$(t "can't check: curl without telnet and no nc -z" "не проверить: curl без telnet и нет nc -z")
  case "$kind" in
    ssh)
      r=$(tcp_banner "$host" "$arg"); tcv=${r%%|*}; bn=${r#*|}
      if [ "$HAVE_TELNET$HAVE_NC" = 00 ]; then v=$(warn "$cant")
      elif ! gt0 "$tcv"; then v=$(bad "no TCP (closed, filtered or the host is down)" "нет TCP (закрыт / фильтр / хост лежит)"); note targets "$name"
      elif [ "${bn#SSH-}" != "$bn" ]; then v=$(ok "SSH answers: $bn" "SSH отвечает: $bn")
      else v=$(bad "TCP is accepted, but no SSH banner (something in between?)" "TCP принят, SSH-баннера нет (промежуточный узел?)"); note targets "$name"; fi
      addr="$host:$arg" ;;
    tcp)
      if [ "$HAVE_TELNET$HAVE_NC" = 00 ]; then v=$(warn "$cant")
      elif tcp_open "$host" "$arg"; then v=$(ok "port is open" "порт открыт"); else v=$(bad "port is not available" "порт недоступен"); note targets "$name"; fi
      addr="$host:$arg" ;;
    https)
      v=$(NO_NOTE=1; net_verdict "$host" "$arg") || note targets "$name"
      if [ "$arg" != "-" ]; then addr="https://${host%%/*} -> $arg"; else addr="https://${host%%/*}"; fi ;;
  esac
  say "$name  $kind  $addr  $v"
}

summary() {
  title "SUMMARY" "ИТОГ"
  FOUND=0
  line() {   # arguments: CATEGORY EN RU · аргументы: КАТЕГОРИЯ EN RU
    if [ -s "$TMPD/$1" ]; then
      printf '  %s %s\n' "$(bad "$2:" "$3:")" "$(sort -u "$TMPD/$1" | tr '\n' ' ')"; FOUND=1
    fi
  }
  if [ -s "$TMPD/intercept" ]; then
    printf '  %s %s\n' "$(bad "DNS interception by the provider: YES." "Перехват DNS провайдером: ДА.")" "$(sort -u "$TMPD/intercept" | tr '\n' ';' | sed 's/;$//; s/;/; /g')"
    FOUND=1
  elif [ "${RAN_DNS:-0}" = 1 ] && [ ! -s "$TMPD/nodns" ]; then
    say "  $(ok "No DNS interception by the provider" "Перехвата DNS провайдером не видно")"
  fi
  line nodns    "Public DNS" "Публичные DNS"
  line dnsspoof "DNS spoofing (the provider gives false IPs)" "Подмена DNS (провайдер отдаёт ложные IP)"
  line dpi      "DPI by SNI (cut by site name)" "DPI по SNI (режут по имени сайта)"
  line ipblock  "Blocked by IP, or the host is down" "Блок по IP / хост недоступен"
  line freeze   "Transfer freezes after ~16 KB" "Зависание передачи после ~16 КБ (ТСПУ)"
  line mitm     "Wrong certificate (MITM)" "Чужой сертификат (MITM)"
  line legal    "Blocked by law (HTTP 451)" "Блок по закону (HTTP 451)"
  line other    "Other" "Прочее"
  line targets  "Your servers with problems" "Свои серверы с проблемами"
  [ "$FOUND" = 0 ] && say "  $(ok "No problems found" "Проблем не найдено")"
}

# =================================================================================
# EN: Telegram: only new problems (see TG_* at the top). State in $STATE_DIR:
#     last     - problems of the previous run ("category|what")
#     alerted  - problems we already reported (waiting for "fixed")
#     since    - when each problem started; sent_at, sent_sig - the last message and the set of problems in it
#   --confirm 2: a new problem is reported after 2 runs in a row, and it is "fixed" after 2 runs without it.
#   If Telegram does not accept the message, "alerted" stays the same and the next run tries again.
# RU: Telegram: только новые проблемы (см. TG_* в начале). Состояние в $STATE_DIR:
#     last     - проблемы прошлого прогона ("категория|что")
#     alerted  - проблемы, о которых уже сообщили (ждём «исправилось»)
#     since    - когда началась каждая проблема; sent_at, sent_sig - последнее сообщение и набор проблем в нём
#   --confirm 2: о новой проблеме сообщаем после 2 прогонов подряд, «исправилось» - после 2 прогонов без неё.
#   Если Telegram не принял сообщение, "alerted" не меняется, и следующий прогон пробует снова.
HOST_LABEL="${HOST_LABEL:-$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null)}"

html() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }

cat_icon() {
  case "$1" in
    intercept) say "🕵️" ;; nodns) say "🔇" ;; dnsspoof) say "🎭" ;; dpi) say "✂️" ;; ipblock) say "🚫" ;;
    freeze) say "🧊" ;; mitm) say "🔓" ;; legal) say "⚖️" ;; targets) say "📍" ;; *) say "❔" ;;
  esac
}
# EN: severity: 3 - your servers are down, TLS is replaced, DNS is intercepted; 2 - blocking; 1 - the rest
# RU: важность: 3 - ваши серверы недоступны, подменён TLS, перехвачен DNS; 2 - блокировки; 1 - остальное
cat_sev() { case "$1" in targets|mitm|intercept) echo 3 ;; nodns|dnsspoof|dpi|ipblock|freeze) echo 2 ;; *) echo 1 ;; esac; }
sev_word()  { case "$1" in 3) t HIGH ВЫСОКИЙ ;; 2) t MEDIUM СРЕДНИЙ ;; *) t LOW НИЗКИЙ ;; esac; }
sev_color() { case "$1" in 3) say "🔴" ;; 2) say "🟡" ;; *) say "🔵" ;; esac; }
max_sev() {   # arguments: FILE("category|what") -> 0..3 · аргументы: ФАЙЛ("категория|что") -> 0..3
  m=0
  # shellcheck disable=SC2013  # categories are single words · категории - это отдельные слова
  for c in $(cut -d'|' -f1 "$1" | sort -u); do s=$(cat_sev "$c"); [ "$s" -gt "$m" ] && m=$s; done; say "$m"
}
# EN: arguments: SECONDS -> "2 d 4 h" / "3 h 10 min" / "25 min"
# RU: аргументы: СЕКУНДЫ -> "2 д 4 ч" / "3 ч 10 мин" / "25 мин"
fmt_dur() {
  awk -v s="${1:-0}" -v D="$(t d д)" -v H="$(t h ч)" -v M="$(t min мин)" 'BEGIN {
    if (s < 60) s = 60; d = int(s / 86400); h = int(s % 86400 / 3600); m = int(s % 3600 / 60)
    if (d) { printf "%d %s", d, D; if (h) printf " %d %s", h, H }
    else if (h) { printf "%d %s", h, H; if (m) printf " %d %s", m, M }
    else printf "%d %s", m, M }'
}
# EN: arguments: NUMBER EN_ONE EN_MANY RU_1 RU_2 RU_5 -> "3 problems"
# RU: аргументы: ЧИСЛО EN_ONE EN_MANY RU_1 RU_2 RU_5 -> "3 проблемы"
plural() {
  if [ "$UI_LANG" != ru ]; then if [ "$1" = 1 ]; then printf '%s %s' "$1" "$2"; else printf '%s %s' "$1" "$3"; fi; return; fi
  awk -v n="$1" -v a="$4" -v b="$5" -v c="$6" 'BEGIN { m = n % 100; k = n % 10
    w = (m >= 11 && m <= 14) ? c : (k == 1 ? a : ((k >= 2 && k <= 4) ? b : c)); printf "%d %s", n, w }'
}
cat_short() {
  case "$1" in
    intercept) t "DNS interception" "Перехват DNS" ;; nodns) t "Public DNS" "Публичные DNS" ;; dnsspoof) t "DNS spoofing" "Подмена DNS" ;; dpi) t DPI ;;
    ipblock) t "IP block" "Блок IP" ;; freeze) t "16 KB freeze" "ТСПУ 16 КБ" ;; mitm) t MITM ;; legal) t "HTTP 451" ;;
    targets) t Servers Серверы ;; *) t Other Прочее ;;
  esac
}
# EN: "category|what" lines -> one line per category: "[PREFIX ]icon Category: a, b … +N[ — how long]" (6 values at most).
#   With a since file ("category|what<TAB>epoch") it adds how long the problem lasted.
# RU: строки "категория|что" -> одна строка на категорию: "[ПРЕФИКС ]значок Категория: a, b … +N[ — как долго]" (не больше 6 значений).
#   С файлом since ("категория|что<TAB>epoch") добавляется, сколько длилась проблема.
tg_lines() {   # arguments: FILE PREFIX [SINCE_FILE] · аргументы: ФАЙЛ ПРЕФИКС [ФАЙЛ_SINCE]
  awk -F'|' '{ if (!($1 in a)) k[++n] = $1; c[$1]++; if (c[$1] <= 6) a[$1] = a[$1] (a[$1] ? ", " : "") $2 }
    END { for (i = 1; i <= n; i++) print k[i] "|" (c[k[i]] > 6 ? c[k[i]] - 6 : 0) "|" a[k[i]] }' "$1" |
  while IFS='|' read -r c more items; do
    tail=""; [ "$more" -gt 0 ] && tail=" … +$more"
    dur=""
    if [ -n "${3:-}" ] && [ -s "$3" ]; then
      t0=$(awk -F'\t' -v c="$c" 'index($1, c "|") == 1 { if (m == "" || $2 < m) m = $2 } END { print m }' "$3")
      [ -n "$t0" ] && dur=" — $(fmt_dur $(( $(date +%s) - t0 )))"
    fi
    printf '%s%s %s: %s%s%s\n' "${2:+$2 }" "$(cat_icon "$c")" "$(cat_short "$c")" "$(html "$items")" "$tail" "$dur"
  done
}
# EN: "🖥 host · IP (country) · 18.11 00:29"
# RU: "🖥 хост · IP (страна) · 18.11 00:29"
tg_host() { printf '🖥 %s · %s%s · %s' "$(html "$HOST_LABEL")" "$(html "${pubip:-?}")" "${loc:+ ($(html "$loc"))}" "$(date '+%d.%m %H:%M')"; }
tg_head() { pick "$2" "$3"; printf '%s <b>DNS · %s</b>' "$1" "$T"; }   # arguments: COLOR EN RU · аргументы: ЦВЕТ EN RU

# EN: JSON string from text: quotes, backslashes, tabs and line breaks are escaped, other control characters dropped
# RU: строка JSON из текста: кавычки, обратные косые, табы и переводы строк экранируются, другие управляющие символы убираются
json_text() { printf '%s' "$1" | tr -d '\r\000-\010\013-\037' | sed 's/\\/\\\\/g; s/"/\\"/g' | awk 'NR > 1 { printf "\\n" } { gsub(/\t/, "\\t"); printf "%s", $0 }'; }

# EN: visor_send TEXT(HTML) LEVEL -> HTTP code of the gateway (000 = no answer). The key goes through stdin like the bot token.
# RU: visor_send ТЕКСТ(HTML) УРОВЕНЬ -> код HTTP шлюза (000 = нет ответа). Ключ идёт через stdin, как и токен бота.
visor_send() {
  printf '{"service":"dns-resolver-checker","level":"%s","silent":%s,"text":"%s"}' "$2" \
    "$([ "$2" = info ] && echo true || echo false)" "$(json_text "$1")" > "$TMPD/visor.json"
  printf 'url = "%s/v1/send"\nheader = "Authorization: Bearer %s"\n' "${TV_URL%/}" "$TV_TOKEN" |
    curl -s -K - --connect-timeout "$CT" -m 15 -o /dev/null -w '%{http_code}' \
      -H 'Content-Type: application/json' --data-binary "@$TMPD/visor.json" 2>/dev/null || true
}

# EN: tg_send TEXT(HTML) [LEVEL crit|warn|info] -> 0 if the gateway or Telegram accepted it.
#   With the gateway: down - 1 (the next run retries); down for longer than TV_FALLBACK_AFTER (mark in
#   STATE_DIR/visor_down) - straight to the bot with a note; key rejected (401/403) - straight to the bot;
#   400/413 - the gateway will never take it, the message is dropped.
# RU: tg_send ТЕКСТ(HTML) [УРОВЕНЬ crit|warn|info] -> 0, если сообщение принял шлюз или Telegram.
#   Со шлюзом: недоступен - 1 (следующий прогон повторит); недоступен дольше TV_FALLBACK_AFTER (отметка в
#   STATE_DIR/visor_down) - прямо ботом с пометкой; ключ отвергнут (401/403) - прямо ботом;
#   400/413 - шлюз никогда это не примет, сообщение отбрасывается.
tg_send() {
  if [ -n "$TV_URL" ] && [ -n "$TV_TOKEN" ]; then
    code=$(visor_send "$1" "${2:-warn}")
    vd="${STATE_DIR:-$TMPD}/visor_down"
    case "$code" in
      2??) rm -f "$vd"; return 0 ;;
      400|413) rm -f "$vd"; warn_log "the gateway rejected the message (HTTP $code), dropped" "шлюз отверг сообщение (HTTP $code), пропущено"; return 0 ;;
      401|403) warn_log "the gateway did not accept TV_TOKEN (HTTP $code), sending with the bot" "шлюз не принял ключ TV_TOKEN (HTTP $code), отправляю ботом" ;;
      *)
        [ -s "$vd" ] || date +%s > "$vd" 2>/dev/null
        waited=$(( $(date +%s) - $(cat "$vd" 2>/dev/null || date +%s) ))
        if [ "$waited" -lt "$TV_FALLBACK_AFTER" ] || [ -z "${TG_BOT_TOKEN:-}" ] || [ -z "${TG_CHAT_ID:-}" ]; then
          warn_log "the gateway is unreachable (HTTP ${code:-000}), the next run retries" "шлюз недоступен (HTTP ${code:-000}), повтор следующим прогоном"; return 1
        fi
        set -- "$1
<i>⚠️ $(t "bypassing the gateway: down for $((waited / 60)) min" "мимо шлюза: недоступен $((waited / 60)) мин")</i>" "${2:-warn}" ;;
    esac
    [ -n "${TG_BOT_TOKEN:-}" ] && [ -n "${TG_CHAT_ID:-}" ] || { warn_log "no bot for direct sending" "бота для прямой отправки нет"; return 1; }
  fi
  # EN: chat and text go through files, the token through stdin: nothing of it is in the process list
  # RU: чат и текст идут через файлы, токен через stdin: в списке процессов ничего из этого нет
  printf '%s' "$TG_CHAT_ID" > "$TMPD/tg.chat"; printf '%s' "$1" > "$TMPD/tg.text"
  r=$(printf 'url = "%s/bot%s/sendMessage"\n' "${TG_API_URL:-https://api.telegram.org}" "$TG_BOT_TOKEN" |
      curl -s -K - --connect-timeout "$CT" -m 15 \
        --data-urlencode "chat_id@$TMPD/tg.chat" --data-urlencode "text@$TMPD/tg.text" \
        -d parse_mode=HTML -d disable_web_page_preview=true 2>/dev/null)
  case "$r" in *'"ok":true'*) rm -f "${STATE_DIR:-$TMPD}/visor_down"; return 0 ;; esac
  r=$(printf '%s' "${r:-$(t "no answer (is api.telegram.org available? see TG_API_URL)" "нет ответа (api.telegram.org недоступен? см. TG_API_URL)")}" | cut -c1-200)
  warn_log "Telegram did not accept the message: $r" "Telegram не принял сообщение: $r"
  return 1
}

# EN: An empty pattern file is handled separately: "grep -f empty_file" matches ALL lines in busybox and none in GNU grep.
# RU: Пустой файл образцов обрабатывается отдельно: «grep -f пустой_файл» в busybox находит ВСЕ строки, а в GNU grep ни одной.
# EN: lines of $1 not in $2
# RU: строки из $1, которых нет в $2
minus()     { if [ -s "$2" ]; then grep -Fxv -f "$2" "$1" 2>/dev/null || true; else cat "$1"; fi; }
# EN: lines of $1 that are in $2
# RU: строки из $1, которые есть в $2
intersect() { if [ -s "$2" ]; then grep -Fx -f "$2" "$1" 2>/dev/null || true; fi; }

notify_changes() {
  mkdir -p "$STATE_DIR" 2>/dev/null && [ -w "$STATE_DIR" ] || { warn_log "can't write to $STATE_DIR, Telegram is skipped" "нет записи в $STATE_DIR, Telegram пропущен"; return; }
  cur="$TMPD/cur"; : > "$cur"
  for c in $CATS; do
    [ -s "$TMPD/$c" ] && sort -u "$TMPD/$c" | sed "s/^/$c|/" >> "$cur"
  done
  last="$STATE_DIR/last"; alerted="$STATE_DIR/alerted"
  first=0; [ -f "$last" ] || first=1
  [ -f "$last" ] || : > "$last"
  [ -f "$alerted" ] || : > "$alerted"

  if [ "$CONFIRM" = 1 ]; then
    minus "$cur" "$alerted" > "$TMPD/new"
    minus "$alerted" "$cur" > "$TMPD/fixed"
  else
    intersect "$cur" "$last" > "$TMPD/both"
    minus "$TMPD/both" "$alerted" > "$TMPD/new"
    cat "$cur" "$last" > "$TMPD/any"
    minus "$alerted" "$TMPD/any" > "$TMPD/fixed"
  fi
  { minus "$alerted" "$TMPD/fixed"; cat "$TMPD/new"; } | sort -u > "$TMPD/alerted.next"

  # EN: A new problem starts at the first run where it was seen (with --confirm 2 that is the previous run).
  # RU: Новая проблема начинается с первого прогона, где её увидели (с --confirm 2 это предыдущий прогон).
  since="$STATE_DIR/since"; [ -f "$since" ] || : > "$since"
  now=$(date +%s); t_new=$now
  [ "$CONFIRM" = 2 ] && [ -n "$INTERVAL" ] && t_new=$((now - INTERVAL))
  { awk -F'\t' 'NR == FNR { keep[$0] = 1; next } ($1 in keep)' "$TMPD/alerted.next" "$since"
    # EN: a problem that waited for its message already has a start time
    # RU: у проблемы, которая ждала сообщения, время начала уже есть
    while IFS= read -r l; do
      say "$l" > "$TMPD/one"
      awk -F'\t' -v n=0 'NR == FNR { l = $0; next } $1 == l { n = 1 } END { exit n }' "$TMPD/one" "$since" 2>/dev/null && printf '%s\t%s\n' "$l" "$t_new"
    done < "$TMPD/new"; } > "$TMPD/since.next"
  awk -F'\t' 'NR == FNR { f[$0] = 1; next } ($1 in f)' "$TMPD/fixed" "$since" > "$TMPD/since.fixed"

  ncur=$(wc -l < "$cur" | tr -d ' ')
  nprob=$(plural "$ncur" problem problems проблема проблемы проблем)
  # EN: kind: problem - there are new problems; ok - "fixed" or "monitoring started"
  # RU: kind: problem - есть новые проблемы; ok - «исправилось» или «мониторинг запущен»
  msg=""; kind=""
  if [ -s "$TMPD/new" ]; then
    kind=problem
    # EN: color and level come from the worst current problem
    # RU: цвет и уровень берутся от худшей текущей проблемы
    sev=$(max_sev "$cur")
    hold=""; [ "$CONFIRM" = 2 ] && hold=" · $(t "2 checks in a row" "2 проверки подряд")"
    if [ -s "$TMPD/fixed" ]; then
      msg="$(tg_head "$(sev_color "$sev")" "changes" "изменения")
$(tg_host)
$(tg_lines "$TMPD/new" "➕")
$(tg_lines "$TMPD/fixed" "➖" "$TMPD/since.fixed")
📊 $(sev_word "$sev") · $nprob"
    else
      msg="$(tg_head "$(sev_color "$sev")" "new problems" "новые проблемы")
$(tg_host)
$(tg_lines "$TMPD/new" "")
📊 $(sev_word "$sev") · $nprob$hold"
    fi
  elif [ -s "$TMPD/fixed" ]; then
    kind=ok
    if [ "$ncur" = 0 ]; then ev=$(tg_head 🟢 "all fixed" "всё исправилось"); st="📊 $(t "no problems" "проблем нет")"
    else ev=$(tg_head 🟢 "partly fixed" "частично исправилось"); st="📊 $(sev_word "$(max_sev "$cur")") · $(t "still there" "осталось"): $nprob"; fi
    msg="$ev
$(tg_host)
$(tg_lines "$TMPD/fixed" "" "$TMPD/since.fixed")
$st"
  elif [ "$first" = 1 ]; then
    kind=ok
    scope="🔎"
    case " $SECTIONS " in *" dns "*) scope="$scope $(plural "$(set -- $DNS_SERVERS; echo $#)" resolver resolvers резолвер резолвера резолверов) ·" ;; esac
    case " $SECTIONS " in *" sites "*) scope="$scope $(plural "$(set -- $SITES; echo $#)" site sites сайт сайта сайтов) ·" ;; esac
    case " $SECTIONS " in *" targets "*) scope="$scope $(plural "$(set -- $TARGETS; echo $#)" server servers сервер сервера серверов) ·" ;; esac
    [ -n "$INTERVAL" ] && scope="$scope $(t every "раз в") $(fmt_dur "$INTERVAL") ·"
    if [ "$ncur" = 0 ]; then st="📊 $(t "no problems" "проблем нет")"
    else st="📊 $(t "found" "найдено"): $nprob, $(t "will report if confirmed" "сообщу, если подтвердится")"; fi
    msg="$(tg_head ▶️ "monitoring started" "мониторинг запущен")
$(tg_host)
${scope% ·}
$st"
  fi

  # EN: "ok" messages only with TG_OK_MESSAGES=1. Otherwise a fixed problem is quietly removed from "alerted".
  # RU: Сообщения "ok" только с TG_OK_MESSAGES=1. Иначе исправленная проблема тихо убирается из "alerted".
  [ "$kind" = ok ] && [ "$TG_OK_MESSAGES" != 1 ] && msg=""
  sig=""
  # EN: With --align TG_MIN_GAP counts from the start of the slot and not from the second of sending: a message at
  #   21:00:40 must not hold back the one at 22:00:10 (3570 s < 3600).
  # RU: С --align TG_MIN_GAP считается от начала слота, а не от секунды отправки: сообщение в
  #   21:00:40 не должно задержать сообщение в 22:00:10 (3570 с < 3600).
  gap_now=$now; [ -n "${RUN_SLOT:-}" ] && gap_now=$RUN_SLOT
  if [ -n "$msg" ]; then
    sent_at=$(cat "$STATE_DIR/sent_at" 2>/dev/null); sent_at=${sent_at:-0}
    if [ "$kind" = problem ]; then
      sig=$(sort -u "$cur" | cksum | cut -d' ' -f1)
      last_sig=""; last_sig_at=0
      [ -s "$STATE_DIR/sent_sig" ] && read -r last_sig last_sig_at < "$STATE_DIR/sent_sig"
      if [ "$sig" = "$last_sig" ] && [ $((now - ${last_sig_at:-0})) -lt $((TG_SAME_HOURS * 3600)) ]; then
        ago=$(fmt_dur $((now - last_sig_at)))
        warn_log "the same set of problems was sent $ago ago, not repeating" "тот же набор проблем уже отправлялся $ago назад, не повторяю"
        # EN: not reported, so it stays new: if it is still there when TG_SAME_HOURS are over, the message goes out
        # RU: не сообщили, значит, остаётся новой: если она ещё есть, когда пройдут TG_SAME_HOURS, сообщение уйдёт
        msg=""; minus "$alerted" "$TMPD/fixed" | sort -u > "$TMPD/alerted.next"
      fi
    fi
    if [ -n "$msg" ] && [ $((gap_now - sent_at)) -lt "$TG_MIN_GAP" ]; then
      ago=$(fmt_dur $((gap_now - sent_at)))
      warn_log "the last message was $ago ago (TG_MIN_GAP=$TG_MIN_GAP), waiting for the next run" "прошлое сообщение было $ago назад (TG_MIN_GAP=$TG_MIN_GAP), отложено до следующего прогона"
      # EN: alerted stays as it is: the new problems go out later
      # RU: alerted не меняется: новые проблемы уйдут позже
      cp -f "$cur" "$last"; mv -f "$TMPD/since.next" "$since"
      return 0
    fi
  fi

  if [ -n "$msg" ]; then
    lvl=info; [ "$kind" = problem ] && { lvl=warn; [ "$sev" = 3 ] && lvl=crit; }
    if tg_send "$msg" "$lvl"; then
      mv -f "$TMPD/alerted.next" "$alerted"; mv -f "$TMPD/since.next" "$since"
      say "$gap_now" > "$STATE_DIR/sent_at"
      [ -n "$sig" ] && say "$sig $now" > "$STATE_DIR/sent_sig"
    fi
  else
    mv -f "$TMPD/alerted.next" "$alerted"; mv -f "$TMPD/since.next" "$since"
  fi
  cp -f "$cur" "$last"
}

# =================================================================================
# EN: Status page (service mode): $STATUS_DIR/status.json, status.txt, index.html, served by httpd from busybox.
#   "health" is for --healthcheck. Files are written to .tmp and then moved, so nobody sees half of a file.
# RU: Страница статуса (режим сервиса): $STATUS_DIR/status.json, status.txt, index.html, их отдаёт httpd из busybox.
#   "health" нужен для --healthcheck. Файлы пишутся в .tmp и потом переносятся, чтобы никто не увидел половину файла.
json_s() { printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g'; }
put()    { cat > "$STATUS_DIR/$1.tmp" && mv -f "$STATUS_DIR/$1.tmp" "$STATUS_DIR/$1"; }
write_health() {   # arguments: FRESH_UNTIL(epoch) · аргументы: FRESH_UNTIL(время epoch)
  printf 'fresh_until=%s listen=%s\n' "$1" "$STATUS_LISTEN" | put health
}
# EN: Only a real folder that is ours and that nobody else can write to: httpd runs whatever lies in its cgi-bin.
# RU: Только настоящая папка, которая принадлежит нам и куда больше никто не может писать: httpd запускает всё, что лежит в её cgi-bin.
status_dir_ok() {
  [ -L "$STATUS_DIR" ] && return 1
  mkdir "$STATUS_DIR" 2>/dev/null || [ -d "$STATUS_DIR" ] || return 1
  # EN: only the mode and the owner are read; busybox has no stat/find -printf everywhere
  # RU: читаются только права и владелец; stat/find -printf есть не в каждом busybox
  # shellcheck disable=SC2012
  ls -ldn "$STATUS_DIR" | awk -v me="$(id -u)" '{ exit !($3 == me && substr($1, 6, 1) != "w" && substr($1, 9, 1) != "w") }'
}
write_status() {
  [ -n "$INTERVAL" ] || return 0
  status_dir_ok || return 0
  now=$(date +%s); n=0; cats=""
  for c in $CATS; do
    [ -s "$TMPD/$c" ] || continue
    items=$(sort -u "$TMPD/$c" | while IFS= read -r l; do printf '"%s",' "$(json_s "$l")"; done)
    n=$((n + $(sort -u "$TMPD/$c" | wc -l)))
    cats="$cats${cats:+,}\"$c\":[${items%,}]"
  done
  okv=true; [ "$n" -gt 0 ] && okv=false
  nextc=$((now + INTERVAL)); [ "$ALIGN" = 1 ] && nextc=$(next_slot $((now + 1)))
  printf '{"host":"%s","version":"%s","checked_at":%s,"checked_at_iso":"%s","next_check":%s,"ok":%s,"problems":%s,"public_ip":"%s","loc":"%s","categories":{%s}}\n' \
    "$(json_s "$HOST_LABEL")" "$VERSION" "$now" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$nextc" \
    "$okv" "$n" "$(json_s "${pubip:-}")" "$(json_s "${loc:-}")" "$cats" | put status.json
  { printf '%s\n' "$HEADLINE"; sed 's/\033\[[0-9;]*m//g' "$TMPD/summary.out"; } | put status.txt
  { printf '<!doctype html><meta charset="utf-8"><title>dns-resolver-checker: %s</title><pre>\n' "$(html "$HOST_LABEL")"
    html "$(cat "$STATUS_DIR/status.txt")"; printf '\n</pre>\n'; } | put index.html
  write_health "$((now + 2 * INTERVAL + 300))"
}

# EN: the next multiple of INTERVAL (from 00:00 UTC), not earlier than FROM
# RU: ближайшее кратное INTERVAL (от 00:00 UTC), не раньше FROM
next_slot() { echo $(( ($1 + INTERVAL - 1) / INTERVAL * INTERVAL )); }

# EN: public IP and country of this host, as Cloudflare sees them
# RU: публичный IP и страна этого хоста, как их видит Cloudflare
whoami_ip() {
  trace=$(curl -s --connect-timeout "$CT" -m 6 https://1.1.1.1/cdn-cgi/trace 2>/dev/null)
  pubip=$(printf '%s\n' "$trace" | sed -n 's/^ip=//p')
  loc=$(printf '%s\n' "$trace" | sed -n 's/^loc=//p')
}

run_sections() {
  case " $SECTIONS " in *" dns "*)     section_dns ;; esac
  case " $SECTIONS " in *" sites "*)   section_sites ;; esac
  case " $SECTIONS " in *" targets "*) section_targets ;; esac
}

run_once() {
  # EN: every run starts clean; globbing is off (set -f), so the folder is made again instead of "rm $TMPD/*"
  # RU: каждый прогон начинается с чистого; подстановка имён выключена (set -f), поэтому папка создаётся заново вместо "rm $TMPD/*"
  rm -rf "$TMPD"; mkdir "$TMPD" || die "can't create a temporary folder" "не создать временный каталог"
  RUN_SLOT=""; [ "$ALIGN" = 1 ] && RUN_SLOT=$(( $(date +%s) / INTERVAL * INTERVAL ))
  RAN_DNS=0; FOUND=0
  whoami_ip
  HEADLINE=$(printf 'dns-resolver-checker %s | %s | %s | %s: %s%s' "$VERSION" "$HOST_LABEL" \
    "$(date '+%Y-%m-%d %H:%M %Z')" "$(t "public IP" "внешний IP")" "${pubip:-?}" "${loc:+ ($loc)}")
  printf '%s\n' "$HEADLINE"
  if [ "$QUIET" = 1 ]; then run_sections > /dev/null; else run_sections; fi
  case " $SECTIONS " in *" dns "*) RAN_DNS=1 ;; esac
  # EN: in the current shell, so FOUND stays
  # RU: в текущей оболочке, чтобы FOUND сохранился
  summary > "$TMPD/summary.out"; cat "$TMPD/summary.out"
  [ "$TELEGRAM" = 1 ] && notify_changes
  write_status
  return 0
}

if [ "$TEST_TG" = 1 ]; then
  whoami_ip
  if tg_send "$(tg_head ✅ "Telegram test" "тест Telegram")
$(tg_host)
📊 dns-resolver-checker $VERSION: $(t "Telegram works" "Telegram работает")" info; then
    t "Telegram: test message sent" "Telegram: тестовое сообщение отправлено"; echo; exit 0
  fi
  exit 2
fi

if [ -n "$INTERVAL" ]; then
  trap 'exit 0' INT TERM
  tgmode=$(t "Telegram off" "без Telegram")
  [ "$TELEGRAM" = 1 ] && tgmode="Telegram: TG_MIN_GAP=$TG_MIN_GAP TG_SAME_HOURS=$TG_SAME_HOURS TG_OK_MESSAGES=$TG_OK_MESSAGES, confirm $CONFIRM, $STATE_DIR"
  amode=""; [ "$ALIGN" = 1 ] && amode=" (--align)"
  say "dns-resolver-checker $VERSION: $(t "service mode, every" "режим сервиса, раз в") $(fmt_dur "$INTERVAL")$amode, $tgmode, parallel $PARALLEL"
  # EN: wait for START_DELAY; with --align for the first slot not earlier than START_DELAY
  # RU: ждём START_DELAY; с --align до первого слота не раньше START_DELAY
  t0=$(date +%s); first_wait=$START_DELAY
  [ "$ALIGN" = 1 ] && first_wait=$(( $(next_slot $((t0 + START_DELAY))) - t0 ))
  if [ "$first_wait" -gt 0 ]; then first=$(t "first check in $(fmt_dur "$first_wait")" "первая проверка через $(fmt_dur "$first_wait")")
  else first=$(t "first check is running..." "первая проверка идёт..."); fi
  if status_dir_ok; then
    if [ -n "$HTTPD" ]; then
      printf 'dns-resolver-checker %s: %s\n' "$VERSION" "$first" | put status.txt
      env -u TG_BOT_TOKEN -u TG_CHAT_ID $HTTPD -f -p "$STATUS_LISTEN" -h "$STATUS_DIR" &
      HTTPD_PID=$!
      sleep 1
      if kill -0 "$HTTPD_PID" 2>/dev/null; then say "$(t status статус): http://$STATUS_LISTEN/ (status.json, status.txt)"
      else warn_log "httpd did not start on $STATUS_LISTEN (is the port busy?), the status page is off" "httpd не запустился на $STATUS_LISTEN (порт занят?), статус по HTTP выключен"; HTTPD_PID=""; fi
    fi
    # EN: the wait + 10 minutes for the first check
    # RU: ожидание + 10 минут на первую проверку
    write_health "$(( t0 + first_wait + 600 ))"
  else
    warn_log "$STATUS_DIR is not a safe folder (it must be ours, not writable for others): no status page, no --healthcheck" "$STATUS_DIR не подходит (папка должна быть нашей и закрытой на запись для других): статуса и --healthcheck не будет"
  fi
  if [ "$first_wait" -gt 0 ]; then
    say "$first"
    sleep "$first_wait" &
    wait $!
  fi
  while :; do
    run_once
    if [ "$ALIGN" = 1 ]; then now=$(date +%s); w=$(( $(next_slot $((now + 1))) - now )); else w=$INTERVAL; fi
    sleep "$w" &
    wait $!
  done
fi

run_once
[ "$FOUND" = 0 ] && exit 0
exit 1
