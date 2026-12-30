#!/usr/bin/env bash
# EN: Fake curl for tests/verdicts.sh: answers like the real one for every kind of blocking.
# RU: Поддельный curl для tests/verdicts.sh: отвечает как настоящий для каждого вида блокировки.
url="" ip="" stdin=0
while (( $# )); do
  case "$1" in
    -V) echo "Protocols: https telnet"; exit 0 ;;
    --resolve) ip=${2##*:}; shift ;;
    -K) stdin=1; shift ;;
    -o|-w|-m|-A|-H|-d|--connect-timeout|--data-urlencode) shift ;;
    -*) ;;
    *) url=$1 ;;
  esac
  shift
done
if (( stdin )); then
  while IFS= read -r line; do
    u=${line#*\"}; u=${u%\"}; n=${u#*name=}; n=${n%%&*}
    [[ "${DOH:-1}" == 1 ]] || continue
    case "$n" in nowhere.example) printf '{"Status":3}' ;; dead.example) printf '{"Status":0,"Answer":[{"name":"x","type":1,"TTL":60,"data":"198.51.100.66"}]}' ;;
      *) printf '{"Status":0,"Answer":[{"name":"x","type":1,"TTL":60,"data":"198.51.100.1"}]}' ;; esac
    printf '\n@@%s\n' "$u"
  done
  exit 0
fi
out() { printf '%s' "$2"; exit "$1"; }
case "$url" in *cdn-cgi/trace) printf 'ip=203.0.113.10\nloc=XX\n'; exit 0 ;; esac
h=${url#https://}; h=${h%%[:/]*}
case "$h:$ip" in
  *:198.51.100.99)     out 60 "000 0.1 0 0" ;;
  example.com:198.51.100.66) out 35 "000 0.1 0 0" ;;
  dead.example:*)      out 35 "000 0.1 0 0" ;;
  dpi.example:*)       out 28 "000 0.1 0 0" ;;
  ipblock.example:*)   out 28 "000 0 0 0" ;;
  freeze.example:*)    out 28 "200 0.1 0.2 16384" ;;
  mitm.example:*)      out 60 "000 0.1 0 0" ;;
  law.example:*)       out 0  "451 0.1 0.2 300" ;;
  broken.example:*)    out 0  "503 0.1 0.2 300" ;;
  *)                   out 0  "200 0.1 0.2 90000" ;;
esac
