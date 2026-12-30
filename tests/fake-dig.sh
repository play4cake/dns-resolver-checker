#!/usr/bin/env bash
# EN: Fake dig for tests/verdicts.sh. MODE: clean, intercept, down, evil (nasty characters), loss (first query is lost)
# RU: Поддельный dig для tests/verdicts.sh. MODE: clean, intercept, down, evil (опасные символы), loss (первый запрос теряется)
srv="" name="" type=A
for a in "$@"; do case "$a" in @*) srv=${a#@} ;; +*|CH) ;; A|TXT) type=$a ;; *) name=$a ;; esac; done
answer() { printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n' "$1"; [[ -n "${2:-}" ]] && printf '%s. 60 IN %s %s\n' "$name" "$type" "$2"; printf ';; Query time: 5 msec\n'; exit 0; }
[[ "$MODE" == down && -n "$srv" ]] && exit 9
if [[ "$MODE" == loss ]]; then
  mark="$FAKE_DIR/$srv-$name"; [[ -e "$mark" ]] || { : > "$mark"; exit 9; }
fi
[[ "$srv" == 192.0.2.53 && "$MODE" != intercept ]] && exit 9
case "$name" in
  id.server)
    case "$MODE:$srv" in
      evil:*) answer NOERROR '"\033[31mFAKE\007"' ;;
      intercept:*) answer REFUSED ;;
      *:1.*) answer NOERROR '"fra06"' ;; *) answer NOERROR '"res123.ams"' ;;
    esac ;;
  o-o.myaddr*)
    [[ "$MODE" == intercept ]] && answer NOERROR '"198.51.100.200"'
    case "$srv" in 8.*) answer NOERROR '"172.253.1.1"' ;; *) answer NOERROR "\"203.0.113.$(( $(cksum <<<"$srv" | cut -d' ' -f1) % 250 ))\"" ;; esac ;;
  stub.example)      answer NOERROR 10.10.10.10 ;;
  nx.example)        answer NXDOMAIN ;;
  silent.example)    exit 9 ;;
  proxy.example)     answer NOERROR 198.18.0.5 ;;
  fakecert.example)  answer NOERROR 198.51.100.99 ;;
  nowhere.example)   answer NXDOMAIN ;;
  *)                 answer NOERROR 198.51.100.1 ;;
esac
