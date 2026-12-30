#!/usr/bin/env bash
# EN: Every verdict against fake dig and curl, no internet needed. Runs in every installed shell.
# RU: Каждый вердикт на поддельных dig и curl, интернет не нужен. Запускается в каждой установленной оболочке.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/seen"
for n in dig drill; do cp tests/fake-dig.sh "$tmp/bin/$n"; done
cp tests/fake-curl.sh "$tmp/bin/curl"; chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" FAKE_DIR="$tmp/seen" NO_COLOR=1 MODE=clean
: > "$tmp/none.conf"

check() { rc=0; $shell dns-resolver-checker.sh -c "$tmp/none.conf" "$@" > "$tmp/out" 2>&1 || rc=$?; }
fail()  { echo "FAIL ($shell): $*"; cat "$tmp/out"; exit 1; }
has()   { grep -qE -- "$1" "$tmp/out" || fail "no \"$1\""; }
hasnt() { ! grep -qE -- "$1" "$tmp/out" || fail "unexpected \"$1\""; }
code()  { [[ "$rc" == "$1" ]] || fail "exit code $rc, expected $1"; }

for shell in dash "bash --posix" "busybox sh"; do
  command -v "${shell%% *}" >/dev/null || continue

  MODE=clean check dns;     code 0; has "Confirmed as real: Cloudflare Google Quad9"; has "No problems found"
  rm -f "$tmp"/seen/*
  # EN: one lost packet is not an interception
  # RU: один потерянный пакет - это не перехват
  MODE=loss check dns;      code 0; hasnt "is not real"
  MODE=intercept check dns; code 1; has "192.0.2.53 answered"; has "ONE address"; has "DNS interception by the provider: YES"
  MODE=down check dns;      code 1; has "No public resolver answered"; hasnt "Confirmed as real"; hasnt "No problems found"; hasnt "No DNS interception"
  MODE=evil check dns;      code 1; has "is not real"
  ! LC_ALL=C grep -q "$(printf '[\001-\010\013-\037]')" "$tmp/out" || fail "escape codes in the output"

  SITES="ok.example stub.example nx.example silent.example proxy.example fakecert.example" check sites
  code 1
  has '^ok.example +ok +available \(200, 88 KB\)'; has '^stub.example +SPOOFED: stub address'; has '^nx.example +SPOOFED: the provider gives no IP'
  has '^silent.example +no answer'; has '^proxy.example +fake IP'; has '^fakecert.example +SPOOFED: wrong certificate'
  has 'DNS spoofing.*: fakecert.example nx.example stub.example'
  SITES="dpi.example ipblock.example dead.example freeze.example mitm.example law.example broken.example nowhere.example" check sites
  code 1
  has 'DPI by SNI.*: dpi.example $'; has 'Blocked by IP.*: dead.example ipblock.example $'; has 'freezes.*: freeze.example'
  has 'MITM.*: mitm.example'; has 'HTTP 451.*: law.example'; has 'Other: broken.example \(503\) nowhere.example \(no IP\)'
  SITES="ok.example" DOH=0 check sites; code 0; has "nothing to compare with"

  # EN: mistakes in targets.conf are reported, Windows line endings are fine
  # RU: об ошибках в targets.conf сообщается, переводы строк Windows допустимы
  for bad in 'a http example.org' 'a tcp 127.0.0.1' 'a ssh' 'a tcp 127.0.0.1 99999' 'a https h 1.1.1.1 x'; do
    printf 'ok https ok.example -\n%s\n' "$bad" > "$tmp/t.conf"; check -c "$tmp/t.conf" targets; code 2; has "line 2"
  done
  printf 'one https ok.example:8443/x 198.51.100.1\r\ntwo https mitm.example -\r\n' > "$tmp/t.conf"
  check -c "$tmp/t.conf" targets; code 1; has '^one .*available'; has 'servers with problems: two $'; hasnt 'MITM\): '

  # EN: a status folder that others can write to is refused
  # RU: папка статуса, куда могут писать другие, отвергается
  mkdir -m 777 "$tmp/www"; ln -s "$tmp/www" "$tmp/link"
  for d in www link; do
    # shellcheck disable=SC2086  # "bash --posix" is two words · "bash --posix" - это два слова
    STATUS_DIR="$tmp/$d" timeout 4 $shell dns-resolver-checker.sh -i 60 --start-delay 30 -c "$tmp/none.conf" targets > "$tmp/out" 2>&1 || true
    has "not a safe folder"; [[ -z "$(ls "$tmp/www")" ]] || fail "wrote to an unsafe folder"
  done
  rm -rf "$tmp/www" "$tmp/link"
  echo "ok: $shell"
done
