<p align="center"><img src="docs/banner.png" alt="dns-resolver-checker" width="100%"></p>

<p align="center"><a href="#english">🇬🇧 English</a> · <a href="#russian">🇷🇺 Русский</a></p>

<p align="center">
  <a href="https://github.com/play4cake/dns-resolver-checker/releases"><img src="https://img.shields.io/github/v/release/play4cake/dns-resolver-checker?style=flat-square&amp;color=7cc4ff&amp;labelColor=231b4a" alt="Release"></a>
  <a href="https://github.com/play4cake/dns-resolver-checker/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/play4cake/dns-resolver-checker/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=231b4a" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/play4cake/dns-resolver-checker?style=flat-square&amp;color=a99be0&amp;labelColor=231b4a" alt="License: MIT"></a>
  <img src="docs/badges/posix-sh.svg" alt="One POSIX sh file, tested in busybox, dash and bash">
  <img src="docs/badges/docker-podman.svg" alt="Docker and Podman">
  <img src="docs/badges/systemd.svg" alt="systemd timer">
  <img src="docs/badges/telegram.svg" alt="Telegram alerts">
</p>

<a id="contents"></a>

## 📖 Contents · Содержание

| 🇬🇧 English | 🇷🇺 Русский |
| --- | --- |
| [🔎 dns-resolver-checker](#english) | [🔎 dns-resolver-checker](#russian) |
| [✨ What it finds](#en-what-it-finds) | [✨ Что находит](#ru-what-it-finds) |
| [🚀 Quick start](#en-quick-start) | [🚀 Быстрый старт](#ru-quick-start) |
| [📋 How to read the result](#en-how-to-read) | [📋 Как читать результат](#ru-how-to-read) |
| [🔔 Monitoring with Telegram](#en-monitoring) | [🔔 Мониторинг с Telegram](#ru-monitoring) |
| [🐳 Docker](#en-docker) | [🐳 Docker](#ru-docker) |
| [🦭 Podman](#en-podman) | [🦭 Podman](#ru-podman) |
| [🐧 Without a container (systemd)](#en-systemd) | [🐧 Без контейнера (systemd)](#ru-systemd) |
| [📊 Status page](#en-status-page) | [📊 Страница статуса](#ru-status-page) |
| [🖥️ Your own servers](#en-your-servers) | [🖥️ Свои серверы](#ru-your-servers) |
| [⚙️ Settings](#en-settings) | [⚙️ Настройки](#ru-settings) |
| [🧠 How it works](#en-how-it-works) | [🧠 Как это работает](#ru-how-it-works) |
| [🔒 Privacy and safety](#en-privacy) | [🔒 Приватность и безопасность](#ru-privacy) |
| [❓ Problems](#en-problems) | [❓ Если что-то не так](#ru-problems) |
| [📄 License](#en-license) | [📄 Лицензия](#ru-license) |

<a id="english"></a>

# 🔎 dns-resolver-checker

A site does not open. Is it the DNS, the provider's filter, the IP address, or is the site just down? This script answers with one command.

It is a single shell file for Linux. It runs on a server, a PC or a router, in Docker or Podman, and it can also keep watching and write to Telegram when something new gets blocked.

| | |
|---|---|
| 🔎 **Checks** | 12 public resolvers, 14 sites and your own servers; every list can be changed |
| 🧭 **Answers** | what exactly is wrong: DNS, DPI, the IP address, a frozen transfer, a certificate or the site itself |
| 🔔 **Watches** | service mode or a systemd timer, Telegram only about new problems, a small status page |
| 🗣️ **Speaks** | English or Russian: tables, summary and messages |
| 📦 **Needs** | `curl` and `drill` (or `dig`), no root; or the ready image for Docker and Podman |

<p align="center"><img src="docs/check-sites-en.png" alt="Terminal: sections sites and targets with DNS spoofing, DPI by SNI, an IP block, a freeze after 16 KB, HTTP 451 and a closed port of an own server" width="100%"><br><sub>Sites and your own servers. The sites, the host and the addresses are made up.</sub></p>

<a id="en-what-it-finds"></a>
## ✨ What it finds

- 🕵️ **DNS interception.** You ask 8.8.8.8, but somebody else answers.
- 🎭 **DNS spoofing.** The provider's DNS gives a false address or none at all.
- 🔇 **Closed DNS.** No public resolver answers at all.
- ✂️ **DPI by SNI.** The connection is cut because of the site name.
- 🚫 **IP blocking.** The address itself is not reachable.
- 🧊 **The 16 KB freeze.** A page starts to load and stops after about 16 KB.
- 🔓 **A wrong certificate.** Somebody replaces the encrypted connection (MITM).
- ⚖️ **HTTP 451.** The site itself refuses to open for legal reasons.
- 📍 **Your own servers.** SSH, TCP ports and HTTPS, checked from where you are.

It only looks. It does not change your DNS or network, and it does not get around any blocking.

<a id="en-quick-start"></a>
## 🚀 Quick start

In a container, with Docker:

```sh
docker run --rm --network host ghcr.io/play4cake/dns-resolver-checker
```

With Podman:

```sh
podman run --rm --network host ghcr.io/play4cake/dns-resolver-checker
```

`--network host` matters: we check the network of your machine and not the one inside the container. On Docker Desktop (Windows, Mac) the container lives in a virtual machine, so use the script there instead.

**Signed image.** Since 1.4.0 every published image carries a signed build provenance attestation (SLSA): it proves that the image was built by this repository's release workflow from the tagged commit. Check it with GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/play4cake/dns-resolver-checker:1.4.0 \
  --repo play4cake/dns-resolver-checker
```

The image digest is checked against the attestation.

Or just the script:

```sh
curl -fsSLO https://github.com/play4cake/dns-resolver-checker/releases/latest/download/dns-resolver-checker.sh
sh dns-resolver-checker.sh
```

It needs `curl` and `drill` (or `dig`). No root. It is tested in the busybox shell that routers have, but not on every router.

| System | Install |
|---|---|
| OpenWrt | `opkg update && opkg install curl drill` |
| Keenetic (Entware) | `opkg install curl drill` |
| Alpine | `apk add curl drill` |
| Debian / Ubuntu | `apt install curl ldnsutils` |
| Fedora / Rocky / Alma | `dnf install curl ldns-utils` |

Only some sections:

```sh
sh dns-resolver-checker.sh dns sites
```

Your own list of sites:

```sh
SITES="example.org example.net" sh dns-resolver-checker.sh sites
```

The output is in English by default. For Russian add `--lang ru`, in a container too:

```sh
sh dns-resolver-checker.sh --lang ru
```

<a id="en-how-to-read"></a>
## 📋 How to read the result

| You see | It means |
|---|---|
| `SPOOFED: the provider gives no IP` or `stub address` | The provider's DNS lies about this site |
| `SPOOFED: wrong certificate` | The DNS leads to somebody else's server |
| `DPI by SNI` | This site name is cut, but the same IP answers to another name |
| `TLS fails with any name`, `no TCP connection` | Probably blocked by IP, or the server is down |
| `FREEZE after N KB` | The connection stops after the first 16–20 KB |
| `WRONG certificate` | Somebody replaces TLS on the way, or the site has a self-signed or expired certificate. Don't type passwords there |
| `no answer from the provider's DNS` | The DNS is silent about this name, two times in a row |
| `fake IP 198.18...` | Your router or PC runs a local proxy that invents addresses. DNS can't be checked here |
| `blocked by law (HTTP 451)` | The site itself refuses to open |
| `available (answer 403)` | The site works, it just doesn't like such requests. This is not blocking |
| `slow: timeout after N KB` | A big page did not load in time. Try a longer `-t` |

The last part, **SUMMARY**, lists everything that was found. Exit codes: `0` no problems, `1` something was found, `2` could not start.

<p align="center"><img src="docs/check-dns-en.png" alt="Terminal: the dns section on a network that redirects all DNS: every resolver answers from one address, Cloudflare, Google and Quad9 are not real" width="100%"><br><sub>The <code>dns</code> section on a network where all DNS queries are intercepted.</sub></p>

<a id="en-monitoring"></a>
## 🔔 Monitoring with Telegram

With `--interval 3600 --telegram` it checks once an hour and writes only about **new** problems:

```
🟡 DNS · new problems
🖥 my-vps · 203.0.113.10 (NL) · 01.02 12:00
✂️ DPI: site-c.example
🚫 IP block: site-d.example
📊 MEDIUM · 2 problems · 2 checks in a row
```

<p align="center"><img src="docs/messages-en.png" alt="Telegram chat: two new problems, a change, a closed port of an own server and the end of all problems" width="600"><br><sub>The last message (all fixed) comes only with <code>TG_OK_MESSAGES=1</code>.</sub></p>

- A problem must last **2 checks in a row**, so one lost packet does not wake you up.
- At most one message an hour. If a problem is still there, it comes with the next check.
- The same set of problems is not repeated for a day. If it was fixed, broke again and is still broken after that day, you get a new message. Want it sooner? Lower `TG_SAME_HOURS`.
- Want to hear about fixes too? Set `TG_OK_MESSAGES=1`.
- Have a [telegram-visord](https://github.com/play4cake/telegram-visord-notify) gateway? Add `TV_URL` and `TV_TOKEN`: messages go through it, and the bot becomes the fallback. Only the gateway, no bot, works too.
  - Problems are sent as `warn`, the worst category as `crit`, tests and fixes quietly as `info`.
  - If the gateway is down, the next check retries. After `TV_FALLBACK_AFTER` seconds messages go straight to the bot with a note.

**Make a bot:** write `/newbot` to [@BotFather](https://t.me/BotFather) and copy the token. Then write anything to your bot and open `https://api.telegram.org/bot<TOKEN>/getUpdates`: your chat ID is in `chat.id`.

> 🔑 The token is a password for your bot. Keep `telegram.env` private (`chmod 600`). This repo's `.gitignore` already skips it.

<a id="en-docker"></a>
## 🐳 Docker

**1.** Get the files and make `telegram.env`:

```sh
git clone https://github.com/play4cake/dns-resolver-checker.git
cd dns-resolver-checker
cp telegram.env.example telegram.env && chmod 600 telegram.env
```

Put your token and chat ID into `telegram.env`. `UI_LANG` there is the language of the messages: `en` or `ru`.

**2.** Send a test message:

```sh
docker compose run --rm monitor --test-telegram
```

**3.** Start the monitoring and look at its log:

```sh
docker compose up -d monitor
docker compose logs -f monitor
```

Update: `docker compose pull && docker compose up -d monitor`. Remove: `docker compose down -v`.

<a id="en-podman"></a>
## 🦭 Podman

`podman compose` works with the same file. For a server there is a Quadlet unit, so systemd starts it on boot. Fill in `telegram.env` first, as in step 1 for [Docker](#en-docker), then:

```sh
sudo install -d -m 700 /etc/dns-resolver-checker
sudo install -m 600 telegram.env /etc/dns-resolver-checker/telegram.env
sudo install -m 644 deploy/quadlet/dns-resolver-checker.container /etc/containers/systemd/
sudo systemctl daemon-reload
sudo systemctl start dns-resolver-checker
journalctl -u dns-resolver-checker -f
```

The time in alerts is UTC. Change `TZ=` in the unit to your zone, for example `Europe/Berlin`.

Remove: stop the service, delete the unit and `/etc/dns-resolver-checker`, then `systemctl daemon-reload` and `podman volume rm dns-resolver-checker-state`.

<p align="center"><img src="docs/terminal-service.svg" alt="Terminal: the Quadlet unit is installed, the test message is sent, the log of the first check, the healthcheck and status.json" width="100%"><br><sub>The service with Podman, from the unit to the <a href="#en-status-page">status page</a>.</sub></p>

<a id="en-systemd"></a>
## 🐧 Without a container (systemd)

The script alone, started by a systemd timer once an hour. Telegram works the same way as in the container. Install `curl` and `drill` (or `dig`) first, see [Quick start](#en-quick-start), and fill in `telegram.env` as in step 1 for [Docker](#en-docker).

```sh
sudo install -m 755 dns-resolver-checker.sh /usr/local/bin/dns-resolver-checker
sudo install -d -m 755 /etc/dns-resolver-checker
sudo install -m 600 telegram.env /etc/dns-resolver-checker/telegram.env
sudo install -m 644 deploy/systemd/dns-resolver-checker.service deploy/systemd/dns-resolver-checker.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dns-resolver-checker.timer
```

The first check right now, without waiting for :00, and its log:

```sh
sudo systemctl start dns-resolver-checker
journalctl -u dns-resolver-checker -f
```

- Each run is a throwaway user without root (`DynamicUser`). What was already sent to Telegram stays in `/var/lib/dns-resolver-checker`.
- "Problems found" (exit code 1) is not a failure of the unit. The unit fails only when the script could not start.
- The timer is not exact to the second, so the unit sets `TG_MIN_GAP=3000`. A value in `telegram.env` wins.
- Your servers: put `targets.conf` in `/etc/dns-resolver-checker/` with `chmod 644`.
- No status page in this mode: it needs the script running all the time. If you want it, run the [container](#en-podman).

Remove: `sudo systemctl disable --now dns-resolver-checker.timer` and `sudo systemctl clean --what=state dns-resolver-checker`, then delete both units, `/usr/local/bin/dns-resolver-checker` and `/etc/dns-resolver-checker` and run `sudo systemctl daemon-reload`.

<a id="en-status-page"></a>
## 📊 Status page

With `--status 127.0.0.1:1111` the service shows its last result:

```sh
curl -s http://127.0.0.1:1111/status.json
curl -s http://127.0.0.1:1111/status.txt
```

- It listens only on `127.0.0.1`, so nobody outside can see it. The page shows your public IP and the names of your servers: think twice before you open it with `0.0.0.0`.
- For **Uptime Kuma** use a *HTTP(s) - Keyword* monitor with the keyword `"ok":true`.
- The container healthcheck uses `--healthcheck`: healthy means the last check is fresh and the page answers.

<a id="en-your-servers"></a>
## 🖥️ Your own servers

Copy `targets.example.conf` to `targets.conf` and put your servers there:

```
my-vps-ssh    ssh    203.0.113.10   22
my-panel      tcp    203.0.113.10   8443
my-site       https  example.org    203.0.113.10
my-site-cdn   https  example.org    -
```

The columns are the name, the check, the host and a parameter:

- `ssh`: TCP and the SSH banner, the parameter is the port.
- `tcp`: only a TCP connection, the parameter is the port.
- `https` with an IP address: straight to your server, past DNS and CDN.
- `https` with `-`: normal DNS.

The script finds `targets.conf` next to itself or in `/etc/dns-resolver-checker/`, or you can use `-c FILE`. If a line has a mistake, the script stops and shows its number.

In containers uncomment the `targets.conf` line in `compose.yaml` or in the Quadlet unit. The file must be readable for everyone (`chmod 644`), because the container does not run as root.

<a id="en-settings"></a>
## ⚙️ Settings

`sh dns-resolver-checker.sh --help` shows all options. The main ones:

| Option | Variable | Default | What it does |
|---|---|---|---|
| `--lang` | `UI_LANG` | `en` | language: `en` or `ru` |
| | `SITES` | 14 popular sites | sites to check, separated by spaces, a path is allowed |
| | `DNS_SERVERS` | 12 public resolvers | `Name\|IP` pairs, separated by spaces |
| `--timeout` | `TIMEOUT` | `8` | seconds for one request |
| `--parallel` | `PARALLEL` | `4` | checks at the same time |
| `--interval` | | off | service mode: seconds between checks |
| `--align` | `ALIGN=1` | off | check by the clock, for example exactly at :00 |
| `--start-delay` | `START_DELAY` | `300` | wait before the first check in service mode |
| `--confirm` | | `2` | checks in a row before an alert |
| | `TG_MIN_GAP` | `3600` | seconds between messages |
| | `TG_SAME_HOURS` | `24` | hours before the same set is repeated |
| | `TG_API_URL` | Telegram | your own Bot API server |
| | `TV_URL`, `TV_TOKEN` | off | optional alert gateway [telegram-visord](https://github.com/play4cake/telegram-visord-notify); the bot is the fallback |
| | `TV_FALLBACK_AFTER` | `600` | seconds the gateway may be down before messages go straight to the bot |

<a id="en-how-it-works"></a>
## 🧠 How it works

<p align="center"><img src="docs/how-it-works.png" alt="How it works: three signs of DNS interception, the answer of your DNS against DoH, then TCP, TLS and the page by the real address, then the summary, Telegram and the status page" width="100%"></p>

**DNS interception.** Three signs:

1. A query to `192.0.2.53`. This address is reserved for documentation and has no DNS server. Any answer means that all DNS traffic is redirected.
2. Cloudflare and Quad9 can say who they are (`id.server`), and Google has to come from Google's networks.
3. Every resolver has its own address for talking to the internet. If two different companies share one, somebody stands in between.

**Sites.** DNS and network are checked separately. The answer of your DNS is compared with DNS-over-HTTPS. A different address is fine if the certificate there is valid, that's how CDNs work.

Then the script connects to the real address, so a DNS problem can't hide a network one. If TLS fails, it tries the same IP with the name `example.com`: if that works, the name is what gets blocked.

A lost packet is not a block, so every DNS query without an answer is sent twice. Of each page the script reads at most 128 KB, about 2 MB for the whole run. The 16 KB freeze can be seen only on pages bigger than that, so the table shows the size.

**Limits.** These are good guesses and not proof. Only IPv4, no UDP services. Some CDNs refuse unknown names, and then DPI looks like an IP block. The result depends on where you run it: a router and a server may see different things.

<a id="en-privacy"></a>
## 🔒 Privacy and safety

- The script sends DNS queries to the public resolvers from the list and to `192.0.2.53`, sends the site names to Cloudflare (or Google) over DNS-over-HTTPS, opens the sites from `SITES` plus `example.com` and `ya.ru`, and asks Cloudflare (`1.1.1.1`) for your public IP. No statistics, nothing goes to the author.
- Telegram is used only with `--telegram`. The message has your host name, public IP and the list of problems.
- The bot token and the messages are not visible in the process list.
- The container runs without root. `compose.yaml` and the Quadlet unit also drop all capabilities and make the file system read-only.
- Before you post your output somewhere, hide your public IP and server names.

<a id="en-problems"></a>
## ❓ Problems

- 📭 **No Telegram messages.** Run `--test-telegram`. No message also means no new problems, see the logs.
- 🌐 **`DoH not available`.** 1.1.1.1 and 8.8.8.8 are both blocked, so there is nothing to compare your DNS with. The rest still works.
- 🔁 **Everything is "blocked by IP".** Check that your internet works at all and that a firewall does not cut outgoing connections.
- 🩺 **The container is `unhealthy`.** See the logs. Most often port 1111 is busy: choose another one in `--status`.

Found a bug or a false alarm? Open an [issue](https://github.com/play4cake/dns-resolver-checker/issues) with the output, without your IP.

<a id="en-license"></a>
## 📄 License

[MIT](LICENSE). Please use it only to check your own connection and your own servers.

<p align="right"><a href="#contents">⬆️ Contents</a></p>

---

<a id="russian"></a>

# 🔎 dns-resolver-checker

Сайт не открывается. Виноват DNS, фильтр провайдера, адрес или сайт просто лежит? Скрипт отвечает на это одной командой.

Это один shell-файл для Linux. Он работает на сервере, ПК и роутере, в Docker и Podman. Ещё он умеет следить постоянно и писать в Telegram, когда блокируется что-то новое.

| | |
|---|---|
| 🔎 **Проверяет** | 12 публичных резолверов, 14 сайтов и ваши серверы; любой список можно поменять |
| 🧭 **Отвечает** | что именно не так: DNS, DPI, IP-адрес, зависшая передача, сертификат или сам сайт |
| 🔔 **Следит** | режим сервиса или таймер systemd, Telegram только о новых проблемах, маленькая страница статуса |
| 🗣️ **Говорит** | по-русски или по-английски: таблицы, итог и сообщения |
| 📦 **Нужно** | `curl` и `drill` (или `dig`), без root; или готовый образ для Docker и Podman |

<p align="center"><img src="docs/check-sites-ru.png" alt="Терминал: разделы sites и targets: подмена DNS, DPI по SNI, блок по IP, зависание после 16 КБ, HTTP 451 и закрытый порт своего сервера" width="100%"><br><sub>Сайты и свои серверы. Сайты, хост и адреса выдуманы.</sub></p>

<a id="ru-what-it-finds"></a>
## ✨ Что находит

- 🕵️ **Перехват DNS.** Вы спрашиваете 8.8.8.8, а отвечает кто-то другой.
- 🎭 **Подмена DNS.** DNS провайдера даёт ложный адрес или не даёт никакого.
- 🔇 **Закрытый DNS.** Не отвечает ни один публичный резолвер.
- ✂️ **DPI по SNI.** Соединение рвут из-за имени сайта.
- 🚫 **Блок по IP.** Недоступен сам адрес.
- 🧊 **Зависание после 16 КБ.** Страница начинает грузиться и замирает примерно на 16 КБ.
- 🔓 **Чужой сертификат.** Кто-то подменяет зашифрованное соединение (MITM).
- ⚖️ **HTTP 451.** Сайт сам отказывается открываться по закону.
- 📍 **Свои серверы.** SSH, TCP-порты и HTTPS с того места, где вы находитесь.

Скрипт только смотрит. Он не меняет ваш DNS и сеть и не обходит блокировки.

<a id="ru-quick-start"></a>
## 🚀 Быстрый старт

В контейнере, с Docker:

```sh
docker run --rm --network host ghcr.io/play4cake/dns-resolver-checker --lang ru
```

С Podman:

```sh
podman run --rm --network host ghcr.io/play4cake/dns-resolver-checker --lang ru
```

`--network host` важен: проверяется сеть вашей машины, а не сеть внутри контейнера. В Docker Desktop (Windows, Mac) контейнер живёт в виртуальной машине, там лучше запускать сам скрипт.

**Подпись образа.** Начиная с 1.4.0 у каждого опубликованного образа есть подписанная аттестация происхождения сборки (SLSA): она подтверждает, что образ собран процессом релиза этого репозитория из коммита с тегом. Проверка через GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/play4cake/dns-resolver-checker:1.4.0 \
  --repo play4cake/dns-resolver-checker
```

Дайджест образа сверяется с аттестацией.

Или просто скрипт:

```sh
curl -fsSLO https://github.com/play4cake/dns-resolver-checker/releases/latest/download/dns-resolver-checker.sh
sh dns-resolver-checker.sh --lang ru
```

Нужны `curl` и `drill` (или `dig`). Root не нужен. Скрипт проверен в оболочке busybox, которая стоит на роутерах, но не на каждом роутере.

| Система | Установка |
|---|---|
| OpenWrt | `opkg update && opkg install curl drill` |
| Keenetic (Entware) | `opkg install curl drill` |
| Alpine | `apk add curl drill` |
| Debian / Ubuntu | `apt install curl ldnsutils` |
| Fedora / Rocky / Alma | `dnf install curl ldns-utils` |

Только нужные разделы:

```sh
sh dns-resolver-checker.sh --lang ru dns sites
```

Свой список сайтов:

```sh
SITES="example.org example.net" sh dns-resolver-checker.sh --lang ru sites
```

По умолчанию вывод на английском. Русский включает `--lang ru`, в контейнере тоже:

```sh
sh dns-resolver-checker.sh --lang ru
```

<a id="ru-how-to-read"></a>
## 📋 Как читать результат

| Что видно | Что это значит |
|---|---|
| `ПОДМЕНА: провайдер не отдаёт IP` или `заглушка` | DNS провайдера врёт про этот сайт |
| `ПОДМЕНА: чужой сертификат` | DNS ведёт на чужой сервер |
| `DPI по SNI` | Это имя сайта режут, а тот же IP с другим именем отвечает |
| `TLS не проходит ни с каким именем`, `TCP не устанавливается` | Вероятно, блок по IP, или сервер лежит |
| `ЗАВИСАНИЕ после N КБ` | Соединение замирает после первых 16–20 КБ |
| `ЧУЖОЙ сертификат` | Кто-то подменяет TLS по пути, или у сайта самоподписанный или просроченный сертификат. Не вводите там пароли |
| `DNS провайдера не ответил` | DNS молчит про это имя, два раза подряд |
| `фиктивный IP 198.18...` | На роутере или ПК работает локальный прокси, который выдумывает адреса. DNS тут не проверить |
| `БЛОК по закону (HTTP 451)` | Сайт сам отказывается открываться |
| `доступен (ответ 403)` | Сайт работает, просто не любит такие запросы. Это не блокировка |
| `медленно: таймаут после N КБ` | Большая страница не успела загрузиться. Увеличьте `-t` |

В конце, в разделе **ИТОГ**, перечислено всё найденное. Коды выхода: `0` проблем нет, `1` что-то найдено, `2` не удалось запустить.

<p align="center"><img src="docs/check-dns-ru.png" alt="Терминал: раздел dns в сети, где весь DNS перехватывают: все резолверы отвечают с одного адреса, Cloudflare, Google и Quad9 не настоящие" width="100%"><br><sub>Раздел <code>dns</code> в сети, где перехватывают все DNS-запросы.</sub></p>

<a id="ru-monitoring"></a>
## 🔔 Мониторинг с Telegram

С опциями `--interval 3600 --telegram` скрипт проверяет раз в час и пишет только о **новых** проблемах:

```
🟡 DNS · новые проблемы
🖥 my-vps · 203.0.113.10 (NL) · 01.02 12:00
✂️ DPI: site-c.example
🚫 Блок IP: site-d.example
📊 СРЕДНИЙ · 2 проблемы · 2 проверки подряд
```

<p align="center"><img src="docs/messages-ru.png" alt="Чат Telegram: две новые проблемы, изменение, закрытый порт своего сервера и конец всех проблем" width="600"><br><sub>Последнее сообщение (всё исправилось) приходит только с <code>TG_OK_MESSAGES=1</code>.</sub></p>

- Проблема должна продержаться **2 проверки подряд**, чтобы один потерянный пакет не будил вас ночью.
- Не больше одного сообщения в час. Если проблема ещё держится, она придёт со следующей проверкой.
- Тот же набор проблем не повторяется сутки. Если всё починилось, сломалось снова и через сутки ещё не работает, придёт новое сообщение. Нужно быстрее? Уменьшите `TG_SAME_HOURS`.
- Хотите знать и об исправлениях? Поставьте `TG_OK_MESSAGES=1`.
- Есть шлюз [telegram-visord](https://github.com/play4cake/telegram-visord-notify)? Добавьте `TV_URL` и `TV_TOKEN`: сообщения пойдут через него, а бот станет запасным путём. Можно и только шлюз, без бота.
  - Проблемы уходят как `warn`, самая серьёзная категория как `crit`, тест и «исправилось» тихо, как `info`.
  - Если шлюз недоступен, отправку повторит следующая проверка. Через `TV_FALLBACK_AFTER` секунд сообщения пойдут напрямую ботом с пометкой.

**Как сделать бота:** напишите `/newbot` боту [@BotFather](https://t.me/BotFather) и скопируйте токен. Потом напишите что угодно своему боту и откройте `https://api.telegram.org/bot<TOKEN>/getUpdates`: ID чата лежит в `chat.id`.

> 🔑 Токен это пароль от вашего бота. Храните `telegram.env` закрытым (`chmod 600`). `.gitignore` этого репозитория его уже пропускает.

<a id="ru-docker"></a>
## 🐳 Docker

**1.** Скачайте файлы и создайте `telegram.env`:

```sh
git clone https://github.com/play4cake/dns-resolver-checker.git
cd dns-resolver-checker
cp telegram.env.example telegram.env && chmod 600 telegram.env
```

Впишите в `telegram.env` токен и ID чата. `UI_LANG` там задаёт язык сообщений: `en` или `ru`.

**2.** Отправьте тестовое сообщение:

```sh
docker compose run --rm monitor --test-telegram
```

**3.** Запустите мониторинг и посмотрите его журнал:

```sh
docker compose up -d monitor
docker compose logs -f monitor
```

Обновить: `docker compose pull && docker compose up -d monitor`. Удалить: `docker compose down -v`.

<a id="ru-podman"></a>
## 🦭 Podman

`podman compose` работает с тем же файлом. Для сервера есть Quadlet-юнит, и systemd сам запускает его после перезагрузки. Сначала заполните `telegram.env`, как в шаге 1 для [Docker](#ru-docker), затем:

```sh
sudo install -d -m 700 /etc/dns-resolver-checker
sudo install -m 600 telegram.env /etc/dns-resolver-checker/telegram.env
sudo install -m 644 deploy/quadlet/dns-resolver-checker.container /etc/containers/systemd/
sudo systemctl daemon-reload
sudo systemctl start dns-resolver-checker
journalctl -u dns-resolver-checker -f
```

Время в алертах в UTC. Поменяйте `TZ=` в юните на свой пояс, например `Europe/Berlin`.

Удалить: остановите службу, удалите юнит и `/etc/dns-resolver-checker`, затем `systemctl daemon-reload` и `podman volume rm dns-resolver-checker-state`.

<p align="center"><img src="docs/terminal-service.svg" alt="Терминал: установка Quadlet-юнита, тестовое сообщение, журнал первой проверки, healthcheck и status.json" width="100%"><br><sub>Сервис в Podman: от юнита до <a href="#ru-status-page">страницы статуса</a>.</sub></p>

<a id="ru-systemd"></a>
## 🐧 Без контейнера (systemd)

Только скрипт: таймер systemd запускает его раз в час. Telegram работает так же, как в контейнере. Сначала поставьте `curl` и `drill` (или `dig`), см. [Быстрый старт](#ru-quick-start), и заполните `telegram.env`, как в шаге 1 для [Docker](#ru-docker).

```sh
sudo install -m 755 dns-resolver-checker.sh /usr/local/bin/dns-resolver-checker
sudo install -d -m 755 /etc/dns-resolver-checker
sudo install -m 600 telegram.env /etc/dns-resolver-checker/telegram.env
sudo install -m 644 deploy/systemd/dns-resolver-checker.service deploy/systemd/dns-resolver-checker.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dns-resolver-checker.timer
```

Первая проверка сразу, не дожидаясь :00, и её журнал:

```sh
sudo systemctl start dns-resolver-checker
journalctl -u dns-resolver-checker -f
```

- Каждый прогон идёт от временного пользователя без root (`DynamicUser`). Что уже ушло в Telegram, хранится в `/var/lib/dns-resolver-checker`.
- «Найдены проблемы» (код выхода 1) не считается сбоем юнита. Юнит падает, только если скрипт не смог запуститься.
- Таймер срабатывает не секунда в секунду, поэтому в юните `TG_MIN_GAP=3000`. Значение из `telegram.env` важнее.
- Свои серверы: положите `targets.conf` в `/etc/dns-resolver-checker/` с `chmod 644`.
- Страницы статуса в этом режиме нет: ей нужен постоянно работающий скрипт. Если она нужна, запускайте [контейнер](#ru-podman).

Удалить: `sudo systemctl disable --now dns-resolver-checker.timer` и `sudo systemctl clean --what=state dns-resolver-checker`, затем удалите оба юнита, `/usr/local/bin/dns-resolver-checker` и `/etc/dns-resolver-checker` и выполните `sudo systemctl daemon-reload`.

<a id="ru-status-page"></a>
## 📊 Страница статуса

С опцией `--status 127.0.0.1:1111` сервис показывает последний результат:

```sh
curl -s http://127.0.0.1:1111/status.json
curl -s http://127.0.0.1:1111/status.txt
```

- Она слушает только `127.0.0.1`, снаружи её не видно. На странице есть ваш внешний IP и имена серверов, поэтому подумайте дважды, прежде чем открывать её через `0.0.0.0`.
- Для **Uptime Kuma** подойдёт монитор *HTTP(s) - Keyword* с ключевым словом `"ok":true`.
- Проверка здоровья контейнера работает через `--healthcheck`: healthy значит, что последняя проверка свежая и страница отвечает.

<a id="ru-your-servers"></a>
## 🖥️ Свои серверы

Скопируйте `targets.example.conf` в `targets.conf` и впишите свои серверы:

```
my-vps-ssh    ssh    203.0.113.10   22
my-panel      tcp    203.0.113.10   8443
my-site       https  example.org    203.0.113.10
my-site-cdn   https  example.org    -
```

Столбцы: имя, вид проверки, хост и параметр:

- `ssh`: TCP и баннер SSH, параметр задаёт порт.
- `tcp`: только TCP-соединение, параметр задаёт порт.
- `https` с IP-адресом: прямо на ваш сервер, мимо DNS и CDN.
- `https` с `-`: обычный DNS.

Скрипт ищет `targets.conf` рядом с собой или в `/etc/dns-resolver-checker/`, или укажите его через `-c FILE`. Если в строке ошибка, скрипт остановится и назовёт её номер.

Для контейнера раскомментируйте строку с `targets.conf` в `compose.yaml` или в Quadlet-юните. Файл должен быть доступен на чтение всем (`chmod 644`), потому что контейнер работает не от root.

<a id="ru-settings"></a>
## ⚙️ Настройки

Все опции покажет `sh dns-resolver-checker.sh --help --lang ru`. Главные:

| Опция | Переменная | По умолчанию | Что делает |
|---|---|---|---|
| `--lang` | `UI_LANG` | `en` | язык: `en` или `ru` |
| | `SITES` | 14 популярных сайтов | какие сайты проверять, через пробел, можно с путём |
| | `DNS_SERVERS` | 12 публичных резолверов | пары `Имя\|IP` через пробел |
| `--timeout` | `TIMEOUT` | `8` | секунд на один запрос |
| `--parallel` | `PARALLEL` | `4` | сколько проверок одновременно |
| `--interval` | | выключено | режим сервиса: секунд между проверками |
| `--align` | `ALIGN=1` | выключено | проверять по часам, например ровно в :00 |
| `--start-delay` | `START_DELAY` | `300` | пауза перед первой проверкой в режиме сервиса |
| `--confirm` | | `2` | сколько проверок подряд до алерта |
| | `TG_MIN_GAP` | `3600` | секунд между сообщениями |
| | `TG_SAME_HOURS` | `24` | через сколько часов повторять тот же набор |
| | `TG_API_URL` | Telegram | свой сервер Bot API |
| | `TV_URL`, `TV_TOKEN` | выключено | необязательный шлюз алертов [telegram-visord](https://github.com/play4cake/telegram-visord-notify); бот остаётся запасным путём |
| | `TV_FALLBACK_AFTER` | `600` | сколько секунд шлюз может молчать, прежде чем сообщения пойдут напрямую ботом |

<a id="ru-how-it-works"></a>
## 🧠 Как это работает

<p align="center"><img src="docs/how-it-works.png" alt="Как работает: три признака перехвата DNS, ответ вашего DNS против DoH, потом TCP, TLS и страница по настоящему адресу, потом итог, Telegram и страница статуса" width="100%"><br><sub>Схема (подписи на английском)</sub></p>

**Перехват DNS.** Есть три признака:

1. Запрос на `192.0.2.53`. Этот адрес отведён для документации, DNS-сервера там нет. Любой ответ значит, что весь DNS-трафик заворачивают.
2. Cloudflare и Quad9 умеют говорить, кто они (`id.server`), а Google должен приходить из сетей Google.
3. У каждого резолвера свой адрес для выхода в интернет. Если он общий у двух разных компаний, между вами кто-то стоит.

**Сайты.** DNS и сеть проверяются отдельно. Ответ вашего DNS сравнивается с DNS-over-HTTPS. Другой адрес это нормально, если сертификат там верный: так работают CDN.

Потом скрипт подключается к настоящему адресу, чтобы проблема с DNS не скрывала проблему с сетью. Если TLS не проходит, он пробует тот же IP с именем `example.com`: если так работает, значит, блокируют именно имя.

Потерянный пакет это ещё не блокировка, поэтому DNS-запрос без ответа отправляется второй раз. От каждой страницы читается не больше 128 КБ, за весь прогон около 2 МБ. Зависание на 16 КБ видно только на страницах больше этого размера, поэтому в таблице есть размер.

**Ограничения.** Это хорошие догадки, а не доказательства. Только IPv4, без UDP-сервисов. Некоторые CDN отклоняют незнакомые имена, и тогда DPI выглядит как блок по IP. Результат зависит от места запуска: роутер и сервер могут видеть разное.

<a id="ru-privacy"></a>
## 🔒 Приватность и безопасность

- Скрипт отправляет DNS-запросы публичным резолверам из списка и на `192.0.2.53`, передаёт имена сайтов в Cloudflare (или Google) через DNS-over-HTTPS, открывает сайты из `SITES`, а ещё `example.com` и `ya.ru`, и узнаёт ваш внешний IP у Cloudflare (`1.1.1.1`). Статистики нет, автору ничего не уходит.
- Telegram используется только с `--telegram`. В сообщении есть имя хоста, внешний IP и список проблем.
- Токен бота и сообщения не видны в списке процессов.
- Контейнер работает без root. `compose.yaml` и Quadlet-юнит ещё забирают все особые права и делают файловую систему доступной только для чтения.
- Прежде чем выкладывать куда-то вывод, скройте свой внешний IP и имена серверов.

<a id="ru-problems"></a>
## ❓ Если что-то не так

- 📭 **Нет сообщений в Telegram.** Запустите `--test-telegram`. Тишина может значить и то, что новых проблем нет, посмотрите логи.
- 🌐 **`DoH недоступен`.** Заблокированы и 1.1.1.1, и 8.8.8.8, поэтому сравнить ваш DNS не с чем. Остальное работает.
- 🔁 **Всё подряд «блок по IP».** Проверьте, что интернет вообще есть и что брандмауэр не режет исходящие соединения.
- 🩺 **Контейнер `unhealthy`.** Посмотрите логи. Чаще всего занят порт 1111: выберите другой в `--status`.

Нашли ошибку или ложную тревогу? Откройте [issue](https://github.com/play4cake/dns-resolver-checker/issues) и приложите вывод, но без своего IP.

<a id="ru-license"></a>
## 📄 Лицензия

[MIT](LICENSE). Пожалуйста, проверяйте только своё подключение и свои серверы.

<p align="right"><a href="#contents">⬆️ К содержанию</a></p>
