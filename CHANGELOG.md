# Changelog

## Unreleased

- README: pictures, how to verify the signed image, the same content in English and Russian.

## 1.4.0 — 2026-12-28

- Optional alert gateway (telegram-visord-notify): `TV_URL` and `TV_TOKEN`. The Telegram bot stays the fallback after
  `TV_FALLBACK_AFTER` seconds (600). Without `TV_*` nothing changes.
- Run without a container: a systemd service and timer in `deploy/systemd/`.
- The image has a signed build provenance attestation. Base image Alpine 3.25.
- The version jumps from 1.0.0 to match the one on our own servers.

## 1.0.0 — 2026-12-16

First release.

- Finds out how a site is blocked: DNS interception or spoofing, DPI by SNI, a block by IP, the 16 KB freeze, a replaced
  certificate, or the site is just down.
- One shell file for dash, bash and busybox; an image for Docker and Podman (amd64, arm64).
- Monitoring mode with a status page and Telegram alerts. Output in English or Russian.
