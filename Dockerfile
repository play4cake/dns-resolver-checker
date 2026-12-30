# EN: One Dockerfile for Docker and Podman.
#     one check:   docker run --rm --network host ghcr.io/play4cake/dns-resolver-checker
#     monitoring:  compose.yaml (service "monitor") or deploy/quadlet/
#   --network host: we check the network and DNS of the host, not the NAT of the container.
# RU: Один Dockerfile для Docker и Podman.
#     одна проверка:  docker run --rm --network host ghcr.io/play4cake/dns-resolver-checker
#     мониторинг:     compose.yaml (сервис "monitor") или deploy/quadlet/
#   --network host: проверяются сеть и DNS хоста, а не NAT контейнера.
FROM docker.io/library/alpine:3.25

# EN: drill (ldns) is much smaller than dig; busybox-extras has httpd for --status
# RU: drill (ldns) намного меньше dig; в busybox-extras есть httpd для --status
RUN apk add --no-cache curl drill busybox-extras ca-certificates \
 && mkdir -p /state /etc/dns-resolver-checker \
 && chown 65534:65534 /state

COPY --chmod=0755 dns-resolver-checker.sh /usr/local/bin/dns-resolver-checker
COPY --chmod=0644 targets.example.conf /etc/dns-resolver-checker/targets.example.conf

LABEL org.opencontainers.image.title="dns-resolver-checker" \
      org.opencontainers.image.description="Finds out how your provider blocks things: DNS interception and spoofing, DPI by SNI, IP blocking, 16 KB freeze, MITM" \
      org.opencontainers.image.source="https://github.com/play4cake/dns-resolver-checker" \
      org.opencontainers.image.licenses="MIT"

# EN: what was already sent to Telegram: mount a volume here
# RU: что уже отправлено в Telegram: подключите сюда том
ENV STATE_DIR=/state

# EN: status page of the service mode (--status 127.0.0.1:1111)
# RU: страница статуса в режиме сервиса (--status 127.0.0.1:1111)
EXPOSE 1111/tcp

# EN: no root needed: only outgoing DNS and HTTPS requests
# RU: root не нужен: только исходящие запросы DNS и HTTPS
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/dns-resolver-checker"]
