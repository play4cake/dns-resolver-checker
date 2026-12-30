"""EN: Fake Telegram Bot API and fake telegram-visord gateway for tests.

   Bot API (/bot<token>/sendMessage): accepts every message and writes its text to the log file.
   Gateway (/v1/send): answers with the HTTP code from the file <log>.visor-code (default 202); on 2xx writes
   "=== VISOR <level> silent=<true|false>" and the text to the log; checks the JSON body and the Bearer key.
RU: Поддельный Telegram Bot API и поддельный шлюз telegram-visord для тестов.

   Bot API (/bot<token>/sendMessage): принимает каждое сообщение и пишет его текст в файл журнала.
   Шлюз (/v1/send): отвечает кодом HTTP из файла <log>.visor-code (по умолчанию 202); при 2xx пишет в журнал
   "=== VISOR <level> silent=<true|false>" и текст; проверяет тело JSON и ключ Bearer.
"""
import http.server
import json
import os
import sys
import urllib.parse

PORT, LOG = int(sys.argv[1]), sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def visor(self, body):
        try:
            with open(LOG + ".visor-code", encoding="utf-8") as f:
                code = int(f.read().strip() or 202)
        except (OSError, ValueError):
            code = 202
        if code < 300:
            msg = json.loads(body)  # must be valid JSON · должен быть правильный JSON
            assert self.headers.get("Authorization") == "Bearer " + os.environ.get("MOCK_TV_TOKEN", "tv-test")
            assert msg["service"] == "dns-resolver-checker" and msg["level"] in ("crit", "warn", "info")
            with open(LOG, "a", encoding="utf-8") as log:
                log.write(f"=== VISOR {msg['level']} silent={str(msg['silent']).lower()}\n{msg['text']}\n")
        self.send_response(code)
        self.end_headers()
        self.wfile.write(b'{"ok":true}' if code < 300 else b'{"ok":false}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/v1/send":
            self.visor(body)
            return
        text = urllib.parse.parse_qs(body).get("text", [""])[0]
        with open(LOG, "a", encoding="utf-8") as log:
            log.write(f"===\n{text}\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
