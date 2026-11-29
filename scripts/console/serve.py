import json
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen


CONSOLE_DIRECTORY = Path(os.environ.get("OSHA_CONSOLE_DIRECTORY", "/app/console"))
API_PROXY_TARGET = os.environ.get(
    "OSHA_API_PROXY_TARGET", "http://127.0.0.1:8088"
).rstrip("/")
API_PROXY_TIMEOUT = float(os.environ.get("OSHA_API_PROXY_TIMEOUT_SECONDS", "30"))
MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class ConsoleHandler(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(CONSOLE_DIRECTORY), **kwargs)

    def do_GET(self):
        if self._is_api_request():
            self._proxy_api_request()
            return

        request_path = urlsplit(self.path).path
        if not Path(self.translate_path(request_path)).is_file() and not Path(
            request_path
        ).suffix:
            self.path = "/index.html"
        super().do_GET()

    def do_HEAD(self):
        if self._is_api_request():
            self._proxy_api_request()
            return
        super().do_HEAD()

    def do_POST(self):
        self._proxy_or_reject()

    def do_PUT(self):
        self._proxy_or_reject()

    def do_PATCH(self):
        self._proxy_or_reject()

    def do_DELETE(self):
        self._proxy_or_reject()

    def do_OPTIONS(self):
        self._proxy_or_reject()

    def _is_api_request(self):
        path = urlsplit(self.path).path
        return path == "/api" or path.startswith("/api/") or path == "/health"

    def _proxy_or_reject(self):
        if self._is_api_request():
            self._proxy_api_request()
            return
        self.send_error(405, "Method not allowed")

    def _proxy_api_request(self):
        content_length = self.headers.get("Content-Length")
        try:
            body_length = int(content_length) if content_length else 0
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        if body_length > MAX_PROXY_BODY_BYTES:
            self.send_error(413, "Request body too large")
            return

        body = self.rfile.read(body_length) if body_length else None
        parsed_path = urlsplit(self.path)
        upstream_path = urlunsplit(("", "", parsed_path.path, parsed_path.query, ""))
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in HOP_BY_HOP_HEADERS
            and name.lower() not in {"host", "content-length"}
        }
        headers["Host"] = "localhost"
        request = Request(
            f"{API_PROXY_TARGET}{upstream_path}",
            data=body,
            headers=headers,
            method=self.command,
        )

        try:
            with urlopen(request, timeout=API_PROXY_TIMEOUT) as response:
                self._send_upstream_response(response)
        except HTTPError as error:
            self._send_upstream_response(error)
        except (URLError, TimeoutError, OSError) as error:
            self.log_error("OSHA API proxy request failed: %s", error)
            response_body = json.dumps(
                {"detail": "OSHA API is unavailable"}
            ).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response_body)

    def _send_upstream_response(self, response):
        self.send_response(response.status)
        for name, value in response.headers.items():
            if name.lower() not in HOP_BY_HOP_HEADERS:
                self.send_header(name, value)
        self.end_headers()

        if self.command != "HEAD":
            response_body = response.read()
            if response_body:
                self.wfile.write(response_body)


def main():
    host = os.environ.get("OSHA_CONSOLE_HOST", "0.0.0.0")
    port = int(os.environ.get("OSHA_CONSOLE_PORT", "5723"))
    server = ThreadingHTTPServer((host, port), ConsoleHandler)
    server.daemon_threads = True
    print(f"OSHA Console listening on {host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
