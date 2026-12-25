"""Browser-based OAuth-style /authorize helper for Sampler Hub Python clients."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import threading
from typing import Sequence
import urllib.parse
import webbrowser


@dataclass
class AuthorizeResult:
    hub: dict
    scopes: list[str]
    profile: dict | None
    mode: str
    link: str | None = None


async def authorize(
    client,
    *,
    opera_url: str = "https://chat.maestroai.company",
    name: str = "Sampler Client",
    kind: str = "client",
    scopes: Sequence[str] = ("providers",),
    app_id: str | None = None,
    icon: str | None = None,
    timeout: float = 180.0,
    open_browser: bool = True,
) -> AuthorizeResult:
    parsed = urllib.parse.urlparse(opera_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid opera_url: {opera_url}")
    opera_origin = f"{parsed.scheme}://{parsed.netloc}"
    allowed_origins = {opera_origin}
    if opera_origin in {"https://chat.maestroai.company", "https://beta.chat.maestroai.company"}:
        allowed_origins.update({"https://chat.maestroai.company", "https://beta.chat.maestroai.company"})

    nonce = secrets.token_urlsafe(16)
    done = threading.Event()
    result_box: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def _cors(self) -> None:
            #pin cors to allowed opera origins
            req_origin = self.headers.get("Origin")
            allow_origin = req_origin if req_origin in allowed_origins else opera_origin
            self.send_header("Access-Control-Allow-Origin", allow_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            #allow pna requests from https origin
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self) -> None:
            if self.path != "/callback":
                self.send_response(404)
                self._cors()
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            if data.get("state") != nonce:
                self.send_response(403)
                self._cors()
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":false,"error":"invalid state"}')
                return
            result_box["data"] = data
            done.set()
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        payload = {
            "name": name,
            "kind": kind,
            "appId": app_id,
            "scopes": list(scopes),
            "deviceId": client.device_id(),
            "port": port,
            "state": nonce,
        }
        if icon is not None:
            payload["icon"] = icon
        encoded = (
            base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
            .decode("ascii")
            .rstrip("=")
        )
        url = f"{opera_url.rstrip('/')}/authorize#{encoded}"
        if open_browser:
            webbrowser.open(url)

        if not await asyncio.to_thread(done.wait, timeout):
            raise TimeoutError("Timed out waiting for authorization in browser.")
    finally:
        server.shutdown()
        server.server_close()

    data = result_box.get("data") or {}
    if not data.get("ok"):
        raise RuntimeError(data.get("error") or "Authorization refused")

    return AuthorizeResult(
        hub=data.get("hub") or {},
        scopes=list(data.get("scopes") or []),
        profile=data.get("profile"),
        mode=str(data.get("mode") or "authorized"),
        link=data.get("link"),
    )
