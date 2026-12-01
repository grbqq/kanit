"""Minimal, dependency-free HTTP client that records the exact wire exchange.

Every request kanit makes is captured as evidence: method, path, headers
(secrets redacted), body hash, response status, body hash and a short excerpt.
No redirects are followed, so the evidence matches what the target actually
returned.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import ssl
from urllib.parse import urlsplit

SECRET_HEADERS = {"cookie", "authorization", "x-api-key", "x-session", "set-cookie"}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def redact(value: str, keep: int = 6) -> str:
    """Never store a live credential; store a stable fingerprint instead."""
    digest = sha256_hex(value.encode("utf-8"))
    return "sha256:%s" % digest[:keep]


def _redact_headers(headers: dict) -> dict:
    out = {}
    for key, value in headers.items():
        if key.lower() in SECRET_HEADERS:
            out[key] = redact(value)
        else:
            out[key] = value
    return out


class Response:
    __slots__ = ("status", "reason", "headers", "body", "request")

    def __init__(self, status, reason, headers, body, request):
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body
        self.request = request

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self, limit: int = 4000) -> str:
        return self.body[:limit].decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    @property
    def body_sha256(self) -> str:
        return sha256_hex(self.body)

    def excerpt(self, limit: int = 300) -> str:
        text = self.text(limit * 2)
        return text[:limit]

    def evidence(self) -> dict:
        """The replayable, redacted description of this exchange."""
        return {
            "request": {
                "method": self.request["method"],
                "path": self.request["path"],
                "headers": self.request["headers"],
                "body_sha256": self.request["body_sha256"],
            },
            "response": {
                "status": self.status,
                "reason": self.reason,
                "content_type": self.headers.get("content-type", ""),
                "body_sha256": self.body_sha256,
                "excerpt": self.excerpt(),
            },
        }


class Client:
    def __init__(self, base_url: str, timeout: float = 5.0, headers: dict = None):
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https"):
            raise ValueError("target must be an http(s) URL, got: %r" % base_url)
        self.base_url = base_url.rstrip("/")
        self.scheme = parts.scheme
        self.host = parts.hostname or "127.0.0.1"
        self.port = parts.port
        self.prefix = parts.path.rstrip("/")
        self.timeout = timeout
        self.headers = {"User-Agent": "kanit/0.1", "Accept": "application/json"}
        if headers:
            self.headers.update(headers)
        self.cookies = {}

    # -- cookies ---------------------------------------------------------
    @property
    def cookie_header(self) -> str:
        return "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())

    def _store_cookies(self, header_values) -> None:
        for raw in header_values:
            first = raw.split(";", 1)[0]
            if "=" not in first:
                continue
            name, value = first.split("=", 1)
            name = name.strip()
            value = value.strip()
            if value:
                self.cookies[name] = value

    # -- requests --------------------------------------------------------
    def request(self, method, path, body=None, headers=None, json_body=None):
        if not path.startswith("/"):
            path = "/" + path
        full_path = self.prefix + path
        request_headers = dict(self.headers)
        request_headers.update(headers or {})

        payload = None
        if json_body is not None:
            payload = json.dumps(json_body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        elif isinstance(body, bytes):
            payload = body

        if self.cookies:
            request_headers["Cookie"] = self.cookie_header

        conn_cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": self.timeout}
        if self.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        conn = conn_cls(self.host, self.port, **kwargs)
        try:
            conn.request(method, full_path, body=payload, headers=request_headers)
            raw = conn.getresponse()
            response_body = raw.read()
            response_headers = {}
            for key in raw.headers.keys():
                values = raw.headers.get_all(key) or []
                response_headers[key.lower()] = ", ".join(values)
            self._store_cookies(raw.headers.get_all("Set-Cookie") or [])
            status, reason = raw.status, raw.reason
        finally:
            conn.close()

        request_record = {
            "method": method,
            "path": full_path,
            "headers": _redact_headers(request_headers),
            "body_sha256": sha256_hex(payload) if payload else sha256_hex(b""),
        }
        return Response(status, reason, response_headers, response_body, request_record)

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)
