"""Validate and redact operator-supplied HTTP exchange evidence without I/O."""

import hashlib
from urllib.parse import urlsplit, urlunsplit

from core.validators import is_target_in_scope


_METHODS = {"GET", "HEAD", "OPTIONS"}
_SAFE_HEADERS = {"accept", "cache-control", "content-length", "content-type", "date", "server"}
_MAX_BODY_BYTES = 65536


class HttpEvidenceError(ValueError):
    """An imported exchange is invalid or outside the captured session scope."""


def _body_metadata(value):
    if value is None:
        raw = b""
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raise HttpEvidenceError("HTTP bodies must be text or null")
    if len(raw) > _MAX_BODY_BYTES:
        raise HttpEvidenceError("HTTP body exceeds the import limit")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _safe_headers(value):
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 64:
        raise HttpEvidenceError("HTTP headers must be a bounded object")
    result = {}
    for name, content in value.items():
        if (not isinstance(name, str) or len(name) > 128
                or not isinstance(content, str) or len(content) > 2048
                or any(ord(char) < 32 and char != "\t" for char in name + content)):
            raise HttpEvidenceError("Invalid HTTP header")
        normalized = name.strip().lower()
        if normalized in _SAFE_HEADERS:
            result[normalized] = content.strip()
    return result


def normalize_http_exchange(document, scope_allowlist):
    """Return a safe, metadata-only projection of a captured exchange.

    Only read-oriented methods are accepted. Query strings, fragments, cookies,
    authorization headers, and raw bodies are deliberately not retained.
    """
    if not isinstance(document, dict) or set(document) != {"request", "response"}:
        raise HttpEvidenceError("Expected exactly request and response objects")
    request, response = document["request"], document["response"]
    if (not isinstance(request, dict) or set(request) - {"method", "url", "headers", "body"}
            or not isinstance(response, dict) or set(response) - {"status", "headers", "body"}):
        raise HttpEvidenceError("Invalid HTTP exchange structure")
    method = request.get("method")
    if not isinstance(method, str) or method.upper() not in _METHODS:
        raise HttpEvidenceError("Only GET, HEAD, and OPTIONS exchanges can be imported")
    url = request.get("url")
    if not isinstance(url, str) or len(url) > 4096 or any(ord(char) < 32 for char in url):
        raise HttpEvidenceError("Invalid HTTP request URL")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise HttpEvidenceError("Invalid HTTP request URL") from None
    if (parsed.scheme.lower() not in {"http", "https"} or not host or parsed.username
            or parsed.password or not is_target_in_scope(host, scope_allowlist)):
        raise HttpEvidenceError("HTTP evidence target is not an in-scope HTTP(S) origin")
    if port is not None and not 1 <= port <= 65535:
        raise HttpEvidenceError("Invalid HTTP request port")
    status = response.get("status")
    if type(status) is not int or not 100 <= status <= 599:
        raise HttpEvidenceError("Invalid HTTP response status")
    path = parsed.path or "/"
    if len(path) > 2048 or any(ord(char) < 32 for char in path):
        raise HttpEvidenceError("Invalid HTTP request path")
    origin = urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))
    return {
        "version": 1,
        "capture": "operator_imported_http_exchange",
        "request": {
            "method": method.upper(),
            "url": origin,
            "headers": _safe_headers(request.get("headers")),
            "body": _body_metadata(request.get("body")),
        },
        "response": {
            "status": status,
            "headers": _safe_headers(response.get("headers")),
            "body": _body_metadata(response.get("body")),
        },
    }
