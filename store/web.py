"""Tiny HTTP toolkit on top of http.server: errors, a router, JSON bodies and validation."""

import json
import os
import re
import sys
import time
import traceback
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_BODY_BYTES = 1024 * 1024
MAX_SAFE_INT = 2**53 - 1


class HttpError(Exception):
    def __init__(self, status, message, details=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.details = details


def bad_request(message, details=None):
    return HttpError(400, message, details)


def not_found(what="Resource"):
    return HttpError(404, f"{what} not found")


class Router:
    def __init__(self):
        self._routes = []

    def route(self, method, pattern, access="public"):
        """Register a handler. access is 'public', 'user' or 'admin'. {name} matches one path segment."""
        regex = re.compile(re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "/?")

        def register(handler):
            self._routes.append((method, regex, access, handler))
            return handler

        return register

    def match(self, method, path):
        """(handler, access, params). Raises 404, or 405 if the path exists under other methods."""
        allowed = []
        for route_method, regex, access, handler in self._routes:
            found = regex.fullmatch(path)
            if not found:
                continue
            if route_method == method:
                return handler, access, {k: unquote(v) for k, v in found.groupdict().items()}
            allowed.append(route_method)
        if allowed:
            raise HttpError(405, f"Method {method} not allowed", {"allow": ", ".join(allowed)})
        raise not_found("Route")


class Request:
    """What a route handler receives."""

    def __init__(self, app, method, path, query, headers, body, ip):
        self.app = app
        self.db = app.db
        self.method = method
        self.path = path
        self.query = query
        self.headers = headers
        self.body = body
        self.ip = ip
        self.params = {}
        self.user = None


def parse_json_body(raw, content_type):
    if not raw:
        return {}
    if "application/json" not in (content_type or "").lower():
        raise HttpError(415, "Send JSON with Content-Type: application/json")

    def reject(_):
        raise ValueError("NaN and Infinity are not JSON")

    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=reject)
    except (ValueError, RecursionError):
        body = None
    if not isinstance(body, dict):
        raise bad_request("Request body is not a valid JSON object")
    return body


# -------------------------------------------------------------- validation --


def _check_text(value, rule):
    if not isinstance(value, str):
        return None, "must be a string"
    value = value.strip()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None, "contains invalid characters"
    if len(value) < rule.get("min", 0):
        return None, f"must be at least {rule['min']} characters"
    if "max" in rule and len(value) > rule["max"]:
        return None, f"must be at most {rule['max']} characters"
    if rule["type"] == "email" and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        return None, "must be a valid email"
    return value, None


def _check_int(value, rule):
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,16}", value):
        value = int(value)
    elif isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int) or isinstance(value, bool) or abs(value) > MAX_SAFE_INT:
        return None, "must be an integer"
    if "min" in rule and value < rule["min"]:
        return None, f"must be at least {rule['min']}"
    if "max" in rule and value > rule["max"]:
        return None, f"must be at most {rule['max']}"
    return value, None


def _check_bool(value, _rule):
    return (value, None) if isinstance(value, bool) else (None, "must be true or false")


_CHECKS = {"string": _check_text, "email": _check_text, "int": _check_int, "bool": _check_bool}


def validate(data, schema, partial=False):
    """Check data against a schema of field rules and return only the known fields.

    Rules: type ('string', 'email', 'int', 'bool'), required, min, max, enum, default.
    Text min/max are lengths, int min/max are values. With partial=True nothing is
    required and no defaults are filled in.
    """
    out, errors = {}, {}
    for field, rule in schema.items():
        value = data.get(field)
        if value is None or value == "":
            if not partial and "default" in rule:
                out[field] = rule["default"]
            elif not partial and rule.get("required"):
                errors[field] = "is required"
            continue
        value, error = _CHECKS[rule["type"]](value, rule)
        if error is None and "enum" in rule and value not in rule["enum"]:
            error = f"must be one of: {', '.join(rule['enum'])}"
        if error:
            errors[field] = error
        else:
            out[field] = value
    if errors:
        raise bad_request("Validation failed", errors)
    return out


def slugify(text):
    text = unicodedata.normalize("NFKD", text.lower())
    text = re.sub(r"[^\w\s-]", "", text, flags=re.ASCII).strip()
    return re.sub(r"[\s_-]+", "-", text)[:80] or "item"


# ------------------------------------------------------------------ server --


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Store"
    sys_version = ""
    timeout = 30
    wbufsize = 64 * 1024  # send headers and body together

    def _read_body(self):
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise HttpError(411, "Send a Content-Length header")
        length = self.headers.get("Content-Length", "0")
        if not re.fullmatch(r"[0-9]{1,18}", length):
            self.close_connection = True
            raise bad_request("Bad Content-Length header")
        if int(length) > MAX_BODY_BYTES:
            self.close_connection = True  # the rest of the body is never read
            raise HttpError(413, "Request body too large")
        return self.rfile.read(int(length))

    def _handle(self):
        started = time.perf_counter()
        extra = {}
        try:
            raw = self._read_body()
            url = urlsplit(self.path)
            status, body = self.server.app.dispatch(
                method=self.command,
                path=url.path,
                query=dict(parse_qsl(url.query, keep_blank_values=True)),
                headers=self.headers,
                raw_body=raw,
                ip=self.client_address[0],
            )
        except HttpError as err:
            status, body = err.status, {"error": err.message}
            if status == 405:
                extra["Allow"] = err.details["allow"]
            elif err.details:
                body["details"] = err.details
        except ConnectionError:
            self.close_connection = True
            return
        except Exception:
            traceback.print_exc()
            status, body = 500, {"error": "Internal server error"}
        self._send(status, body, extra)
        if os.environ.get("LOG_REQUESTS") == "1":
            ms = (time.perf_counter() - started) * 1000
            print(f"{self.command} {self.path} {status} {ms:.1f}ms", flush=True)

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _handle

    def _send(self, status, body, extra):
        payload = b"" if body is None else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in extra.items():
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def log_message(self, *args):
        pass  # _handle does its own logging


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    # On Windows this option would let a second server silently share the port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, app):
        super().__init__(address, Handler)
        self.app = app

    def handle_error(self, request, client_address):
        # A client hanging up mid-request is normal, not worth a traceback.
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)
