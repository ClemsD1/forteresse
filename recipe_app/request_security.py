from urllib.parse import urlsplit

from flask import abort, request


def _origin_key(origin):
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        return None
    effective_port = port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme.lower(), parsed.hostname.lower(), effective_port


def register_request_security(app):
    @app.after_request
    def add_security_headers(response):
        style_policy = "style-src 'self'"
        if request.endpoint == "docs.swagger_docs":
            style_policy += " 'unsafe-inline'"
        response.headers.setdefault(
            "Content-Security-Policy",
            f"default-src 'self'; img-src 'self' data:; {style_policy}; "
            "script-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    @app.before_request
    def verify_request_origin():
        if request.method not in app.config["WTF_CSRF_METHODS"]:
            return
        origin = request.headers.get("Origin")
        if origin is None:
            return
        expected_origin = app.config["PUBLIC_ORIGIN"] or request.host_url
        if _origin_key(origin) != _origin_key(expected_origin):
            abort(403)
