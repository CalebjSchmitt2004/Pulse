"""Pulse — application factory.

Run with ``wsgi.py`` (gunicorn/uwsgi) or ``python -m pulse`` (dev server). The
factory deliberately does **not** start the monitoring thread (D3): tests import
:func:`create_app` and get an app with no background activity, while ``wsgi.py``
calls ``pulse.monitor_engine.start_engine(app)`` explicitly.

Everything security-relevant lives here rather than in the routes:

* B2 — the session key comes from ``PULSE_SECRET_KEY`` or a generated key in
  ``instance/secret_key`` (mode 0600); it is never hardcoded in the source.
* B4 — CSRF is enforced in ``before_request`` for every unsafe method, reading
  ``X-CSRF-Token`` then the ``csrf_token`` form field.
* A6 / D3 — migrations run from the resolved database URI, before ``create_all``.
* D4 — bind address and port come from the environment.
"""
from __future__ import annotations

import hmac
import html
from pathlib import Path
import logging
import mimetypes
import os
import secrets
import sys
import threading
from datetime import datetime
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    request,
    session,
)
from werkzeug.exceptions import HTTPException

from .config import (
    APP_VERSION,
    Config,
    apply_env_overrides,
    default_database_uri,
    env_database_uri,
    resolve_secret_key,
)
from .extensions import db
from .models import DEFAULT_SETTINGS, Setting

__all__ = ["create_app", "get_engine_state", "csrf_token", "main"]

log = logging.getLogger("pulse")

CSRF_HEADER = "X-CSRF-Token"
CSRF_FIELD = "csrf_token"
CSRF_ERROR = "CSRF token missing or invalid"

#: Methods that never mutate state, therefore never need a token.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

#: Cache lifetime for hashed/static assets (one year, immutable).
STATIC_MAX_AGE = 60 * 60 * 24 * 365

_ENGINE_THREAD_NAMES = ("pulse-engine", "pulse-monitor-engine")

#: Fallback engine state used when ``monitor_engine`` is absent (unit tests, CI).
_engine_state: dict[str, Any] = {"running": False, "last_tick": None, "last_error": None}


# ---------------------------------------------------------------------------
# engine state
# ---------------------------------------------------------------------------
def update_engine_state(**fields: Any) -> dict[str, Any]:
    """Record engine state; called by ``monitor_engine`` if it wants to share it."""
    for key in ("running", "last_tick", "last_error"):
        if key in fields:
            _engine_state[key] = fields[key]
    return get_engine_state()


def _isoformat(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return str(value)


def _engine_module() -> Any | None:
    """The engine module if it has already been imported, else ``None``.

    Importing it here would be a side effect during ``create_app`` that tests
    must not have to pay for, so only look in ``sys.modules``.
    """
    return sys.modules.get("pulse.monitor_engine")


def get_engine_state() -> dict:
    """Return ``{"running": bool, "last_tick": iso|None, "last_error": str|None}``.

    Mirrors state published by the engine module (either ``get_engine_state()``,
    ``engine_state()`` or a module-level ``STATE`` dict) on top of the fallback
    kept here, so the health endpoint is correct whether or not the engine
    package is installed.
    """
    state: dict[str, Any] = dict(_engine_state)

    module = _engine_module()
    if module is not None:
        for attr in ("get_engine_state", "engine_state", "state"):
            candidate = getattr(module, attr, None)
            if callable(candidate):
                try:
                    value = candidate()
                except Exception:  # pragma: no cover - defensive
                    value = None
                if isinstance(value, dict):
                    state.update({k: v for k, v in value.items() if v is not None or k == "last_error"})
                break
            if isinstance(candidate, dict):
                state.update(candidate)
                break

    if not state.get("running"):
        try:
            for thread in threading.enumerate():
                if thread.is_alive() and thread.name in _ENGINE_THREAD_NAMES:
                    state["running"] = True
                    break
        except Exception:  # pragma: no cover - defensive
            pass

    return {
        "running": bool(state.get("running")),
        "last_tick": _isoformat(state.get("last_tick")),
        "last_error": None if state.get("last_error") is None else str(state["last_error"]),
    }


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
def generate_csrf_token() -> str:
    """Return the per-session CSRF token, creating it on first use."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return str(token)


def csrf_token() -> str:
    """Template helper (``{{ csrf_token() }}``); blank outside a request."""
    try:
        return generate_csrf_token()
    except RuntimeError:  # pragma: no cover - render outside a request
        return ""


def _csrf_tokens_match(submitted: Any, expected: Any) -> bool:
    if not submitted or not expected:
        return False
    try:
        return hmac.compare_digest(str(submitted), str(expected))
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return False


def wants_json_response() -> bool:
    """Response convention (contract §5): JSON body or ``X-Requested-With``."""
    if request.is_json:
        return True
    return (request.headers.get("X-Requested-With") or "").strip().lower() == "xmlhttprequest"


def wants_json_error() -> bool:
    """Error convention: also treat ``/api/*`` and ``Accept: application/json`` as JSON."""
    if wants_json_response():
        return True
    if request.path.startswith("/api/"):
        return True
    try:
        return request.accept_mimetypes.best == "application/json"
    except Exception:  # pragma: no cover - defensive
        return False


# ---------------------------------------------------------------------------
# filters
# ---------------------------------------------------------------------------
def _format_datetime(value: Any, fmt: str) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.strftime(fmt)
    return str(value)


def filter_dt(value: Any) -> str:
    """``{{ ts|dt }}`` → ``2026-01-31 14:05:09``."""
    return _format_datetime(value, "%Y-%m-%d %H:%M:%S")


def filter_dt_short(value: Any) -> str:
    """``{{ ts|dt_short }}`` → ``2026-01-31 14:05``."""
    return _format_datetime(value, "%Y-%m-%d %H:%M")


def filter_human_ms(value: Any) -> str:
    """``{{ ms|human_ms }}`` → ``54ms`` / ``35.35ms`` / ``N/A``."""
    if value is None:
        return "N/A"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "N/A"
    if number != number or number in (float("inf"), float("-inf")):  # NaN/inf
        return "N/A"
    rounded = round(number, 2)
    if rounded == int(rounded):
        return f"{int(rounded)}ms"
    return f"{rounded:.2f}ms"


# ---------------------------------------------------------------------------
# error pages
# ---------------------------------------------------------------------------
_ERROR_TITLES = {
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
}

_ERROR_HTML = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{code} {title} | Pulse</title>
<style>
  :root {{ color-scheme: dark; --bg:#16181d; --surface:#1d2027; --text:#e6e8ee;
           --muted:#8b92a8; --border:#2a2e37; --primary:#3b82f6; }}
  body {{ margin:0; min-height:100vh; display:flex; align-items:center;
          justify-content:center; background:var(--bg); color:var(--text);
          font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
  .card {{ background:var(--surface); border:1px solid var(--border); border-radius:14px;
           padding:28px 32px; max-width:520px; text-align:center; }}
  .code {{ font-size:2.5rem; font-weight:700; color:var(--primary); }}
  h1 {{ font-size:1.1rem; margin:6px 0 10px; font-weight:600; }}
  p {{ margin:0 0 18px; color:var(--muted); font-size:0.92rem; line-height:1.5; }}
  a {{ display:inline-block; padding:8px 16px; border-radius:8px; border:1px solid var(--border);
       color:var(--text); text-decoration:none; font-size:0.9rem; }}
  a:hover {{ border-color:var(--primary); }}
</style>
</head>
<body>
  <div class="card">
    <div class="code">{code}</div>
    <h1>{title}</h1>
    <p>{message}</p>
    <a href="/">Back to dashboard</a>
  </div>
</body>
</html>
"""


def error_page(code: int, message: str | None = None) -> Response:
    title = _ERROR_TITLES.get(code, "Error")
    body = message or title
    return Response(
        _ERROR_HTML.format(code=code, title=html.escape(title), message=html.escape(body)),
        status=code,
        mimetype="text/html",
    )


def _register_error_handlers(app: Flask) -> None:
    def _handle(error: HTTPException) -> Response:
        code = int(getattr(error, "code", 500) or 500)
        if code >= 500:
            app.logger.error("Unhandled error %s: %s", code, error)
        description = str(getattr(error, "description", "") or "")
        title = _ERROR_TITLES.get(code, "Error")
        if wants_json_error():
            body = {"error": description if description and description != title else title}
            if code == 405:
                valid = getattr(error, "valid_methods", None)
                if valid:
                    body["allowed"] = list(valid)
            return jsonify(body), code
        response = error_page(code, getattr(error, "description", None))
        if code == 405:
            valid = getattr(error, "valid_methods", None)
            if valid:
                response.headers["Allow"] = ", ".join(valid)
        return response

    for code in (400, 403, 404, 405, 413, 429, 500):
        app.register_error_handler(code, _handle)

    def _handle_uncaught(error: Exception) -> Response:
        app.logger.exception("Unhandled exception: %s", error)
        if wants_json_error():
            return jsonify({"error": "Internal Server Error"}), 500
        return error_page(500)

    app.register_error_handler(Exception, _handle_uncaught)


# ---------------------------------------------------------------------------
# CSRF hook
# ---------------------------------------------------------------------------
def _submitted_csrf_token() -> str | None:
    header = request.headers.get(CSRF_HEADER)
    if header:
        return header
    if request.method in SAFE_METHODS:
        return None
    try:
        form_token = request.form.get(CSRF_FIELD)
    except Exception:  # pragma: no cover - unparsable body
        form_token = None
    if form_token:
        return form_token
    try:
        payload = request.get_json(silent=True)
    except Exception:  # pragma: no cover - defensive
        payload = None
    if isinstance(payload, dict):
        for key in (CSRF_FIELD, "_csrf", "csrf"):
            if payload.get(key):
                return str(payload[key])
    return None


def _register_csrf(app: Flask) -> None:
    @app.before_request
    def _csrf_protect():  # pragma: no cover - exercised through the app
        if request.method in SAFE_METHODS:
            # Make sure the token the templates publish already exists.
            if not session.get("_csrf_token"):
                generate_csrf_token()
            return None

        if not app.config.get("PULSE_CSRF_ENABLED", True):
            return None

        expected = session.get("_csrf_token")
        submitted = _submitted_csrf_token()
        if _csrf_tokens_match(submitted, expected):
            return None

        # Decide by *how the request arrived*, not by its path. A browser form
        # post to /api/... must get a flash + redirect; only a JSON body or an
        # XHR should see {"error": ...}. Using wants_json_error() here dumped
        # raw JSON into the browser window when a form's token was missing.
        if wants_json_response():
            return jsonify({"error": CSRF_ERROR}), 400
        flash(CSRF_ERROR, "error")
        return redirect(request.referrer or "/", code=303)


# ---------------------------------------------------------------------------
# headers
# ---------------------------------------------------------------------------
def _register_after_request(app: Flask) -> None:
    @app.after_request
    def _security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/static/") and response.status_code == 200:
            response.headers["Cache-Control"] = f"public, max-age={STATIC_MAX_AGE}, immutable"
        return response


# ---------------------------------------------------------------------------
# database bootstrap
# ---------------------------------------------------------------------------
def _seed_defaults() -> None:
    existing = {row.key for row in db.session.query(Setting.key).all()}
    changed = False
    for key, value in DEFAULT_SETTINGS.items():
        if key not in existing:
            db.session.add(Setting(key=key, value=str(value)))
            changed = True
    if changed:
        db.session.commit()


def _initialise_database(app: Flask) -> None:
    """Migrate, create and seed — in that order, inside an app context (A6/D3)."""
    from . import migrate as migrate_module

    with app.app_context():
        try:
            migrate_module.run_migrations(config=dict(app.config))
        except Exception:  # pragma: no cover - migration never breaks boot
            app.logger.exception("Database migration failed; continuing")
        db.create_all()
        try:
            _seed_defaults()
        except Exception:  # pragma: no cover - defensive
            db.session.rollback()
            app.logger.exception("Could not seed default settings")


# ---------------------------------------------------------------------------
# factory
# ---------------------------------------------------------------------------
def create_app(config_object: type | None = None) -> Flask:
    """Build a configured :class:`flask.Flask` app. Never starts the engine."""
    # Templates and static files live at the repository root, next to the
    # package (matching the v0.3.2 layout), not inside pulse/.
    package_dir = Path(__file__).resolve().parent
    project_root = package_dir.parent
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder=str(project_root / "templates"),
        static_folder=str(project_root / "static"),
        static_url_path="/static",
    )

    try:
        os.makedirs(app.instance_path, exist_ok=True)
    except OSError:  # pragma: no cover - read-only filesystem
        app.logger.warning("Instance directory is not writable: %s", app.instance_path)

    app.config.from_object(Config)
    if config_object is not None:
        app.config.from_object(config_object)

    app.config["INSTANCE_PATH"] = app.instance_path
    apply_env_overrides(app)

    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        app.config["SQLALCHEMY_DATABASE_URI"] = env_database_uri() or default_database_uri(
            app.instance_path
        )

    app.config["SECRET_KEY"] = resolve_secret_key(
        app.config.get("SECRET_KEY"), app.instance_path
    )
    app.config.setdefault("APP_VERSION", APP_VERSION)

    db.init_app(app)

    app.jinja_env.filters["dt"] = filter_dt
    app.jinja_env.filters["dt_short"] = filter_dt_short
    app.jinja_env.filters["human_ms"] = filter_human_ms
    # Serve .js/.css with the right type even on a minimal container.
    mimetypes.add_type("application/javascript", ".js")
    mimetypes.add_type("text/css", ".css")

    @app.context_processor
    def _inject_globals() -> dict[str, Any]:
        return {
            "app_version": app.config.get("APP_VERSION", APP_VERSION),
            "csrf_token": csrf_token,
        }

    _register_csrf(app)
    _register_after_request(app)
    _register_error_handlers(app)

    _initialise_database(app)

    from .routes import register_routes

    register_routes(app)

    app.logger.info(
        "Pulse %s ready (db=%s, csrf=%s, engine=%s)",
        app.config["APP_VERSION"],
        app.config.get("SQLALCHEMY_DATABASE_URI"),
        bool(app.config.get("PULSE_CSRF_ENABLED")),
        bool(app.config.get("PULSE_ENGINE_ENABLED")),
    )
    return app


# ---------------------------------------------------------------------------
# dev server entry point (``python -c "from pulse import main; main()"``)
# ---------------------------------------------------------------------------
def main() -> None:  # pragma: no cover - starts a blocking server
    """Run the development server on ``PULSE_HOST``/``PULSE_PORT`` (D4)."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app = create_app()
    if app.config.get("PULSE_ENGINE_ENABLED", True):
        try:
            from .monitor_engine import start_engine

            start_engine(app)
        except Exception:
            app.logger.exception("Could not start the monitoring engine")
    app.run(
        debug=False,
        host=app.config.get("PULSE_HOST", "0.0.0.0"),
        port=int(app.config.get("PULSE_PORT", 8080)),
        use_reloader=False,
    )
