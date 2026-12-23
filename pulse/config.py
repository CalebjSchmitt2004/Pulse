"""Pulse configuration.

Every knob can be overridden from the environment with a ``PULSE_`` prefix so
one image runs unchanged under Docker, systemd or pytest (D3/D4):

``PULSE_SECRET_KEY``            session signing key (B2 — never hardcoded)
``PULSE_DATABASE_URI``          full SQLAlchemy URL
``PULSE_DATABASE``              sqlite file path (shorthand)
``PULSE_HOST`` / ``PULSE_PORT`` bind address for ``python -m pulse``
``PULSE_ENGINE_ENABLED``        start the background engine (default on)
``PULSE_CSRF_ENABLED``          CSRF enforcement (tests turn it off)
``PULSE_MAX_CONTENT_LENGTH``    request body cap, in bytes

Nothing here touches the network, the filesystem or the database at import
time; resolution happens inside :func:`pulse.create_app`.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

#: Version string shown in the sidebar footer and returned by /healthz.
APP_VERSION = "v0.4.0"

_TRUTHY = {"1", "true", "yes", "on", "y", "t"}
_FALSY = {"0", "false", "no", "off", "n", "f", "-"}


def env_bool(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable, tolerating ``"0"``/``"false"``."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    text = raw.strip().lower()
    if text in _TRUTHY:
        return True
    if text in _FALSY or not text:
        return False
    return default


def env_int(name: str, default: int, minimum: int = 1, maximum: int = 65535) -> int:
    """Read an int environment variable, clamped into ``[minimum, maximum]``."""
    raw = os.environ.get(name)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


class Config:
    """Default application configuration.

    Pass a subclass to :func:`pulse.create_app` to override any attribute; the
    ``PULSE_*`` environment variables then win over the class attributes.
    """

    APP_VERSION = APP_VERSION

    #: Resolved in ``create_app``: env var, then this value, then instance path.
    SQLALCHEMY_DATABASE_URI = None
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    #: Resolved in ``create_app`` (env var, configured value, generated file).
    SECRET_KEY = None

    PULSE_CSRF_ENABLED = True
    PULSE_ENGINE_ENABLED = True
    PULSE_HOST = "0.0.0.0"
    PULSE_PORT = 8080

    #: Guard against oversized POSTs (a /8 subnet body, an upload mistake…).
    MAX_CONTENT_LENGTH = 8 * 1024 * 1024
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"


def default_database_uri(instance_path: str) -> str:
    """Absolute ``sqlite:///`` URL inside the Flask instance folder."""
    return "sqlite:///" + os.path.join(str(instance_path), "ipam_uptime.db")


def env_database_uri() -> str | None:
    """Resolve the database URL from the environment, if set.

    ``PULSE_DB_PATH`` is the documented spelling (README, Dockerfile) and wins.
    ``PULSE_DATABASE_URI`` and ``PULSE_DATABASE`` are accepted as aliases so an
    existing deployment or a test fixture written against either keeps working.
    """
    for name in ("PULSE_DATABASE_URI", "PULSE_DATABASE"):
        raw_uri = os.environ.get(name, "").strip()
        if raw_uri:
            return raw_uri if "://" in raw_uri else _sqlite_url(raw_uri)

    raw_path = os.environ.get("PULSE_DB_PATH", "").strip()
    if not raw_path:
        return None
    return _sqlite_url(raw_path)


def _sqlite_url(raw_path: str) -> str:
    if "://" in raw_path:
        return raw_path
    if raw_path == ":memory:":
        return "sqlite://"
    return "sqlite:///" + os.path.abspath(os.path.expanduser(raw_path))


def _chmod_600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - best effort on odd filesystems
        pass


def resolve_secret_key(configured: str | None, instance_path: str) -> str:
    """Return the session signing key (B2).

    Order: ``PULSE_SECRET_KEY`` environment variable, then an explicit value on
    the config object (used by tests), then a generated key persisted to
    ``instance/secret_key`` with mode ``0600`` so sessions survive restarts.
    """
    from_env = os.environ.get("PULSE_SECRET_KEY", "").strip()
    if from_env:
        return from_env

    if configured is not None and str(configured).strip():
        return str(configured).strip()

    path = Path(str(instance_path)) / "secret_key"
    try:
        if path.is_file():
            existing = path.read_text(encoding="utf-8").strip()
            if len(existing) >= 16:
                _chmod_600(path)
                return existing
    except OSError:
        pass

    value = secrets.token_urlsafe(48)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(value)
        _chmod_600(path)
    except OSError:
        # Read-only filesystem: fall back to a per-process key rather than
        # refusing to boot. Sessions simply do not survive a restart.
        pass
    return value


def apply_env_overrides(app) -> None:
    """Apply ``PULSE_*`` environment overrides on top of the config object."""
    app.config["PULSE_CSRF_ENABLED"] = env_bool(
        "PULSE_CSRF_ENABLED", bool(app.config.get("PULSE_CSRF_ENABLED", True))
    )
    app.config["PULSE_ENGINE_ENABLED"] = env_bool(
        "PULSE_ENGINE_ENABLED", bool(app.config.get("PULSE_ENGINE_ENABLED", True))
    )

    host = os.environ.get("PULSE_HOST", "").strip()
    if host:
        app.config["PULSE_HOST"] = host

    if os.environ.get("PULSE_PORT", "").strip():
        app.config["PULSE_PORT"] = env_int(
            "PULSE_PORT", int(app.config.get("PULSE_PORT") or 5000), 1, 65535
        )

    if os.environ.get("PULSE_MAX_CONTENT_LENGTH", "").strip():
        app.config["MAX_CONTENT_LENGTH"] = env_int(
            "PULSE_MAX_CONTENT_LENGTH",
            int(app.config.get("MAX_CONTENT_LENGTH") or 8 * 1024 * 1024),
            1024,
            1 << 30,
        )
