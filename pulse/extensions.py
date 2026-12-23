"""Pulse — Flask extensions and UTC helpers.

Kept separate from the app factory so models, engine and routes can all import
`db` without a circular import.
"""
from __future__ import annotations

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow() -> datetime:
    """Naive UTC 'now'.

    The database stores naive UTC timestamps (that is what SQLite + the v0.3.2
    schema already hold), so every time value in Pulse stays naive-UTC and is
    never mixed with an aware datetime. This replaces the deprecated
    ``datetime.utcnow()`` (removed in Python 3.12+ guidance) with one helper.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def as_naive_utc(value: datetime | None) -> datetime | None:
    """Coerce an aware datetime (e.g. from a TLS cert or whois) to naive UTC."""
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value
