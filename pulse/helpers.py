"""Shared utilities used by both the web layer and the monitoring engine.

These live here (not in routes or the engine) so the two can never import each
other: `routes -> helpers <- engine`.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import timedelta

from .extensions import db, utcnow
from .models import Event

#: Largest subnet Pulse will materialise. A /16 is 65,534 rows; anything bigger
#: is a typo or an attempt to exhaust the database.
MAX_HOSTS = 4096

_HEX_COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")


def form_bool(value) -> bool:
    """Parse an HTML form/JSON boolean.

    Checkboxes post ``"on"`` when checked and are absent when not, but a hidden
    field or an API caller may send ``"0"``/``"false"``, which are truthy strings.
    """
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y", "t")


def clamp_int(value, default: int, minimum: int = 1, maximum: int = 86_400) -> int:
    """Coerce to int inside [minimum, maximum], falling back to `default`."""
    if isinstance(value, bool):
        return default
    try:
        if isinstance(value, float):
            number = int(value)
        else:
            number = int(str(value).strip())
    except (TypeError, ValueError, AttributeError):
        return default
    return max(minimum, min(maximum, number))


def valid_color(value, default: str = "#3b82f6") -> str:
    """Accept only a literal hex colour; reject anything else (CSS injection)."""
    if isinstance(value, str) and _HEX_COLOR.match(value.strip()):
        return value.strip()
    return default


def truncate(value, limit: int) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_headers(text) -> dict | None:
    """Parse a JSON object of HTTP headers; return None if unusable."""
    if not text or not str(text).strip():
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    return {str(k): str(v) for k, v in parsed.items()}


def ip_sort_key(address: str) -> tuple:
    """Sort key that tolerates mixed IPv4/IPv6 and junk.

    Comparing ``int(ip_address(a))`` across versions raises TypeError, and a
    malformed row would raise ValueError and 500 the whole IPAM page.
    """
    try:
        addr = ipaddress.ip_address(str(address).strip())
    except (ValueError, TypeError):
        return (2, 0, str(address))
    return (addr.version, int(addr), "")


def normalize_network(raw: str) -> ipaddress._BaseNetwork:
    """Validate a CIDR string and enforce ``MAX_HOSTS``.

    Raises ValueError with a message suitable for showing to the user.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("Network is required")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"{text!r} is not a valid network (expected e.g. 10.0.0.0/24)") from None
    if net.version != 4:
        raise ValueError("Only IPv4 subnets are supported")
    hosts = host_count(net)
    if hosts == 0:
        raise ValueError("Network has no usable host addresses")
    if hosts > MAX_HOSTS:
        raise ValueError(
            f"Network is too large ({hosts:,} hosts); the limit is {MAX_HOSTS:,} "
            f"(a /20 or smaller)"
        )
    return net


def host_count(net) -> int:
    return max(0, net.num_addresses - 2)


def iter_hosts(net):
    return net.hosts()


def add_event(
    source: str,
    status: str,
    *,
    name: str | None = None,
    group_name: str | None = None,
    message: str | None = None,
    dedupe_minutes: int = 0,
) -> Event | None:
    """Append an Event, optionally suppressing a repeat of the same line.

    v0.3.2 appended an "SSL certificate expires in N days" Event on every single
    check, which is why the dashboard screenshot shows the same alert eight
    times a minute apart. Pass ``dedupe_minutes`` for alert-style events: an
    identical (source, name, status, message) row newer than the window
    suppresses the insert and returns None.
    """
    name = truncate(name, 250) if name is not None else None
    group_name = truncate(group_name, 128) if group_name is not None else None
    message = truncate(message, 1000) if message is not None else None
    now = utcnow()

    if dedupe_minutes > 0:
        cutoff = now - timedelta(minutes=dedupe_minutes)
        duplicate = (
            db.session.query(Event.id)
            .filter(
                Event.source == source,
                Event.name.is_(None) if name is None else Event.name == name,
                Event.status == status,
                Event.message.is_(None) if message is None else Event.message == message,
                Event.timestamp >= cutoff,
            )
            .first()
        )
        if duplicate is not None:
            return None

    event = Event(
        timestamp=now,
        source=source,
        status=status,
        name=name,
        group_name=group_name,
        message=message,
    )
    db.session.add(event)
    return event
