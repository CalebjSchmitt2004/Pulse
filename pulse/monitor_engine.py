"""Pulse — background monitoring engine and per-check execution.

This module owns everything that touches the network on a schedule: the
scheduler thread, single monitor checks, subnet scans and retention pruning.

It publishes exactly the surface the web layer calls (CONTRACT §6)::

    start_engine(app) -> threading.Thread | None
    stop_engine() -> None
    engine_loop(app) -> None
    run_single_check(app, monitor_id) -> dict | None
    run_single_subnet_scan(app, subnet_id) -> dict | None
    prune_old_checks(app) -> {"checks": n, "events": n}
    engine_state() -> {"running": bool, "last_tick": iso|None, "last_error": str|None}

Audit items closed here:

* **A1** — ``Subnet`` is imported (v0.3.2 forgot it, so the scheduler raised
  ``NameError`` on its first tick) and every loop iteration is wrapped in
  ``try/except`` that records ``last_error`` and keeps the thread alive.
* **A3** — group names are resolved with an iterative walk that stops at a
  depth limit, so a cycle written by v0.3.2 cannot recurse forever.
* **A4** — one ``Lock`` per subnet id; a second concurrent scan of the same
  subnet returns ``{"skipped": "already scanning"}`` instead of doubling load.
* **A8** — ``missed_scans``, ``retry_count``, ``retries``, intervals, timeouts
  and response times are coalesced before any arithmetic.
* **B1** — logging only: module logger, no ``os.system``, no ``shell=True``.
* **C1** — cert/domain alerts go through ``helpers.add_event(dedupe_minutes=1440)``
  and fire webhooks only when that Event was actually created, instead of on
  every check (the screenshot spam).
* **C5** — ``prune_old_checks`` prunes ``Event`` on the same retention window.
* **C11** — scan results are ordered with ``helpers.ip_sort_key``.
* **C15** — a monitor with no checks in a window reports ``0.0``, not ``100.0``.
"""
from __future__ import annotations

import logging
import os
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import requests
from sqlalchemy import func

from . import ipam_scanner
from .extensions import as_naive_utc, db, utcnow
from .helpers import add_event, ip_sort_key, parse_headers, truncate
from .models import (
    Event,
    IPAddress,
    Monitor,
    MonitorCheck,
    MonitorGroup,
    Setting,
    Subnet,
    Webhook,
)

logger = logging.getLogger(__name__)

#: How often the scheduler wakes up. One second keeps interval_seconds honest.
TICK_SECONDS = 1.0
#: Cert/domain lookups are expensive and slow-moving: once a day is plenty.
EXPIRY_RECHECK_SECONDS = 86_400
#: Alerts of one kind repeat at most once per day (C1).
ALERT_DEDUPE_MINUTES = 1440
#: Depth ceiling for the group-ancestor walk (A3); a cycle is caught by the
#: visited set, this bounds an absurdly deep legitimate tree.
MAX_GROUP_DEPTH = 64
#: A monitor row deleted mid-check must not resurrect itself; keep messages small.
MAX_MESSAGE = 500

#: Written by the scheduler, read by ``pulse.get_engine_state`` (CORE's file).
ENGINE_STATE: dict = {"running": False, "last_tick": None, "last_error": None}

_stop_event = threading.Event()
_start_lock = threading.Lock()
_thread: threading.Thread | None = None
_thread_app = None

_scan_locks: dict[int, threading.Lock] = {}
_scan_locks_guard = threading.Lock()


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def engine_state() -> dict:
    """Snapshot of the scheduler state for the health endpoint / dashboard.

    CORE's ``pulse.get_engine_state()`` should return this (a copy, so callers
    cannot mutate the live state).
    """
    return dict(ENGINE_STATE)


#: Alias in case CORE imports the contract's name straight from this module.
get_engine_state = engine_state


def _set_state(**changes) -> None:
    for key, value in changes.items():
        ENGINE_STATE[key] = value


def _coerce_int(value, default: int = 0, minimum: int = 0, maximum: int = 86_400) -> int:
    """Coalesce a nullable column to an int inside range (A8)."""
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def _coerce_float(value, default: float | None = None) -> float | None:
    """Coalesce a nullable float, rejecting NaN/inf and negatives."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return number if number >= 0 else default


def _round_ms(value) -> float | None:
    number = _coerce_float(value)
    return None if number is None else round(number, 2)


@contextmanager
def _app_context(app):
    """Enter a *fresh* ``app.app_context()`` for an engine operation.

    Never reuse an inherited one. ``flask.current_app`` and Flask-SQLAlchemy's
    scoped session are both backed by context-locals: a worker thread started
    from a request (or from a test) inherits that thread's *session* but not its
    ``current_app``. Reusing the context then hands back an ORM instance that
    belongs to the caller's session, and the first lazy attribute read on it
    raises "Working outside of application context" inside the worker.

    A nested context gets its own session and its own connection, which is what
    the engine needs; statements are short and SQLite's busy timeout covers the
    brief overlap with a request.
    """
    with app.app_context():
        try:
            yield
        finally:
            # Return the connection to the pool inside the context, so the next
            # user of this thread does not inherit a half-open transaction.
            try:
                db.session.remove()
            except Exception:  # pragma: no cover - defensive
                pass


def group_name(monitor) -> str:
    """Display name of a monitor's group, without recursing into a cycle (A3).

    v0.3.2 let an A→B→A parent chain recurse until ``RecursionError``. This walk
    keeps a visited set and a hard depth limit, so a cycle written by the old
    version yields the immediate group name and a warning instead of a crash.
    """
    try:
        if monitor.group_id is None:
            return "—"
        group = db.session.get(MonitorGroup, monitor.group_id)
        if group is None:
            return "—"
        name = truncate(group.name, 128) or "—"
        seen = {group.id}
        current = group
        depth = 0
        while current.parent_id is not None and depth < MAX_GROUP_DEPTH:
            if current.parent_id in seen:
                logger.warning(
                    "monitor group %s has a parent cycle (at %s); using direct name",
                    group.id, current.parent_id,
                )
                break
            seen.add(current.parent_id)
            parent = db.session.get(MonitorGroup, current.parent_id)
            if parent is None:
                break
            current = parent
            depth += 1
        return name
    except Exception:  # detached instance, broken relationship, …
        logger.debug("group name lookup failed for monitor %s", getattr(monitor, "id", "?"))
        return "—"


def _scan_lock_for(subnet_id: int) -> threading.Lock:
    with _scan_locks_guard:
        lock = _scan_locks.get(subnet_id)
        if lock is None:
            lock = threading.Lock()
            _scan_locks[subnet_id] = lock
        return lock


def tcp_probe(ip, ports=None, timeout: float = 1) -> bool:
    """Module-level seam over :func:`pulse.ipam_scanner.tcp_probe`."""
    return ipam_scanner.tcp_probe(ip, ports=ports, timeout=timeout)


# --------------------------------------------------------------------------- #
# checkers (module-level names so tests can monkeypatch them)
# --------------------------------------------------------------------------- #
def check_ping(target, timeout: float = 10) -> tuple[bool, float | None, str]:
    """ICMP echo a host; fall back to a TCP probe when ping is unavailable.

    Uses ``subprocess.run([...], shell=False)`` only — never a shell — and a
    missing ``ping`` binary degrades to a TCP probe instead of raising (B1).
    """
    start = time.monotonic()
    host = str(target)
    try:
        result = ipam_scanner.icmp_echo(host, timeout)
        if result is None:  # no ping binary on this box
            ok = ipam_scanner.tcp_probe(host, timeout=timeout)
            elapsed = (time.monotonic() - start) * 1000
            return ok, elapsed, ("TCP probe OK (ping unavailable)" if ok
                                 else "ping unavailable and no TCP port answered")
        elapsed = (time.monotonic() - start) * 1000
        return bool(result), elapsed, ("OK" if result else "No ICMP reply")
    except Exception as exc:  # checkers never raise
        logger.warning("ping check for %s failed: %s", host, exc)
        return False, (time.monotonic() - start) * 1000, truncate(exc, 200)


def check_http(url, method: str = "GET", timeout: float = 10,
               headers: dict | None = None, body=None,
               verify: bool = True) -> tuple[bool, float | None, str]:
    """HTTP(S) request; up when the status is below 400."""
    start = time.monotonic()
    try:
        response = requests.request(
            (method or "GET").upper(),
            url,
            timeout=_coerce_float(timeout, 10.0) or 10.0,
            headers=headers or None,
            data=body if body not in ("", None) else None,
            verify=verify,
            allow_redirects=True,
        )
        elapsed = (time.monotonic() - start) * 1000
        status = int(getattr(response, "status_code", 0) or 0)
        return status < 400, elapsed, f"HTTP {status}"
    except Exception as exc:
        elapsed = (time.monotonic() - start) * 1000
        logger.info("http check %s failed: %s", url, exc)
        return False, elapsed, truncate(f"{type(exc).__name__}: {exc}", 200)


def check_docker(target, timeout: float = 10) -> tuple[bool, float | None, str]:
    """Container state through the local Docker socket.

    ``docker`` is an optional dependency: ImportError is a normal failed check,
    never a crash (the package is not installed on the audit box).
    """
    try:
        import docker  # noqa: PLC0415 - optional dependency, imported lazily
    except ImportError:
        return False, None, "docker package not installed"
    except Exception as exc:  # pragma: no cover - broken install
        return False, None, truncate(f"docker unavailable: {exc}", 200)

    start = time.monotonic()
    client = None
    try:
        client = docker.DockerClient(
            base_url="unix://var/run/docker.sock",
            timeout=_coerce_float(timeout, 10.0) or 10.0,
        )
        container = client.containers.get(str(target))
        state = ((container.attrs or {}).get("State") or {}).get("Status") or "unknown"
        elapsed = (time.monotonic() - start) * 1000
        running = str(state).lower() == "running"
        return running, elapsed, ("Running" if running else truncate(state, 100))
    except Exception as exc:
        elapsed = (time.monotonic() - start) * 1000
        logger.info("docker check %s failed: %s", target, exc)
        return False, elapsed, truncate(f"{type(exc).__name__}: {exc}", 200)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # pragma: no cover
                pass


def get_cert_expiry(hostname, port: int = 443):
    """TLS certificate ``notAfter`` as naive UTC, or None."""
    host = str(hostname or "").strip()
    if not host:
        return None
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, _coerce_int(port, 443, 1, 65535)), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        raw = (cert or {}).get("notAfter")
        if not raw:
            return None
        try:
            return as_naive_utc(datetime.fromtimestamp(
                ssl.cert_time_to_seconds(raw), tz=timezone.utc))
        except (ValueError, OverflowError):
            return as_naive_utc(datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z"))
    except Exception as exc:
        logger.info("certificate lookup for %s failed: %s", host, exc)
        return None


def get_domain_expiry(domain):
    """WHOIS expiry as naive UTC, or None. ``whois`` is optional."""
    host = str(domain or "").strip()
    if not host:
        return None
    try:
        import whois  # noqa: PLC0415 - optional dependency, imported lazily
    except ImportError:
        logger.info("whois package not installed; skipping domain expiry for %s", host)
        return None
    except Exception as exc:  # pragma: no cover - broken install
        logger.info("whois unavailable: %s", exc)
        return None
    try:
        record = whois.whois(host)
        expiry = getattr(record, "expiration_date", None)
        if isinstance(expiry, (list, tuple)):
            expiry = next((item for item in expiry if isinstance(item, datetime)), None)
        if not isinstance(expiry, datetime):
            return None
        return as_naive_utc(expiry)
    except Exception as exc:
        logger.info("whois lookup for %s failed: %s", host, exc)
        return None


# --------------------------------------------------------------------------- #
# webhooks
# --------------------------------------------------------------------------- #
_TRIGGER_FIELDS = {
    "monitor": "trigger_monitor",
    "ip_found": "trigger_ip_found",
    "cert_expiry": "trigger_cert_expiry",
    "domain_expiry": "trigger_domain_expiry",
}


def fire_webhooks(app, event_type: str, payload: dict, webhook_ids=None) -> int:
    """POST ``payload`` to every active webhook that subscribes to ``event_type``.

    ``webhook_ids`` limits the fan-out to a monitor's own hooks. Never raises:
    a webhook is an external system and its failure must not break a check.
    """
    field = _TRIGGER_FIELDS.get(event_type)
    if field is None:
        logger.warning("fire_webhooks: unknown event type %r", event_type)
        return 0
    fired = 0
    try:
        with _app_context(app):
            query = db.session.query(Webhook).filter(Webhook.active.is_(True))
            if webhook_ids:
                query = query.filter(Webhook.id.in_([int(i) for i in webhook_ids]))
            hooks = query.filter(getattr(Webhook, field).is_(True)).all()
            targets = [(hook.id, hook.url) for hook in hooks]
        for hook_id, url in targets:
            try:
                requests.post(url, json=payload, timeout=5)
                fired += 1
                logger.info("webhook %s delivered (%s)", hook_id, event_type)
            except Exception as exc:
                logger.warning("webhook %s (%s) failed: %s", hook_id, event_type, exc)
    except Exception as exc:
        logger.exception("fire_webhooks(%s) failed: %s", event_type, exc)
    return fired


# --------------------------------------------------------------------------- #
# single check
# --------------------------------------------------------------------------- #
def run_check(monitor) -> tuple[bool, float | None, str]:
    """Dispatch one monitor to the matching checker. Never raises."""
    monitor_type = (monitor.monitor_type or "").strip().lower()
    timeout = _coerce_int(monitor.timeout_seconds, 10, 1, 300)
    target = (monitor.target or "").strip()
    try:
        if monitor_type == "ping":
            ok, elapsed, message = check_ping(target, timeout)
            if not ok:
                port = _coerce_int(monitor.port, 0, 0, 65535)
                if port:
                    if tcp_probe(target, ports=[port], timeout=timeout):
                        return True, elapsed, f"TCP {port} OK"
                    return False, elapsed, f"No ICMP reply; TCP {port} closed"
            return ok, elapsed, message
        if monitor_type in ("http", "https"):
            url = monitor.url
            return check_http(
                url,
                method=(monitor.http_method or "GET"),
                timeout=timeout,
                headers=parse_headers(monitor.http_headers),
                body=monitor.http_body,
                verify=True,
            )
        if monitor_type == "docker":
            return check_docker(target, timeout)
        return False, None, f"Unknown monitor type {monitor_type!r}"
    except Exception as exc:  # a broken target must not kill a check
        logger.exception("run_check crashed for monitor %s", getattr(monitor, "id", "?"))
        return False, None, truncate(f"{type(exc).__name__}: {exc}", 200)


def _uptime_percent(monitor_id: int, since: datetime) -> tuple[float, float]:
    """(uptime_percent, total_checks) over ``since`` from a single grouped query.

    ``0.0`` when the window holds no checks (C15 — v0.3.2 reported 100 % for a
    monitor that had never run).
    """
    rows = (
        db.session.query(MonitorCheck.status, func.count(MonitorCheck.id))
        .filter(MonitorCheck.monitor_id == monitor_id, MonitorCheck.timestamp >= since)
        .group_by(MonitorCheck.status)
        .all()
    )
    total = sum(int(count or 0) for _status, count in rows)
    if total <= 0:
        return 0.0, 0
    ups = sum(int(count or 0) for status, count in rows if status == "up")
    return round((ups / total) * 100, 2), total


def _host_and_port(monitor) -> tuple[str, int]:
    """(hostname, port) for a http/https monitor's target.

    ``Monitor.host`` strips the port, which is right for whois but wrong for a
    certificate on a non-standard port, so parse the URL once here.
    """
    from urllib.parse import urlsplit

    target = (monitor.target or "").strip()
    scheme = "https" if (monitor.monitor_type or "").strip().lower() == "https" else "http"
    if "://" not in target:
        target = f"{scheme}://{target}"
    try:
        parts = urlsplit(target)
        host = parts.hostname or monitor.host
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return monitor.host, 443
    return host, int(port)


def _cert_expiry(host: str, port: int):
    """Call the monkeypatchable ``get_cert_expiry`` without assuming its arity."""
    if port and port != 443:
        try:
            return get_cert_expiry(host, port)
        except TypeError:  # a test double taking only the hostname
            return get_cert_expiry(host)
    return get_cert_expiry(host)


def _expiry_alerts(monitor, now: datetime) -> list[dict]:
    """Refresh cert/domain expiry and raise at most one alert per day each (C1).

    Returns the webhook payloads to deliver *after* the caller commits, so a
    slow endpoint cannot hold a SQLite write transaction open.
    """
    payloads: list[dict] = []
    monitor_type = (monitor.monitor_type or "").strip().lower()
    if monitor_type not in ("http", "https"):
        return payloads
    host = (monitor.host or "").strip()
    if not host:
        return payloads

    cert_host, cert_port = _host_and_port(monitor)
    if not cert_host:
        return payloads

    cert_days_limit = Setting.get_int("cert_alert_days", 14, 1, 3650)
    domain_days_limit = Setting.get_int("domain_alert_days", 30, 1, 3650)
    hooks = monitor.webhook_id_list

    if monitor.cert_expiry_notification:
        last = as_naive_utc(monitor.last_cert_check)
        due = last is None or (now - last).total_seconds() > EXPIRY_RECHECK_SECONDS
        if due:
            expiry = _cert_expiry(cert_host, cert_port)
            monitor.last_cert_check = now
            if expiry is not None:
                monitor.cert_expiry_date = as_naive_utc(expiry)
                logger.info("certificate for %s expires %s", cert_host,
                            monitor.cert_expiry_date.date().isoformat())
            else:
                logger.info("certificate lookup for %s returned nothing", cert_host)
        expiry_date = as_naive_utc(monitor.cert_expiry_date)
        if expiry_date is not None:
            days_left = (expiry_date - now).days
            if days_left <= cert_days_limit:
                message = f"SSL certificate expires in {days_left} days"
                event = add_event(
                    "cert", "alert",
                    name=monitor.target,
                    group_name=monitor.name,
                    message=message,
                    dedupe_minutes=ALERT_DEDUPE_MINUTES,
                )
                if event is not None:  # only announce a newly recorded alert
                    logger.warning("certificate alert for %s: %s", monitor.target, message)
                    payloads.append({
                        "event": "cert_expiry",
                        "monitor_name": monitor.name,
                        "target": monitor.target,
                        "days_left": days_left,
                        "expiry_date": expiry_date.isoformat(),
                        "timestamp": now.isoformat(),
                    })

    if monitor.domain_expiry_notification:
        last = as_naive_utc(monitor.last_domain_check)
        due = last is None or (now - last).total_seconds() > EXPIRY_RECHECK_SECONDS
        if due:
            expiry = get_domain_expiry(host)
            monitor.last_domain_check = now
            if expiry is not None:
                monitor.domain_expiry_date = as_naive_utc(expiry)
                logger.info("domain %s expires %s", host,
                            monitor.domain_expiry_date.date().isoformat())
            else:
                logger.info("whois lookup for %s returned nothing", host)
        expiry_date = as_naive_utc(monitor.domain_expiry_date)
        if expiry_date is not None:
            days_left = (expiry_date - now).days
            if days_left <= domain_days_limit:
                message = f"Domain expires in {days_left} days"
                event = add_event(
                    "domain", "alert",
                    name=monitor.target,
                    group_name=monitor.name,
                    message=message,
                    dedupe_minutes=ALERT_DEDUPE_MINUTES,
                )
                if event is not None:
                    logger.warning("domain alert for %s: %s", monitor.target, message)
                    payloads.append({
                        "event": "domain_expiry",
                        "monitor_name": monitor.name,
                        "target": monitor.target,
                        "days_left": days_left,
                        "expiry_date": expiry_date.isoformat(),
                        "timestamp": now.isoformat(),
                    })

    if hooks:
        for payload in payloads:
            payload["webhook_ids"] = hooks
    return payloads


def run_single_check(app, monitor_id: int) -> dict | None:
    """Run one monitor check and persist the result.

    Returns ``{"status", "response_time_ms", "message", ...}`` or ``None`` when
    the monitor does not exist or is paused. Never raises.
    """
    try:
        with _app_context(app):
            try:
                return _run_single_check_locked(app, monitor_id)
            except Exception as exc:
                # Roll back inside the context; touching db.session after it
                # closes raises "Working outside of application context".
                logger.exception("run_single_check(%s) failed: %s", monitor_id, exc)
                try:
                    db.session.rollback()
                except Exception:
                    pass
                return {
                    "status": "error",
                    "response_time_ms": None,
                    "message": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
                    "error": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
                }
    except Exception as exc:  # pragma: no cover - context entry itself failed
        logger.exception("run_single_check(%s) could not open a context: %s", monitor_id, exc)
        return {"status": "error", "response_time_ms": None,
                "message": truncate(str(exc), MAX_MESSAGE)}


def _run_single_check_locked(app, monitor_id: int) -> dict | None:
    monitor = db.session.get(Monitor, monitor_id)
    if monitor is None:
        logger.info("check skipped: monitor %s no longer exists", monitor_id)
        return None
    if bool(monitor.is_paused):
        logger.info("check skipped: monitor %s (%s) is paused", monitor.id, monitor.name)
        return None

    try:
        now = utcnow()
        previous = monitor.status or "pending"
        retries = _coerce_int(monitor.retries, 0, 0, 1000)
        logger.info(
            "check start: %s (id=%s) type=%s target=%s",
            monitor.name, monitor.id, monitor.monitor_type, monitor.target,
        )

        ok, elapsed, message = run_check(monitor)
        message = truncate(message, MAX_MESSAGE)
        response_ms = _round_ms(elapsed)

        if ok:
            monitor.retry_count = 0
            derived = "up"
        else:
            retry_count = _coerce_int(monitor.retry_count, 0, 0, 1000) + 1
            monitor.retry_count = retry_count
            if retries == 0 or retry_count > retries:
                derived = "down"
            else:
                derived = "degraded"

        monitor.status = derived
        monitor.last_check_at = now
        monitor.last_response_time_ms = response_ms if ok else None

        db.session.add(MonitorCheck(
            monitor_id=monitor.id,
            timestamp=now,
            status=derived,
            response_time_ms=response_ms,
            message=message,
        ))

        changed = derived != previous and previous != "pending"
        event_payload = None
        if changed:
            logger.info(
                "state change: %s (id=%s) %s -> %s",
                monitor.name, monitor.id, previous, derived,
            )
            add_event(
                "monitor", derived,
                name=monitor.name,
                group_name=group_name(monitor),
                message=f"State changed from {previous} to {derived}",
            )
            if derived in ("up", "down"):
                event_payload = {
                    "event": f"monitor_{derived}",
                    "monitor_name": monitor.name,
                    "monitor_type": monitor.monitor_type,
                    "target": monitor.target,
                    "status": derived,
                    "response_time_ms": response_ms,
                    "timestamp": now.isoformat(),
                }
        elif derived == "degraded":
            logger.info(
                "retrying: %s (id=%s) retry %s/%s",
                monitor.name, monitor.id, monitor.retry_count, retries,
            )

        db.session.flush()
        uptime_24h, total_24h = _uptime_percent(monitor.id, now - timedelta(hours=24))
        uptime_30d, _total_30d = _uptime_percent(monitor.id, now - timedelta(days=30))
        monitor.uptime_24h = uptime_24h
        monitor.uptime_30d = uptime_30d
        db.session.commit()

        if event_payload is not None and monitor.webhook_ids:
            fire_webhooks(app, "monitor", event_payload,
                          webhook_ids=monitor.webhook_id_list)

        alerts = _expiry_alerts(monitor, now)
        db.session.commit()
        for payload in alerts:
            ids = payload.pop("webhook_ids", None)
            fire_webhooks(app, str(payload.get("event") or ""), payload, webhook_ids=ids)

        result = {
            "status": derived,
            "response_time_ms": response_ms,
            "message": message,
            "monitor_id": monitor.id,
            "name": monitor.name,
            "previous_status": previous,
            "retry_count": _coerce_int(monitor.retry_count, 0),
            "uptime_24h": uptime_24h,
            "uptime_30d": uptime_30d,
            "checks_24h": total_24h,
        }
        logger.info(
            "check done: %s (id=%s) status=%s ms=%s msg=%s",
            monitor.name, monitor.id, derived, response_ms, message,
        )
        return result
    except Exception as exc:
        db.session.rollback()
        logger.exception("check failed for monitor %s: %s", monitor_id, exc)
        return {
            "status": "error",
            "response_time_ms": None,
            "message": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
            "error": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
        }


# --------------------------------------------------------------------------- #
# subnet scan
# --------------------------------------------------------------------------- #
def scan_subnet(network_cidr, max_workers: int = 200) -> dict[str, bool]:
    """Seam over :func:`pulse.ipam_scanner.scan_subnet` (monkeypatchable)."""
    return ipam_scanner.scan_subnet(network_cidr, max_workers=max_workers)


def run_single_subnet_scan(app, subnet_id: int) -> dict | None:
    """Scan one subnet and apply the IPAM lifecycle to its rows.

    Safe from a request thread: a per-subnet lock means an overlapping scan
    returns ``{"skipped": "already scanning"}`` instead of scanning twice (A4).
    Returns ``None`` when the subnet is gone. Never raises.
    """
    lock = _scan_lock_for(_coerce_int(subnet_id, 0))
    if not lock.acquire(blocking=False):
        logger.info("subnet scan %s already running; skipping", subnet_id)
        return {"skipped": "already scanning", "subnet_id": subnet_id}
    try:
        with _app_context(app):
            try:
                return _run_subnet_scan_locked(app, subnet_id)
            except Exception as exc:
                # Roll back while the context is still open: leaving it and
                # then touching db.session raises "Working outside of
                # application context", which would kill the caller's thread.
                logger.exception("run_single_subnet_scan(%s) failed: %s", subnet_id, exc)
                try:
                    db.session.rollback()
                except Exception:
                    pass
                return {"error": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
                        "subnet_id": subnet_id}
    finally:
        lock.release()


def _run_subnet_scan_locked(app, subnet_id: int) -> dict | None:
    subnet = db.session.get(Subnet, subnet_id)
    if subnet is None:
        logger.info("subnet scan skipped: subnet %s no longer exists", subnet_id)
        return None
    network = subnet.network
    try:
        logger.info("subnet scan start: %s (id=%s)", network, subnet.id)
        results = scan_subnet(network) or {}

        rows = (
            db.session.query(IPAddress)
            .filter(IPAddress.subnet_id == subnet.id)
            .all()
        )
        by_address = {row.address: row for row in rows}
        now = utcnow()
        found = offline = deleted = 0
        new_devices: list[str] = []

        for address in sorted(results, key=ip_sort_key):
            ok = bool(results.get(address))
            row = by_address.get(str(address))
            if row is None:  # address outside the materialised subnet
                continue
            status = (row.status or "free").strip().lower() or "free"
            missed = _coerce_int(row.missed_scans, 0, 0, 1_000_000)

            if ok:
                row.last_seen = now
                row.missed_scans = 0
                if status == "free":
                    row.status = "device"
                    found += 1
                    new_devices.append(row.address)
                    logger.info("ipam detected %s in %s", row.address, network)
                    add_event(
                        "ipam", "detected",
                        name=row.address,
                        group_name=network,
                        message=f"New device discovered on {network}",
                    )
                elif status in ("offline", "disappeared"):
                    row.status = "device"
                    logger.info("ipam back online: %s in %s", row.address, network)
            elif status != "free":
                missed += 1
                row.missed_scans = missed
                if missed == 1:
                    row.status = "offline"
                    offline += 1
                    logger.info("ipam offline: %s in %s", row.address, network)
                elif missed >= 5:
                    logger.info("ipam removed %s after %d missed scans", row.address, missed)
                    db.session.delete(row)
                    deleted += 1

        db.session.commit()
        up = sum(1 for value in results.values() if value)
        logger.info(
            "subnet scan complete: %s | up %d/%d | new %d | offline %d | removed %d",
            network, up, len(results), found, offline, deleted,
        )

        for address in new_devices:
            fire_webhooks(app, "ip_found", {
                "event": "ip_found",
                "subnet": network,
                "ip_address": address,
                "timestamp": now.isoformat(),
            })

        return {
            "subnet_id": subnet.id,
            "network": network,
            "scanned": len(results),
            "up": up,
            "found": found,
            "offline": offline,
            "deleted": deleted,
        }
    except Exception as exc:
        db.session.rollback()
        logger.exception("subnet scan failed for %s: %s", network, exc)
        return {
            "subnet_id": subnet_id,
            "network": network,
            "error": truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE),
        }


# --------------------------------------------------------------------------- #
# retention
# --------------------------------------------------------------------------- #
def prune_old_checks(app) -> dict:
    """Delete checks *and* events older than ``retention_days`` (C5)."""
    result = {"checks": 0, "events": 0}
    try:
        with _app_context(app):
            retention = Setting.get_int("retention_days", 30, 1, 3650)
            cutoff = utcnow() - timedelta(days=retention)
            checks = (
                db.session.query(MonitorCheck)
                .filter(MonitorCheck.timestamp < cutoff)
                .delete(synchronize_session=False)
            )
            events = (
                db.session.query(Event)
                .filter(Event.timestamp < cutoff)
                .delete(synchronize_session=False)
            )
            db.session.commit()
            result = {"checks": int(checks or 0), "events": int(events or 0)}
            logger.info(
                "pruned %d checks and %d events older than %d days",
                result["checks"], result["events"], retention,
            )
    except Exception as exc:
        logger.exception("prune_old_checks failed: %s", exc)
        try:
            db.session.rollback()
        except Exception:
            pass
        result["error"] = truncate(f"{type(exc).__name__}: {exc}", MAX_MESSAGE)
    return result


# --------------------------------------------------------------------------- #
# scheduler
# --------------------------------------------------------------------------- #
def start_engine(app) -> threading.Thread | None:
    """Start the background scheduler once. Returns the thread, or None.

    Idempotent: a second call while the thread is alive returns ``None`` and
    starts nothing. Honours ``PULSE_ENGINE_ENABLED`` (default on). Must never be
    called from ``create_app()`` — ``wsgi.py`` calls it explicitly.
    """
    global _thread, _thread_app
    if not app.config.get("PULSE_ENGINE_ENABLED", True):
        logger.info("engine not started: PULSE_ENGINE_ENABLED is off")
        return None
    with _start_lock:
        if _thread is not None and _thread.is_alive():
            logger.debug("engine already running as %s", _thread.name)
            return None
        _stop_event.clear()
        thread = threading.Thread(
            target=engine_loop, args=(app,), name="pulse-engine", daemon=True,
        )
        _thread = thread
        _thread_app = app
        _set_state(running=True, last_error=None)
        thread.start()
        logger.info("engine thread started (pid=%s)", os.getpid())
        return thread


def stop_engine() -> None:
    """Ask the scheduler to stop and wait briefly for it."""
    global _thread, _thread_app
    _stop_event.set()
    with _start_lock:
        thread = _thread
        _thread = None
        _thread_app = None
    if thread is not None and thread.is_alive():
        thread.join(timeout=5.0)
        if thread.is_alive():  # pragma: no cover - only with a stuck socket
            logger.warning("engine thread still alive after stop request")
    _set_state(running=False)
    logger.info("engine stopped")


def _due(last_check_at, interval_seconds, now: datetime) -> bool:
    """True when a monitor's interval has elapsed (coalescing every value, A8)."""
    interval = _coerce_int(interval_seconds, 60, 1, 86_400)
    last = as_naive_utc(last_check_at) if isinstance(last_check_at, datetime) else None
    if last is None:
        return True
    return (now - last).total_seconds() >= interval


def engine_loop(app) -> None:
    """Scheduler loop. Every iteration is isolated; nothing kills this thread."""
    _set_state(running=True)
    logger.info("engine loop starting")
    last_prune = utcnow()
    last_scan = utcnow()
    try:
        while not _stop_event.is_set():
            try:
                now = utcnow()
                with _app_context(app):
                    engine_enabled = Setting.get_bool("engine_enabled", True)
                    if (now - last_prune).total_seconds() > 86_400:
                        prune_old_checks(app)
                        last_prune = now

                    if engine_enabled:
                        scan_minutes = Setting.get_int("subnet_scan_minutes", 30, 1, 10_080)
                        if (now - last_scan).total_seconds() > scan_minutes * 60:
                            subnets = db.session.query(Subnet.id).all()
                            for (subnet_id,) in subnets:
                                try:
                                    run_single_subnet_scan(app, subnet_id)
                                except Exception as exc:  # belt and braces
                                    logger.exception("scheduled scan %s failed: %s",
                                                     subnet_id, exc)
                                    _set_state(last_error=truncate(
                                        f"subnet {subnet_id}: {type(exc).__name__}: {exc}", 300))
                            last_scan = now

                        monitors = (
                            db.session.query(
                                Monitor.id,
                                Monitor.last_check_at,
                                Monitor.interval_seconds,
                            )
                            .filter(Monitor.is_paused.is_(False))
                            .all()
                        )
                        for monitor_id, last_check_at, interval_seconds in monitors:
                            if not _due(last_check_at, interval_seconds, now):
                                continue
                            try:
                                run_single_check(app, monitor_id)
                            except Exception as exc:  # run_single_check never raises
                                logger.exception("scheduled check %s failed: %s",
                                                 monitor_id, exc)
                                _set_state(last_error=truncate(
                                    f"monitor {monitor_id}: {type(exc).__name__}: {exc}", 300))
                        db.session.remove()

                _set_state(last_tick=utcnow().isoformat(timespec="seconds"))
            except Exception as exc:
                logger.exception("engine iteration failed: %s", exc)
                _set_state(last_error=truncate(f"{type(exc).__name__}: {exc}", 300))
                try:
                    with _app_context(app):
                        db.session.rollback()
                        db.session.remove()
                except Exception:  # pragma: no cover
                    pass
            _stop_event.wait(TICK_SECONDS)
    finally:
        try:
            with _app_context(app):
                db.session.remove()
        except Exception:  # pragma: no cover
            pass
        _set_state(running=False)
        logger.info("engine loop exited")
