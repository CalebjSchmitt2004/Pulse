"""Pulse — all HTTP routes (contract §3).

Design notes, keyed to AUDIT.md:

* **A2** every handler reads ``request.get_json(silent=True) or request.form``;
  since Flask 2.1 a bare ``get_json()`` raises 415 on form posts, which made the
  documented fallback unreachable.
* **A3/C7** group writes walk the ancestor chain (depth-limited) and verify the
  parent exists *before* saving, so a cycle can never be written. Rendering is
  also cycle-proof for databases that already contain one.
* **A4/A5** subnet creation validates with ``helpers.normalize_network``,
  pre-checks the unique ``network`` column, bulk-inserts IP rows and hands the
  discovery scan to a background thread (never inline).
* **A8** numeric columns are coalesced on read and normalised on write.
* **C2** "Clear Data" resets the denormalised uptime/latency columns.
* **C3/C4** one definition of a monitor's status (``_effective_status``) feeds the
  dashboard counters, /monitors, and both status APIs.
* **D1** no N+1: checks are fetched with a single windowed query and chunked into
  dicts; groups/monitors are loaded in two queries and wired up in memory.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any

from flask import (
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import attributes

from . import get_engine_state, wants_json_response
from .extensions import db, utcnow
from .helpers import (
    add_event,
    clamp_int,
    form_bool,
    ip_sort_key,
    normalize_network,
    parse_headers,
    truncate,
    valid_color,
)
from .models import (
    IP_STATUSES,
    MONITOR_TYPES,
    Event,
    IPAddress,
    Monitor,
    MonitorCheck,
    MonitorGroup,
    Setting,
    Subnet,
    Webhook,
)

log = logging.getLogger(__name__)

#: POST → GET redirect status used for every HTML form submission.
SEE_OTHER = 303
#: How deep a group tree may nest before Pulse treats the branch as malformed.
MAX_GROUP_DEPTH = 32
#: How many stored checks /monitors and the detail page ask for.
MONITOR_PAGE_CHECKS = 40
DETAIL_PAGE_CHECKS = 50
#: Dashboard activity feed length.
DASHBOARD_EVENTS = 100

HTTP_METHODS = ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS")


class ValidationError(ValueError):
    """Bad input from a form or JSON body — always a 400, never a 500."""


# ---------------------------------------------------------------------------
# response convention (contract §5)
# ---------------------------------------------------------------------------
def _respond(
    payload: dict[str, Any] | None = None,
    *,
    status: int = 200,
    redirect_to: str | None = None,
    message: str | None = None,
    category: str = "success",
):
    """JSON for API/XHR clients, flash+303 for plain browser form posts."""
    if wants_json_response():
        body = {"ok": True} if payload is None else dict(payload)
        body.setdefault("ok", True)
        return jsonify(body), status
    if message:
        flash(message, category)
    return redirect(redirect_to or request.referrer or url_for("dashboard"), code=SEE_OTHER)


def _fail(message: str, status: int = 400, redirect_to: str | None = None):
    """Error counterpart of :func:`_respond`.

    Response shape follows the request, not the caller:

    * a JSON/XHR caller always gets ``{"error": ...}`` with the real status;
    * a stale **GET** gets the real status so the browser is told the resource is
      gone, rendered as an error page;
    * a stale **POST** gets a flash + 303, because landing on an error page after
      clicking a button is worse than being taken back to the list — *except* for
      a missing resource (404/405), where the status code is part of the route
      contract (CONTRACT §3) and an API client needs to see it.
    """
    message = str(message)
    if wants_json_response():
        return jsonify({"error": message}), status
    if request.method in ("GET", "HEAD") or status in (404, 405):
        abort(status, description=message)
    flash(message, "error")
    return redirect(redirect_to or request.referrer or url_for("dashboard"), code=SEE_OTHER)


def _payload() -> dict[str, Any]:
    """A2: JSON body when present, otherwise the form (never a 415)."""
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    return request.form


def _clean(value: Any, limit: int) -> str | None:
    """Strip + truncate optional text; empty becomes ``None``."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return truncate(text, limit)


def _coalesce_int(value: Any, default: int = 0) -> int:
    """A8: NULL-safe integer read (SQLite hands back ``None`` from old rows)."""
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _coalesce_float(value: Any, default: float = 0.0) -> float:
    """A8: NULL-safe float read."""
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _optional_id(value: Any) -> int | None:
    """Parse an optional FK id; ``""``/``None``/junk become ``None``."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in ("none", "null", "0", "-1"):
        return None
    try:
        number = int(text)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _get_or_none(model, obj_id):
    """SQLAlchemy 2.x style lookup (``Model.query.get`` is legacy)."""
    if obj_id is None:
        return None
    return db.session.get(model, obj_id)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _days_left(expiry: datetime | None, now: datetime) -> int | None:
    if expiry is None:
        return None
    return max(0, (expiry - now).days)


# ---------------------------------------------------------------------------
# engine bridge — every call guarded so a missing engine cannot 500 a route
# ---------------------------------------------------------------------------
def _engine():
    """Import the engine module lazily; ``None`` when it is absent/broken."""
    try:
        from . import monitor_engine

        return monitor_engine
    except Exception:  # pragma: no cover - engine is optional for the web layer
        log.exception("Monitoring engine is unavailable")
        return None


def _run_check_quietly(monitor_id: int) -> dict | None:
    """Run one monitoring check in the request thread; never raises."""
    module = _engine()
    if module is None:
        return None
    try:
        return module.run_single_check(current_app._get_current_object(), monitor_id)
    except Exception:
        log.exception("run_single_check(%s) failed", monitor_id)
        return None


def _dispatch_subnet_scan(subnet_id: int) -> bool:
    """A4: hand the discovery scan to a daemon thread, never block the response."""
    module = _engine()
    if module is None:
        return False
    app = current_app._get_current_object()

    def _worker() -> None:
        try:
            module.run_single_subnet_scan(app, subnet_id)
        except Exception:  # pragma: no cover - worker must not die loudly
            log.exception("Subnet scan for %s failed", subnet_id)

    try:
        thread = threading.Thread(
            target=_worker, name=f"pulse-scan-{subnet_id}", daemon=True
        )
        thread.start()
    except Exception:  # pragma: no cover - thread creation failure
        log.exception("Could not start the scan thread for subnet %s", subnet_id)
        return False
    return True


def _prune_quietly() -> dict:
    """Call ``prune_old_checks`` and normalise its return value."""
    module = _engine()
    if module is None:
        return {"checks": 0, "events": 0}
    try:
        result = module.prune_old_checks(current_app._get_current_object())
    except Exception:
        log.exception("prune_old_checks failed")
        return {"checks": 0, "events": 0}
    if not isinstance(result, dict):
        return {"checks": 0, "events": 0}
    return {
        "checks": _coalesce_int(result.get("checks"), 0),
        "events": _coalesce_int(result.get("events"), 0),
    }


# ---------------------------------------------------------------------------
# C4 — one status definition, shared by every page and both status APIs
# ---------------------------------------------------------------------------
def _effective_status(monitor: Monitor, latest_status: str | None = None) -> str:
    """The single source of truth for a monitor's displayed status.

    Paused wins; otherwise the newest stored check wins over the denormalised
    ``monitor.status`` column, which may be stale (C3/C4). Falls back to the
    column and finally ``"pending"``.
    """
    if monitor.is_paused:
        return "paused"
    status = (latest_status or "").strip().lower()
    if status in ("up", "down", "degraded", "pending"):
        return status
    stored = (monitor.status or "").strip().lower()
    if stored in ("up", "down", "degraded", "paused", "pending"):
        return "paused" if stored == "paused" and monitor.is_paused else stored
    return "pending"


def recent_checks_map(monitor_ids, limit: int = MONITOR_PAGE_CHECKS) -> dict[int, list[MonitorCheck]]:
    """D1: up to ``limit`` checks per monitor in **one** windowed query.

    Returns ``{monitor_id: [MonitorCheck, ...]}`` ordered oldest → newest, which
    is what the uptime bars want.
    """
    ids = [int(i) for i in monitor_ids if i is not None]
    if not ids or limit <= 0:
        return {}

    ranked = (
        db.session.query(
            MonitorCheck.id.label("check_id"),
            func.row_number()
            .over(
                partition_by=MonitorCheck.monitor_id,
                order_by=(MonitorCheck.timestamp.desc(), MonitorCheck.id.desc()),
            )
            .label("row_number"),
        )
        .filter(MonitorCheck.monitor_id.in_(ids))
        .subquery()
    )

    rows = (
        db.session.query(MonitorCheck)
        .join(ranked, MonitorCheck.id == ranked.c.check_id)
        .filter(ranked.c.row_number <= limit)
        .order_by(
            MonitorCheck.monitor_id.asc(),
            MonitorCheck.timestamp.asc(),
            MonitorCheck.id.asc(),
        )
        .all()
    )

    chunked: dict[int, list[MonitorCheck]] = {}
    for row in rows:
        chunked.setdefault(row.monitor_id, []).append(row)
    for mid in ids:
        chunked.setdefault(mid, [])
    return chunked


def _apply_effective_status(monitors, checks_map: dict[int, list[MonitorCheck]]) -> None:
    """Stamp the shared status onto in-memory rows **without** dirtying them.

    The templates render ``monitor.status``; ``set_committed_value`` keeps the
    value in sync with the APIs while guaranteeing no UPDATE is flushed.
    """
    for monitor in monitors:
        checks = checks_map.get(monitor.id) or []
        latest = checks[-1] if checks else None
        attributes.set_committed_value(
            monitor, "status", _effective_status(monitor, latest.status if latest else None)
        )


# ---------------------------------------------------------------------------
# group tree helpers (A3)
# ---------------------------------------------------------------------------
def _ancestry_is_safe(group: MonitorGroup, by_id: dict[int, MonitorGroup]) -> bool:
    """True when walking ``parent_id`` from ``group`` terminates.

    Depth-limited so a cycle already written by v0.3.2 cannot hang the request,
    and dangling parents are treated as roots instead of errors.
    """
    seen: set[int] = set()
    current: MonitorGroup | None = group
    steps = 0
    while current is not None and steps <= MAX_GROUP_DEPTH:
        if current.id in seen:
            return False
        seen.add(current.id)
        parent_id = current.parent_id
        if parent_id is None:
            return True
        current = by_id.get(parent_id)
        steps += 1
    return current is None


def _group_page_context() -> dict[str, Any]:
    """D1: load groups + monitors in two queries and wire them up in memory."""
    groups = (
        db.session.query(MonitorGroup)
        .order_by(MonitorGroup.sort_order.asc(), MonitorGroup.id.asc())
        .all()
    )
    monitors = (
        db.session.query(Monitor)
        .order_by(Monitor.sort_order.asc(), Monitor.id.asc())
        .all()
    )

    by_id = {group.id: group for group in groups}

    # A3: compute safety against the values as stored, before rewriting any of them.
    safe_parent: dict[int, int | None] = {
        group.id: (group.parent_id if _ancestry_is_safe(group, by_id) else None)
        for group in groups
    }

    monitors_by_group: dict[int | None, list[Monitor]] = {}
    for monitor in monitors:
        monitors_by_group.setdefault(monitor.group_id, []).append(monitor)

    children: dict[int | None, list[MonitorGroup]] = {}
    for group in groups:
        children.setdefault(safe_parent[group.id], []).append(group)

    for group in groups:
        attributes.set_committed_value(group, "parent_id", safe_parent[group.id])
        attributes.set_committed_value(group, "monitors", monitors_by_group.get(group.id, []))
        attributes.set_committed_value(group, "children", children.get(group.id, []))

    return {
        "groups": children.get(None, []),
        "ungrouped": monitors_by_group.get(None, []),
        "children": children,
        "all_groups": groups,
        "all_monitors": monitors,
    }


def _group_tree_rows(children: dict[int | None, list[MonitorGroup]]) -> list[dict[str, Any]]:
    """Flatten the group tree in display order for the modal ``<select>``s."""
    rows: list[dict[str, Any]] = []
    stack: list[tuple[MonitorGroup, int]] = [
        (group, 0) for group in reversed(children.get(None, []))
    ]
    seen: set[int] = set()
    while stack:
        group, depth = stack.pop()
        if group.id in seen or depth > MAX_GROUP_DEPTH:
            continue
        seen.add(group.id)
        rows.append(
            {
                "id": group.id,
                "name": group.name,
                "parent_id": group.parent_id,
                "color": group.color or "#3b82f6",
                "depth": depth,
            }
        )
        for child in reversed(children.get(group.id, [])):
            stack.append((child, depth + 1))
    return rows


def _group_cycle_error(group_id: int | None, parent_id: int | None) -> str | None:
    """A3: walk the ancestor chain of the prospective parent; reject cycles."""
    if parent_id is None:
        return None
    if group_id is not None and parent_id == group_id:
        return "A group cannot be its own parent"
    seen: set[int] = set()
    current_id: int | None = parent_id
    steps = 0
    while current_id is not None:
        if steps > MAX_GROUP_DEPTH:
            return "Group hierarchy is nested too deeply"
        if group_id is not None and current_id == group_id:
            return "That parent would create a circular group hierarchy"
        if current_id in seen:
            return "The existing group hierarchy contains a cycle"
        seen.add(current_id)
        parent = db.session.get(MonitorGroup, current_id)
        if parent is None:
            # C7: a dangling parent_id must be rejected, even when it is the
            # first hop (the old code returned None here and stored an orphan).
            return "Parent group not found"
        current_id = parent.parent_id
        steps += 1
    return None


def _validate_group_parent(group_id: int | None, parent_id: int | None) -> int | None:
    """C7 + A3: parent must exist and must not close a cycle."""
    if parent_id is None:
        return None
    error = _group_cycle_error(group_id, parent_id)
    if error:
        raise ValidationError(error)
    return parent_id


# ---------------------------------------------------------------------------
# monitor form parsing
# ---------------------------------------------------------------------------
def _webhook_ids_from(data, existing: str | None = None) -> str:
    """Collect ``webhook_ids`` from a form (multi-value) or a JSON body."""
    if hasattr(data, "getlist"):
        values = list(data.getlist("webhook_ids"))
    else:
        raw = data.get("webhook_ids")
        if raw is None:
            values = []
        elif isinstance(raw, (list, tuple, set)):
            values = [str(item) for item in raw]
        else:
            values = [str(raw)]

    collected: list[str] = []
    for value in values:
        for chunk in str(value).split(","):
            chunk = chunk.strip()
            if chunk.isdigit():
                token = str(int(chunk))
                if token not in collected:
                    collected.append(token)
    return ",".join(collected)


def _flag(data, *names: str) -> bool:
    """C6: explicit boolean parsing instead of ``bool("0")``."""
    for name in names:
        if name in data:
            return form_bool(data.get(name))
    return False


def _apply_monitor_payload(monitor: Monitor, data) -> None:
    """Validate + normalise a monitor form/JSON body onto ``monitor``.

    Raises :class:`ValidationError` (→ 400) rather than letting an
    ``IntegrityError``/``TypeError`` become a 500.
    """
    name = _clean(data.get("name"), 128)
    if not name:
        raise ValidationError("Monitor name is required")

    target = _clean(data.get("target"), 512)
    if not target:
        raise ValidationError("Target is required")

    monitor_type = (str(data.get("monitor_type") or "ping")).strip().lower()
    if monitor_type not in MONITOR_TYPES:
        raise ValidationError(
            f"Unsupported monitor type {monitor_type!r} (expected one of {', '.join(MONITOR_TYPES)})"
        )

    group_id = _optional_id(data.get("group_id"))
    if group_id is not None and db.session.get(MonitorGroup, group_id) is None:
        group_id = None

    headers_text = _clean(data.get("http_headers"), 4096)
    if headers_text is not None and parse_headers(headers_text) is None:
        raise ValidationError("Headers must be a JSON object, e.g. {\"Authorization\": \"Bearer x\"}")

    http_method = str(data.get("http_method") or "GET").strip().upper()
    if http_method not in HTTP_METHODS:
        http_method = "GET"

    monitor.name = name
    monitor.target = target
    monitor.monitor_type = monitor_type
    monitor.group_id = group_id
    monitor.port = clamp_int(data.get("port"), 0, 0, 65535)
    monitor.port = monitor.port if monitor.port > 0 else None
    monitor.interval_seconds = clamp_int(data.get("interval_seconds"), 60, 5, 86_400)
    monitor.retries = clamp_int(data.get("retries"), 0, 0, 100)
    monitor.timeout_seconds = clamp_int(data.get("timeout_seconds"), 10, 1, 300)
    monitor.http_method = http_method
    monitor.http_body = _clean(data.get("http_body"), 4096)
    monitor.http_headers = headers_text
    monitor.cert_expiry_notification = _flag(data, "cert_expiry", "cert_expiry_notification")
    monitor.domain_expiry_notification = _flag(
        data, "domain_expiry", "domain_expiry_notification"
    )
    monitor.webhook_ids = _webhook_ids_from(data)
    monitor.is_paused = False
    # C12: a saved monitor starts with a clean retry counter.
    monitor.retry_count = 0
    if monitor.status is None or monitor.status not in ("up", "down", "degraded", "pending"):
        monitor.status = "pending"
    if monitor.sort_order is None:
        monitor.sort_order = 0


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------
def register_routes(app) -> None:
    """Attach every route from contract §3 to ``app``."""

    # -- dashboard ---------------------------------------------------------
    @app.route("/", methods=["GET"])
    def dashboard():
        events = (
            db.session.query(Event)
            .order_by(Event.timestamp.desc(), Event.id.desc())
            .limit(DASHBOARD_EVENTS)
            .all()
        )
        monitors = db.session.query(Monitor).all()
        # D1: one windowed query for the newest check of every monitor.
        latest = recent_checks_map([m.id for m in monitors], limit=1)

        counts = {"up": 0, "down": 0, "degraded": 0, "paused": 0}
        for monitor in monitors:
            checks = latest.get(monitor.id) or []
            status = _effective_status(monitor, checks[-1].status if checks else None)
            if status in counts:
                counts[status] += 1

        return render_template(
            "dashboard.html",
            subnet_count=db.session.query(func.count(Subnet.id)).scalar() or 0,
            monitor_count=len(monitors),
            up_count=counts["up"],
            down_count=counts["down"],
            degraded_count=counts["degraded"],
            paused_count=counts["paused"],
            events=events,
        )

    @app.route("/healthz", methods=["GET"])
    def healthz():
        # Deliberately touches no table: health checks must never write.
        return jsonify(
            {
                "status": "ok",
                "version": app.config.get("APP_VERSION"),
                "engine": get_engine_state(),
            }
        )

    # -- IPAM --------------------------------------------------------------
    @app.route("/ipam", methods=["GET"])
    def ipam():
        subnets = db.session.query(Subnet).order_by(Subnet.network.asc()).all()
        selected = _get_or_none(Subnet, request.args.get("subnet", type=int))
        if selected is None and subnets:
            selected = subnets[0]

        rows = []
        stats: dict[str, Any] = {"total": 0, "used": 0, "counts": {}}
        if selected is not None:
            rows = (
                db.session.query(IPAddress)
                .filter(IPAddress.subnet_id == selected.id)
                .all()
            )
            rows.sort(key=lambda ip: ip_sort_key(ip.address))
            counts: dict[str, int] = {}
            for row in rows:
                status = row.status or "free"
                counts[status] = counts.get(status, 0) + 1
            stats = {
                "total": len(rows),
                "used": len(rows) - counts.get("free", 0),
                "counts": counts,
            }

        return render_template(
            "ipam.html",
            subnets=subnets,
            selected=selected,
            ips=rows,
            stats=stats,
            ip_statuses=IP_STATUSES,
        )

    @app.route("/api/subnets", methods=["POST"])
    def add_subnet():
        data = _payload()
        redirect_to = url_for("ipam")
        try:
            # A4: validation (MAX_HOSTS) happens before a single row is created.
            network = normalize_network(str(data.get("network") or ""))
        except ValueError as exc:
            return _fail(str(exc), 400, redirect_to)

        cidr = str(network)
        # A5: pre-check the unique column so a duplicate is a 400, not a 500.
        existing = db.session.query(Subnet.id).filter(Subnet.network == cidr).first()
        if existing is not None:
            return _fail(f"Subnet {cidr} already exists", 400, redirect_to)

        subnet = Subnet(
            network=cidr,
            description=_clean(data.get("description"), 256),
            vlan_tags=_clean(data.get("vlan_tags"), 256),
        )
        db.session.add(subnet)
        try:
            db.session.flush()
        except IntegrityError:
            db.session.rollback()
            return _fail(f"Subnet {cidr} already exists", 400, redirect_to)

        # A4: bulk insert instead of one ORM object per host.
        db.session.bulk_insert_mappings(
            IPAddress,
            [
                {"subnet_id": subnet.id, "address": str(host), "status": "free", "missed_scans": 0}
                for host in network.hosts()
            ],
        )
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return _fail(f"Subnet {cidr} already exists", 400, redirect_to)

        add_event("ipam", "created", name=cidr, group_name=cidr, message=f"Subnet {cidr} added")
        try:
            db.session.commit()
        except Exception:  # pragma: no cover - event logging is best effort
            db.session.rollback()

        # A4: the scan runs on a background thread; the response never blocks.
        queued = _dispatch_subnet_scan(subnet.id)

        target = url_for("ipam", subnet=subnet.id)
        return _respond(
            {
                "id": subnet.id,
                "network": cidr,
                "hosts": stats_host_count(network),
                "scan_queued": queued,
            },
            status=201,
            redirect_to=target,
            message=f"Subnet {cidr} added",
        )

    @app.route("/api/subnets/<int:id>", methods=["POST"])
    def update_subnet(id: int):
        subnet = _get_or_none(Subnet, id)
        if subnet is None:
            return _fail("Subnet not found", 404)
        data = _payload()
        subnet.description = _clean(data.get("description", subnet.description), 256)
        subnet.vlan_tags = _clean(data.get("vlan_tags", subnet.vlan_tags), 256)
        db.session.commit()
        return _respond(
            {"id": subnet.id, "network": subnet.network},
            redirect_to=url_for("ipam", subnet=subnet.id),
            message="Subnet updated",
        )

    @app.route("/api/subnets/<int:id>/delete", methods=["POST"])
    def delete_subnet(id: int):
        subnet = _get_or_none(Subnet, id)
        if subnet is None:
            return _fail("Subnet not found", 404)
        network = subnet.network
        db.session.delete(subnet)  # cascade removes its IP rows
        db.session.commit()
        return _respond(
            {"id": id, "network": network},
            redirect_to=url_for("ipam"),
            message=f"Subnet {network} deleted",
        )

    @app.route("/api/subnets/<int:id>/scan", methods=["POST"])
    def scan_subnet_api(id: int):
        subnet = _get_or_none(Subnet, id)
        if subnet is None:
            return _fail("Subnet not found", 404)
        queued = _dispatch_subnet_scan(subnet.id)  # A4: never inline
        return _respond(
            {"id": subnet.id, "network": subnet.network, "scan_queued": queued},
            redirect_to=url_for("ipam", subnet=subnet.id),
            message=f"Scan of {subnet.network} started" if queued else "Scan already running",
        )

    @app.route("/api/ip/<int:id>", methods=["POST"])
    def update_ip(id: int):
        address = _get_or_none(IPAddress, id)
        if address is None:
            return _fail("IP address not found", 404)
        data = _payload()

        status = data.get("status")
        if status is not None and str(status).strip():
            status = str(status).strip().lower()
            if status not in IP_STATUSES:
                return _fail(
                    f"Unknown status {status!r} (expected one of {', '.join(IP_STATUSES)})", 400
                )
            address.status = status

        address.hostname = _clean(data.get("hostname", address.hostname), 256)
        address.description = _clean(data.get("description", address.description), 256)
        address.tags = _clean(data.get("tags", address.tags), 256)
        db.session.commit()

        redirect_to = url_for("ipam", subnet=address.subnet_id)
        return _respond(
            {
                "id": address.id,
                "address": address.address,
                "status": address.status,
                "hostname": address.hostname,
            },
            redirect_to=redirect_to,
            message="Address updated",
        )

    @app.route("/api/ip/<int:id>/delete", methods=["POST"])
    def delete_ip(id: int):
        # C8: an explicit release endpoint. The row is kept (the IPAM grid is
        # materialised) but reset to `free`, which is what "release" means here.
        address = _get_or_none(IPAddress, id)
        if address is None:
            return _fail("IP address not found", 404)
        label = address.address
        subnet_id = address.subnet_id
        address.status = "free"
        address.hostname = None
        address.description = None
        address.tags = None
        address.last_seen = None
        address.missed_scans = 0
        db.session.commit()
        return _respond(
            {"id": id, "address": label, "status": "free", "released": True},
            redirect_to=url_for("ipam", subnet=subnet_id),
            message=f"Address {label} released",
        )

    # -- monitors ----------------------------------------------------------
    @app.route("/monitors", methods=["GET"])
    def monitors():
        context = _group_page_context()
        all_monitors = context["all_monitors"]
        recent = recent_checks_map([m.id for m in all_monitors], limit=MONITOR_PAGE_CHECKS)
        # C4: the list renders the same status the API reports.
        _apply_effective_status(all_monitors, recent)
        return render_template(
            "monitors.html",
            groups=context["groups"],
            ungrouped=context["ungrouped"],
            recent=recent,
            group_tree=_group_tree_rows(context["children"]),
        )

    @app.route("/monitors/new", methods=["GET", "POST"])
    def monitor_new():
        if request.method == "POST":
            data = _payload()
            monitor = Monitor()
            try:
                _apply_monitor_payload(monitor, data)
            except ValidationError as exc:
                return _fail(str(exc), 400, url_for("monitor_new"))
            db.session.add(monitor)
            db.session.commit()

            if not monitor.webhook_ids:
                defaults = (
                    db.session.query(Webhook)
                    .filter(Webhook.active.is_(True), Webhook.is_default.is_(True))
                    .order_by(Webhook.id.asc())
                    .all()
                )
                if defaults:
                    monitor.webhook_ids = ",".join(str(hook.id) for hook in defaults)
                    db.session.commit()

            _run_check_quietly(monitor.id)
            return redirect(url_for("monitor_detail", id=monitor.id), code=SEE_OTHER)

        clone = _get_or_none(Monitor, request.args.get("clone", type=int))
        webhooks = (
            db.session.query(Webhook)
            .filter(Webhook.active.is_(True))
            .order_by(Webhook.id.asc())
            .all()
        )
        groups = (
            db.session.query(MonitorGroup)
            .order_by(MonitorGroup.sort_order.asc(), MonitorGroup.id.asc())
            .all()
        )
        return render_template(
            "monitor_form.html",
            monitor=clone,
            groups=groups,
            prefill_ip=(request.args.get("ip") or "").strip() or None,
            webhooks=webhooks,
            monitor_webhook_ids=[str(i) for i in (clone.webhook_id_list if clone else [])],
            monitor_types=MONITOR_TYPES,
        )

    @app.route("/monitors/<int:id>", methods=["GET"])
    def monitor_detail(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404, url_for("monitors"))
        checks = (
            db.session.query(MonitorCheck)
            .filter(MonitorCheck.monitor_id == monitor.id)
            .order_by(MonitorCheck.timestamp.desc(), MonitorCheck.id.desc())
            .limit(DETAIL_PAGE_CHECKS)
            .all()
        )
        # C4: same status definition as /monitors and the JSON API.
        attributes.set_committed_value(
            monitor, "status", _effective_status(monitor, checks[0].status if checks else None)
        )
        now = utcnow()
        return render_template(
            "monitor_detail.html",
            monitor=monitor,
            checks=checks,
            checks_chart=list(reversed(checks)),
            cert_days=_days_left(monitor.cert_expiry_date, now),
            domain_days=_days_left(monitor.domain_expiry_date, now),
        )

    @app.route("/monitors/<int:id>/edit", methods=["GET", "POST"])
    def monitor_edit(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404, url_for("monitors"))

        if request.method == "POST":
            data = _payload()
            previous_target = monitor.target
            previous_type = monitor.monitor_type
            previous_webhooks = monitor.webhook_ids
            try:
                _apply_monitor_payload(monitor, data)
            except ValidationError as exc:
                db.session.rollback()
                return _fail(str(exc), 400, url_for("monitor_edit", id=id))
            db.session.commit()

            # C13: re-check immediately when the target or type changed.
            if previous_target != monitor.target or previous_type != monitor.monitor_type:
                _run_check_quietly(monitor.id)
            elif previous_webhooks != monitor.webhook_ids:
                log.debug("Monitor %s webhooks updated", monitor.id)
            return redirect(url_for("monitor_detail", id=monitor.id), code=SEE_OTHER)

        webhooks = (
            db.session.query(Webhook)
            .filter(Webhook.active.is_(True))
            .order_by(Webhook.id.asc())
            .all()
        )
        groups = (
            db.session.query(MonitorGroup)
            .order_by(MonitorGroup.sort_order.asc(), MonitorGroup.id.asc())
            .all()
        )
        return render_template(
            "monitor_form.html",
            monitor=monitor,
            groups=groups,
            prefill_ip=None,
            webhooks=webhooks,
            monitor_webhook_ids=[str(i) for i in monitor.webhook_id_list],
            monitor_types=MONITOR_TYPES,
        )

    @app.route("/monitors/<int:id>/delete", methods=["POST"])
    def monitor_delete(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404, url_for("monitors"))
        name = monitor.name
        db.session.delete(monitor)
        db.session.commit()
        return _respond(
            {"id": id},
            redirect_to=url_for("monitors"),
            message=f"Monitor “{name}” deleted",
        )

    @app.route("/monitors/<int:id>/pause", methods=["POST"])
    def monitor_pause(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404, url_for("monitors"))
        monitor.is_paused = not bool(monitor.is_paused)
        if not monitor.is_paused:
            # C12: stale retry counters must not survive a resume.
            monitor.retry_count = 0
        db.session.commit()
        state = "paused" if monitor.is_paused else "resumed"
        return _respond(
            {"id": monitor.id, "is_paused": bool(monitor.is_paused), "state": state},
            redirect_to=url_for("monitor_detail", id=monitor.id),
            message=f"Monitor {state}",
        )

    @app.route("/api/monitors/<int:id>/clear", methods=["POST"])
    def monitor_clear(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404)
        deleted = (
            db.session.query(MonitorCheck)
            .filter(MonitorCheck.monitor_id == monitor.id)
            .delete(synchronize_session=False)
        )
        # C2: reset the denormalised columns too, else the page shows old numbers.
        monitor.uptime_24h = 0.0
        monitor.uptime_30d = 0.0
        monitor.last_response_time_ms = None
        monitor.status = "pending"
        monitor.retry_count = 0
        monitor.last_check_at = None
        db.session.commit()
        return _respond(
            {"id": monitor.id, "deleted": _coalesce_int(deleted, 0)},
            redirect_to=url_for("monitor_detail", id=monitor.id),
            message=f"Cleared {_coalesce_int(deleted, 0)} checks",
        )

    @app.route("/api/monitors/<int:id>/check", methods=["POST"])
    def monitor_check_now(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404)
        if monitor.is_paused:
            return _fail("Monitor is paused", 400)
        result = _run_check_quietly(monitor.id)
        if result is None:
            return _fail("Monitor engine unavailable", 502)
        payload = {
            "id": monitor.id,
            "status": result.get("status"),
            "response_time_ms": result.get("response_time_ms"),
            "message": result.get("message"),
            "result": result,
        }
        return _respond(
            payload,
            redirect_to=url_for("monitor_detail", id=monitor.id),
            message=f"Checked: {result.get('status')}",
        )

    @app.route("/api/monitors/status", methods=["GET"])
    def api_monitors_status():
        monitors = db.session.query(Monitor).order_by(Monitor.id.asc()).all()
        # D1: a single grouped query, then chunk into per-monitor dicts.
        checks_map = recent_checks_map([m.id for m in monitors], limit=MONITOR_PAGE_CHECKS)
        out = []
        for monitor in monitors:
            checks = checks_map.get(monitor.id) or []
            latest = checks[-1] if checks else None
            status = _effective_status(monitor, latest.status if latest else None)
            out.append(
                {
                    "id": monitor.id,
                    "status": status,
                    "effective_status": status,
                    "stored_status": monitor.status,
                    "is_paused": bool(monitor.is_paused),
                    "uptime_24h": _coalesce_float(monitor.uptime_24h, 0.0),
                    "uptime_30d": _coalesce_float(monitor.uptime_30d, 0.0),
                    "last_response_time_ms": monitor.last_response_time_ms,
                    "last_check_at": _iso(monitor.last_check_at),
                    "checks": [
                        {
                            "status": check.status,
                            "response_time_ms": check.response_time_ms,
                            "timestamp": _iso(check.timestamp),
                        }
                        for check in checks  # oldest → newest
                    ],
                }
            )
        return jsonify(out)

    @app.route("/api/monitors/<int:id>/status", methods=["GET"])
    def api_monitor_detail_status(id: int):
        monitor = _get_or_none(Monitor, id)
        if monitor is None:
            return _fail("Monitor not found", 404)
        checks = (
            db.session.query(MonitorCheck)
            .filter(MonitorCheck.monitor_id == monitor.id)
            .order_by(MonitorCheck.timestamp.desc(), MonitorCheck.id.desc())
            .limit(DETAIL_PAGE_CHECKS)
            .all()
        )
        status = _effective_status(monitor, checks[0].status if checks else None)
        samples = [
            _coalesce_float(check.response_time_ms)
            for check in checks
            if check.status == "up" and check.response_time_ms is not None
        ]
        average = round(sum(samples) / len(samples), 2) if samples else None
        now = utcnow()
        return jsonify(
            {
                "id": monitor.id,
                "status": status,
                "effective_status": status,
                "stored_status": monitor.status,
                "is_paused": bool(monitor.is_paused),
                "last_response_time_ms": monitor.last_response_time_ms,
                "avg_24h": average,
                "uptime_24h": _coalesce_float(monitor.uptime_24h, 0.0),
                "uptime_30d": _coalesce_float(monitor.uptime_30d, 0.0),
                "cert_days": _days_left(monitor.cert_expiry_date, now),
                "domain_days": _days_left(monitor.domain_expiry_date, now),
                "checks": [
                    {
                        "status": check.status,
                        "response_time_ms": check.response_time_ms,
                        "timestamp": _iso(check.timestamp),
                    }
                    for check in reversed(checks)  # oldest → newest
                ],
            }
        )

    # -- groups ------------------------------------------------------------
    @app.route("/api/groups", methods=["POST"])
    def add_group():
        data = _payload()
        name = _clean(data.get("name"), 128)
        if not name:
            return _fail("Group name is required", 400, url_for("monitors"))
        try:
            parent_id = _validate_group_parent(None, _optional_id(data.get("parent_id")))
        except ValidationError as exc:
            return _fail(str(exc), 400, url_for("monitors"))
        group = MonitorGroup(
            name=name,
            parent_id=parent_id,
            color=valid_color(data.get("color"), "#3b82f6"),
            sort_order=_coalesce_int(data.get("sort_order"), 0),
        )
        db.session.add(group)
        db.session.commit()
        return _respond(
            {"id": group.id, "name": group.name, "parent_id": group.parent_id},
            redirect_to=url_for("monitors"),
            message=f"Group “{group.name}” created",
        )

    @app.route("/api/groups/<int:id>", methods=["POST"])
    def edit_group(id: int):
        group = _get_or_none(MonitorGroup, id)
        if group is None:
            return _fail("Group not found", 404, url_for("monitors"))
        data = _payload()
        name = _clean(data.get("name"), 128) or group.name
        try:
            # C7 (parent must exist) + A3 (no cycles) before any assignment.
            parent_id = _validate_group_parent(id, _optional_id(data.get("parent_id")))
        except ValidationError as exc:
            return _fail(str(exc), 400, url_for("monitors"))
        group.name = name
        group.color = valid_color(data.get("color"), group.color or "#3b82f6")
        group.parent_id = parent_id
        db.session.commit()
        return _respond(
            {"id": group.id, "name": group.name, "parent_id": group.parent_id},
            redirect_to=url_for("monitors"),
            message="Group updated",
        )

    @app.route("/api/groups/<int:id>/delete", methods=["POST"])
    def delete_group(id: int):
        group = _get_or_none(MonitorGroup, id)
        if group is None:
            return _fail("Group not found", 404, url_for("monitors"))
        name = group.name
        db.session.query(Monitor).filter(Monitor.group_id == group.id).update(
            {"group_id": None}, synchronize_session=False
        )
        db.session.query(MonitorGroup).filter(MonitorGroup.parent_id == group.id).update(
            {"parent_id": None}, synchronize_session=False
        )
        db.session.delete(group)
        db.session.commit()
        return _respond(
            {"id": id},
            redirect_to=url_for("monitors"),
            message=f"Group “{name}” deleted",
        )

    @app.route("/api/groups/reorder", methods=["POST"])
    def reorder_groups():
        data = _payload()
        ids = data.get("ids") or []
        parent_id = _optional_id(data.get("parent_id"))
        if isinstance(ids, str):
            ids = [chunk for chunk in ids.split(",") if chunk.strip()]
        if not isinstance(ids, (list, tuple)):
            return _fail("ids must be a list of group ids", 400)
        if parent_id is not None and db.session.get(MonitorGroup, parent_id) is None:
            return _fail("Parent group not found", 400)

        order = _coalesce_int(data.get("sort_start"), 0)
        for position, raw_id in enumerate(ids):
            group = _get_or_none(MonitorGroup, _optional_id(raw_id))
            if group is None:
                continue
            if parent_id is not None and group.parent_id != parent_id:
                continue  # never move a group out of the level being sorted
            group.sort_order = order + position
        db.session.commit()
        return jsonify({"ok": True, "count": len(ids)})

    @app.route("/api/monitors/reorder", methods=["POST"])
    def reorder_monitors():
        data = _payload()
        ids = data.get("ids") or []
        if isinstance(ids, str):
            ids = [chunk for chunk in ids.split(",") if chunk.strip()]
        if not isinstance(ids, (list, tuple)):
            return _fail("ids must be a list of monitor ids", 400)
        for position, raw_id in enumerate(ids):
            monitor = _get_or_none(Monitor, _optional_id(raw_id))
            if monitor is not None:
                monitor.sort_order = position
        db.session.commit()
        return jsonify({"ok": True, "count": len(ids)})

    # -- webhooks ----------------------------------------------------------
    @app.route("/api/webhooks", methods=["POST"])
    def add_webhook():
        data = _payload()
        name = _clean(data.get("name"), 128)
        url = _clean(data.get("url"), 512)
        if not name or not url:
            return _fail("Webhook name and URL are required", 400, url_for("settings"))
        if not url.lower().startswith(("http://", "https://")):
            return _fail("Webhook URL must start with http:// or https://", 400, url_for("settings"))

        webhook = Webhook(
            name=name,
            url=url,
            active=True,
            trigger_monitor=_flag(data, "trigger_monitor"),
            trigger_ip_found=_flag(data, "trigger_ip_found"),
            trigger_cert_expiry=_flag(data, "trigger_cert_expiry"),
            trigger_domain_expiry=_flag(data, "trigger_domain_expiry"),
            is_default=_flag(data, "is_default"),
        )
        db.session.add(webhook)
        db.session.commit()

        applied = 0
        if _flag(data, "apply_existing"):
            for monitor in db.session.query(Monitor).all():
                ids = monitor.webhook_id_list
                if webhook.id not in ids:
                    ids.append(webhook.id)
                    monitor.webhook_ids = ",".join(str(i) for i in ids)
                    applied += 1
            db.session.commit()

        return _respond(
            {"id": webhook.id, "name": webhook.name, "applied": applied},
            redirect_to=url_for("settings"),
            message=f"Webhook “{webhook.name}” added",
        )

    @app.route("/api/webhooks/<int:id>", methods=["POST"])
    def edit_webhook(id: int):
        webhook = _get_or_none(Webhook, id)
        if webhook is None:
            return _fail("Webhook not found", 404, url_for("settings"))
        data = _payload()
        name = _clean(data.get("name", webhook.name), 128)
        url = _clean(data.get("url", webhook.url), 512)
        if not name or not url:
            return _fail("Webhook name and URL are required", 400, url_for("settings"))
        if not url.lower().startswith(("http://", "https://")):
            return _fail("Webhook URL must start with http:// or https://", 400, url_for("settings"))
        webhook.name = name
        webhook.url = url
        if "active" in data:
            webhook.active = form_bool(data.get("active"))
        for field in (
            "trigger_monitor",
            "trigger_ip_found",
            "trigger_cert_expiry",
            "trigger_domain_expiry",
            "is_default",
        ):
            if field in data:
                setattr(webhook, field, form_bool(data.get(field)))
        db.session.commit()
        return _respond(
            {"id": webhook.id, "name": webhook.name, "url": webhook.url},
            redirect_to=url_for("settings"),
            message="Webhook updated",
        )

    @app.route("/api/webhooks/<int:id>/test", methods=["POST"])
    def test_webhook(id: int):
        webhook = _get_or_none(Webhook, id)
        if webhook is None:
            return _fail("Webhook not found", 404, url_for("settings"))
        payload = {
            "event": "test",
            "webhook_name": webhook.name,
            "url": webhook.url,
            "timestamp": utcnow().isoformat(),
        }
        try:
            import requests  # imported lazily: not needed for the rest of the app
        except Exception:  # pragma: no cover - requests is a hard dependency
            return _fail("HTTP client unavailable", 502, url_for("settings"))
        try:
            response = requests.post(webhook.url, json=payload, timeout=5)
        except Exception as exc:
            log.info("Webhook test failed for %s: %s", webhook.name, exc)
            return _fail(f"Request failed: {exc}", 502, url_for("settings"))
        if response.status_code >= 400:
            return _fail(f"HTTP {response.status_code}", 502, url_for("settings"))
        return _respond(
            {"id": webhook.id, "status": response.status_code},
            redirect_to=url_for("settings"),
            message=f"Test delivered ({response.status_code})",
        )

    @app.route("/api/webhooks/<int:id>/delete", methods=["POST"])
    def delete_webhook(id: int):
        webhook = _get_or_none(Webhook, id)
        if webhook is None:
            return _fail("Webhook not found", 404, url_for("settings"))
        name = webhook.name
        db.session.delete(webhook)
        db.session.commit()
        return _respond(
            {"id": id},
            redirect_to=url_for("settings"),
            message=f"Webhook “{name}” removed",
        )

    # -- events / settings / prune ----------------------------------------
    @app.route("/api/events/clear", methods=["POST"])
    def clear_events():
        deleted = db.session.query(Event).delete(synchronize_session=False)
        db.session.commit()
        # C9: a <form> reachable endpoint must answer with HTML, not raw JSON.
        return _respond(
            {"deleted": _coalesce_int(deleted, 0)},
            redirect_to=url_for("dashboard"),
            message=f"Cleared {_coalesce_int(deleted, 0)} events",
        )

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        if request.method == "POST":
            data = _payload()
            # C10: clamp every value into a sane range instead of trusting it.
            retention = clamp_int(data.get("retention_days"), 30, 1, 3650)
            scan_minutes = clamp_int(data.get("subnet_scan_minutes"), 30, 1, 1440)
            cert_days = clamp_int(data.get("cert_alert_days"), 14, 1, 365)
            domain_days = clamp_int(data.get("domain_alert_days"), 30, 1, 365)
            Setting.set("retention_days", retention)
            Setting.set("subnet_scan_minutes", scan_minutes)
            Setting.set("cert_alert_days", cert_days)
            Setting.set("domain_alert_days", domain_days)
            if "engine_enabled" in data:
                Setting.set("engine_enabled", "1" if form_bool(data.get("engine_enabled")) else "0")
            return _respond(
                {
                    "retention": retention,
                    "scan_minutes": scan_minutes,
                    "cert_alert_days": cert_days,
                    "domain_alert_days": domain_days,
                },
                redirect_to=url_for("settings"),
                message="Settings saved",
            )

        return render_template(
            "settings.html",
            retention=Setting.get_int("retention_days", 30, 1, 3650),
            scan_min=Setting.get_int("subnet_scan_minutes", 30, 1, 1440),
            cert_alert_days=Setting.get_int("cert_alert_days", 14, 1, 365),
            domain_alert_days=Setting.get_int("domain_alert_days", 30, 1, 365),
            engine_enabled=Setting.get_bool("engine_enabled", True),
            webhooks=db.session.query(Webhook).order_by(Webhook.id.asc()).all(),
        )

    @app.route("/api/prune", methods=["POST"])
    def api_prune():
        summary = _prune_quietly()
        return _respond(
            {"pruned": summary, **summary},
            redirect_to=url_for("settings"),
            message=f"Pruned {summary['checks']} checks and {summary['events']} events",
        )


def stats_host_count(network) -> int:
    """Usable host count for a validated network (``/ipam`` stats helper)."""
    try:
        return max(0, network.num_addresses - 2)
    except Exception:  # pragma: no cover - defensive
        return 0


__all__ = [
    "register_routes",
    "recent_checks_map",
    "stats_host_count",
]
