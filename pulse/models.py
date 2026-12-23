"""Pulse data model.

The schema is a deliberate superset of v0.3.2: every existing table, column and
constraint keeps its name and type so a database created by the old version
opens unchanged. New columns are additive and nullable/defaulted, so the
lightweight migration in ``migrate.py`` can add them in place.
"""
from __future__ import annotations

from datetime import datetime

from .extensions import db, utcnow

#: Statuses an IP address row can carry. ``free`` is the only "unassigned" one.
IP_STATUSES = (
    "free", "device", "vm", "container", "reserved",
    "gateway", "dns", "dhcp", "static", "offline",
)
#: Statuses a monitor row can carry.
MONITOR_STATUSES = ("pending", "up", "down", "degraded", "paused")
#: Supported check types.
MONITOR_TYPES = ("ping", "http", "https", "docker")
#: Event sources, used by the dashboard "Group Name"/"Name" columns.
EVENT_SOURCES = ("monitor", "ipam", "cert", "domain")


class Subnet(db.Model):
    __tablename__ = "subnet"

    id = db.Column(db.Integer, primary_key=True)
    network = db.Column(db.String(64), nullable=False, unique=True)
    description = db.Column(db.String(256))
    vlan_tags = db.Column(db.String(256))
    created_at = db.Column(db.DateTime, default=utcnow)

    ips = db.relationship(
        "IPAddress",
        backref="subnet",
        lazy=True,
        cascade="all, delete-orphan",
        order_by="IPAddress.id",
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Subnet {self.network}>"


class IPAddress(db.Model):
    __tablename__ = "ip_address"
    __table_args__ = (
        db.UniqueConstraint("subnet_id", "address", name="uq_ip_address"),
        db.Index("ix_ip_subnet_status", "subnet_id", "status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    subnet_id = db.Column(db.Integer, db.ForeignKey("subnet.id"), nullable=False)
    address = db.Column(db.String(64), nullable=False)
    hostname = db.Column(db.String(256))
    status = db.Column(db.String(32), default="free", nullable=False)
    description = db.Column(db.String(256))
    tags = db.Column(db.String(256))
    missed_scans = db.Column(db.Integer, default=0, nullable=False)
    last_seen = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=utcnow)

    @property
    def is_free(self) -> bool:
        return self.status == "free"

    @property
    def tag_list(self) -> list[str]:
        return [t.strip() for t in (self.tags or "").split(",") if t.strip()]

    def __repr__(self) -> str:  # pragma: no cover
        return f"<IPAddress {self.address} {self.status}>"


class MonitorGroup(db.Model):
    __tablename__ = "monitor_group"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False)
    parent_id = db.Column(db.Integer, db.ForeignKey("monitor_group.id"), nullable=True)
    color = db.Column(db.String(32), default="#3b82f6")
    sort_order = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    children = db.relationship(
        "MonitorGroup",
        backref=db.backref("parent", remote_side=[id]),
        lazy=True,
        order_by="MonitorGroup.sort_order",
    )
    monitors = db.relationship(
        "Monitor",
        backref="group",
        lazy=True,
        order_by="Monitor.sort_order",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<MonitorGroup {self.name}>"


class Monitor(db.Model):
    __tablename__ = "monitor"
    __table_args__ = (db.Index("ix_monitor_paused", "is_paused"),)

    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("monitor_group.id"), nullable=True)
    name = db.Column(db.String(128), nullable=False)
    monitor_type = db.Column(db.String(32), nullable=False)
    target = db.Column(db.String(512), nullable=False)
    port = db.Column(db.Integer, nullable=True)
    interval_seconds = db.Column(db.Integer, default=60)
    retries = db.Column(db.Integer, default=0)
    retry_count = db.Column(db.Integer, default=0)
    timeout_seconds = db.Column(db.Integer, default=10)
    http_method = db.Column(db.String(16), default="GET")
    http_body = db.Column(db.Text)
    http_headers = db.Column(db.Text)
    cert_expiry_notification = db.Column(db.Boolean, default=False)
    domain_expiry_notification = db.Column(db.Boolean, default=False)
    cert_expiry_date = db.Column(db.DateTime)
    domain_expiry_date = db.Column(db.DateTime)
    last_cert_check = db.Column(db.DateTime)
    last_domain_check = db.Column(db.DateTime)
    webhook_ids = db.Column(db.String(256))
    is_paused = db.Column(db.Boolean, default=False)
    status = db.Column(db.String(16), default="pending")
    last_check_at = db.Column(db.DateTime)
    last_response_time_ms = db.Column(db.Float)
    uptime_24h = db.Column(db.Float, default=0.0)
    uptime_30d = db.Column(db.Float, default=0.0)
    sort_order = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    checks = db.relationship(
        "MonitorCheck",
        backref="monitor",
        lazy=True,
        cascade="all, delete-orphan",
    )

    @property
    def webhook_id_list(self) -> list[int]:
        """Parsed ``webhook_ids``; ignores junk instead of raising."""
        out = []
        for chunk in (self.webhook_ids or "").split(","):
            chunk = chunk.strip()
            if chunk.isdigit():
                out.append(int(chunk))
        return out

    @property
    def url(self) -> str:
        """Fully-qualified URL for an http/https monitor."""
        target = self.target or ""
        if target.startswith(("http://", "https://")):
            return target
        scheme = "https" if self.monitor_type == "https" else "http"
        return f"{scheme}://{target}"

    @property
    def host(self) -> str:
        """Bare hostname from the target, without scheme, port or path."""
        target = (self.target or "").strip()
        for prefix in ("https://", "http://"):
            if target.startswith(prefix):
                target = target[len(prefix):]
        target = target.split("/")[0]
        if target.startswith("["):  # IPv6 literal
            return target.split("]")[0].lstrip("[")
        return target.split(":")[0]

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Monitor {self.name} {self.monitor_type}>"


class MonitorCheck(db.Model):
    __tablename__ = "monitor_check"
    __table_args__ = (
        db.Index("ix_check_monitor_time", "monitor_id", "timestamp"),
    )

    id = db.Column(db.Integer, primary_key=True)
    monitor_id = db.Column(db.Integer, db.ForeignKey("monitor.id"), nullable=False)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    status = db.Column(db.String(16), nullable=False)
    response_time_ms = db.Column(db.Float)
    message = db.Column(db.Text)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<MonitorCheck {self.monitor_id} {self.status}>"


class Webhook(db.Model):
    __tablename__ = "webhook"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False)
    url = db.Column(db.String(512), nullable=False)
    active = db.Column(db.Boolean, default=True)
    trigger_monitor = db.Column(db.Boolean, default=True)
    trigger_ip_found = db.Column(db.Boolean, default=False)
    trigger_cert_expiry = db.Column(db.Boolean, default=False)
    trigger_domain_expiry = db.Column(db.Boolean, default=False)
    is_default = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    def triggers_for(self, event_type: str) -> bool:
        return bool({
            "monitor": self.trigger_monitor,
            "ip_found": self.trigger_ip_found,
            "cert_expiry": self.trigger_cert_expiry,
            "domain_expiry": self.trigger_domain_expiry,
        }.get(event_type, False))

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Webhook {self.name}>"


class Event(db.Model):
    __tablename__ = "event"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    source = db.Column(db.String(32))
    group_name = db.Column(db.String(128))
    name = db.Column(db.String(256))
    status = db.Column(db.String(16))
    message = db.Column(db.Text)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Event {self.source} {self.status}>"


class Setting(db.Model):
    __tablename__ = "setting"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False)
    value = db.Column(db.Text)

    # -- typed access -----------------------------------------------------
    @staticmethod
    def get(key: str, default=None):
        row = db.session.query(Setting).filter_by(key=key).first()
        return row.value if row else default

    @staticmethod
    def set(key: str, value) -> None:
        row = db.session.query(Setting).filter_by(key=key).first()
        if row is None:
            db.session.add(Setting(key=key, value=str(value)))
        else:
            row.value = str(value)
        db.session.commit()

    @staticmethod
    def get_int(key: str, default: int, minimum: int = 1, maximum: int = 10_000) -> int:
        """Read an int setting, clamping junk or out-of-range values."""
        raw = Setting.get(key, default)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return default
        return max(minimum, min(maximum, value))

    @staticmethod
    def get_bool(key: str, default: bool = False) -> bool:
        raw = Setting.get(key)
        if raw is None:
            return default
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Setting {self.key}={self.value}>"


#: Defaults written on first boot. Clamped by Setting.get_int / get_bool.
DEFAULT_SETTINGS = {
    "retention_days": "30",
    "subnet_scan_minutes": "30",
    "engine_enabled": "1",
    "cert_alert_days": "14",
    "domain_alert_days": "30",
}
