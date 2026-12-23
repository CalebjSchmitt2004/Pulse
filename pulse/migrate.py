"""Lightweight additive migration for Pulse (A6).

v0.3.2 shipped a migration script that hardcoded ``/app/instance/ipam_uptime.db``
and ran ``ALTER TABLE monitor_group ...`` unconditionally, so any database
without that table (or any deployment outside Docker) crashed on boot with
``OperationalError: no such table``.

This version:

* derives the database path from ``app.config["SQLALCHEMY_DATABASE_URI"]``
  (never a hardcoded container path) and accepts an explicit path/config for
  tests,
* inspects ``PRAGMA table_info`` before every ``ALTER TABLE`` and skips a table
  that does not exist instead of raising,
* wraps every statement in ``try/except`` and reports a summary instead of
  aborting the boot,
* backfills NULLs left in numeric columns so the ORM never does arithmetic on
  ``None`` (A8).

The schema itself is unchanged: only new, nullable/defaulted columns are added,
which keeps a v0.3.2 database byte-compatible.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any

log = logging.getLogger(__name__)

#: ``(table, column, column DDL, idempotent backfill SQL)``
COLUMN_MIGRATIONS: tuple[tuple[str, str, str, str | None], ...] = (
    ("monitor_group", "sort_order", "INTEGER DEFAULT 0",
     "UPDATE monitor_group SET sort_order = id WHERE sort_order IS NULL"),
    ("monitor_group", "color", "VARCHAR(32) DEFAULT '#3b82f6'",
     "UPDATE monitor_group SET color = '#3b82f6' WHERE color IS NULL"),
    ("monitor_group", "created_at", "DATETIME", None),
    ("monitor", "sort_order", "INTEGER DEFAULT 0",
     "UPDATE monitor SET sort_order = id WHERE sort_order IS NULL"),
    ("monitor", "retry_count", "INTEGER DEFAULT 0",
     "UPDATE monitor SET retry_count = 0 WHERE retry_count IS NULL"),
    ("monitor", "last_cert_check", "TIMESTAMP", None),
    ("monitor", "last_domain_check", "TIMESTAMP", None),
    ("ip_address", "missed_scans", "INTEGER DEFAULT 0",
     "UPDATE ip_address SET missed_scans = 0 WHERE missed_scans IS NULL"),
    ("webhook", "is_default", "INTEGER DEFAULT 0",
     "UPDATE webhook SET is_default = 0 WHERE is_default IS NULL"),
)

#: Indexes the frozen models declare. ``create_all`` only builds them for new
#: tables, so a legacy database needs them created explicitly.
INDEX_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("ix_ip_subnet_status", "ip_address", "subnet_id, status"),
    ("ix_monitor_paused", "monitor", "is_paused"),
    ("ix_check_monitor_time", "monitor_check", "monitor_id, timestamp"),
)

_SQLITE_PREFIXES = ("sqlite:///", "sqlite+pysqlite:///")


def database_path(database_uri: str | None, instance_path: str | None = None) -> str | None:
    """Turn a SQLAlchemy URL (or bare path) into an absolute sqlite file path.

    Returns ``None`` for in-memory databases and non-sqlite backends.
    """
    if not database_uri:
        return None
    uri = str(database_uri).strip()
    if not uri:
        return None

    for prefix in _SQLITE_PREFIXES:
        if uri.startswith(prefix):
            path = uri[len(prefix):]
            break
    else:
        if uri in ("sqlite://", "sqlite+pysqlite://", ":memory:"):
            return None
        if "://" in uri:
            return None  # postgres/mysql: nothing to migrate with sqlite3
        path = uri

    path = path.split("?", 1)[0].strip()
    if not path or path == ":memory:":
        return None
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        base = instance_path or os.getcwd()
        path = os.path.join(base, path)
    return os.path.abspath(path)


def _resolve_path(db_path: str | None, config: dict[str, Any] | None) -> str | None:
    if db_path:
        instance_path = (config or {}).get("INSTANCE_PATH")
        return database_path(db_path, instance_path)

    if config is None:
        try:  # inside a request/app context: read the live config
            from flask import current_app

            config = dict(current_app.config)
        except Exception:
            config = None

    if config:
        return database_path(
            config.get("SQLALCHEMY_DATABASE_URI"), config.get("INSTANCE_PATH")
        )

    uri = os.environ.get("PULSE_DATABASE_URI") or os.environ.get("PULSE_DATABASE")
    return database_path(uri)


def run_migrations(
    db_path: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Add any missing columns/indexes to an existing database.

    Safe to call on every boot and on a database that does not exist yet.
    Never raises.
    """
    summary: dict[str, Any] = {
        "database": None,
        "applied": [],
        "backfilled": [],
        "skipped": [],
        "errors": [],
    }

    try:
        path = _resolve_path(db_path, config)
    except Exception as exc:  # pragma: no cover - defensive
        summary["errors"].append(f"could not resolve database path: {exc}")
        return summary

    if path is None:
        summary["skipped"].append("not a file-backed sqlite database")
        return summary

    summary["database"] = path
    if not os.path.exists(path):
        summary["skipped"].append("database does not exist yet")
        return summary
    if os.path.getsize(path) == 0:
        summary["skipped"].append("database file is empty")
        return summary

    conn = None
    try:
        conn = sqlite3.connect(path, timeout=10)
        cursor = conn.cursor()

        def columns(table: str) -> set[str] | None:
            try:
                cursor.execute(f'PRAGMA table_info("{table}")')
                rows = cursor.fetchall()
            except sqlite3.Error as exc:
                summary["errors"].append(f"PRAGMA {table}: {exc}")
                return None
            if not rows:
                summary["skipped"].append(f"table {table} missing")
                return None
            return {row[1] for row in rows}

        for table, column, ddl, backfill in COLUMN_MIGRATIONS:
            existing = columns(table)
            if existing is None:
                continue
            if column not in existing:
                try:
                    cursor.execute(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {ddl}')
                    conn.commit()
                    summary["applied"].append(f"{table}.{column}")
                except sqlite3.Error as exc:
                    summary["errors"].append(f"ADD COLUMN {table}.{column}: {exc}")
                    continue
            if backfill:
                try:
                    cursor.execute(backfill)
                    if cursor.rowcount and cursor.rowcount > 0:
                        summary["backfilled"].append(f"{table}.{column} ({cursor.rowcount} rows)")
                    conn.commit()
                except sqlite3.Error as exc:
                    summary["errors"].append(f"backfill {table}.{column}: {exc}")

        for name, table, columns_sql in INDEX_MIGRATIONS:
            existing = columns(table)
            if existing is None:
                continue
            try:
                cursor.execute(
                    f'CREATE INDEX IF NOT EXISTS "{name}" ON "{table}" ({columns_sql})'
                )
                conn.commit()
            except sqlite3.Error as exc:
                summary["errors"].append(f"index {name}: {exc}")

        conn.commit()
    except sqlite3.Error as exc:
        summary["errors"].append(f"sqlite: {exc}")
    except Exception as exc:  # pragma: no cover - defensive
        summary["errors"].append(f"unexpected: {exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # pragma: no cover
                pass

    if summary["applied"]:
        log.info("Pulse migration applied: %s", ", ".join(summary["applied"]))
    if summary["errors"]:
        log.warning("Pulse migration errors: %s", "; ".join(summary["errors"]))
    return summary


def migrate() -> dict[str, Any]:
    """CLI entry point (``python -m pulse.migrate``); prints the summary."""
    summary = run_migrations()
    if summary["database"] is None:
        print("No file-backed sqlite database to migrate.")
    else:
        print(f"Database: {summary['database']}")
        print(f"  columns added : {len(summary['applied'])}")
        for item in summary["applied"]:
            print(f"    + {item}")
        for item in summary["backfilled"]:
            print(f"    ~ {item}")
        for item in summary["skipped"]:
            print(f"    - {item}")
        for item in summary["errors"]:
            print(f"    ! {item}")
        if not summary["applied"] and not summary["errors"]:
            print("  database is already up to date.")
    return summary


if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO)
    migrate()
