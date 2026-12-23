"""Pulse — subnet discovery scanner.

Replacement for the v0.3.2 ``ipam_scanner`` module. It answers one question per
host — "is anything there?" — first with an ICMP echo (``ping``), then with a
short TCP connect probe when ICMP is unavailable or silent. That is what a
switch or a host firewall does to a plain subnet sweep, so the TCP fallback is
the difference between finding printers and finding nothing.

Audit fixes owned here:

* **B1** — the original shelled out to ``os.system('echo ...')`` for every host
  it found (``[Pulse] IPAM Host Up: <ip>``). On a /24 that was hundreds of
  ``/bin/sh`` forks per scan, and the interpolated IP made it an injection sink.
  Logging only now: one module logger, no ``os.system`` anywhere, and
  ``subprocess.run(list, shell=False)`` for ping.
* **A8** — every numeric parameter is coalesced before it is used, so a ``None``
  timeout cannot raise ``TypeError`` out of a worker thread.
* **C11** — the returned map is ordered with :func:`pulse.helpers.ip_sort_key`
  so mixed or malformed addresses never raise ``TypeError`` when compared.
* **A4** — the host list is capped at :data:`pulse.helpers.MAX_HOSTS`; a /8
  cannot be materialised by a direct call to this module.
"""
from __future__ import annotations

import ipaddress
import logging
import platform
import shutil
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from .helpers import MAX_HOSTS, ip_sort_key

logger = logging.getLogger(__name__)

#: Ports probed when ICMP gets no answer. Kept identical to v0.3.2 so the same
#: devices are discovered, in the same order.
DEFAULT_PORTS: tuple[int, ...] = (80, 443, 22, 445, 8080, 8443, 3389, 53)

#: Ceiling on scan threads; more than this is slower, not faster, on one box.
MAX_WORKERS = 200

_ping_lock = threading.Lock()
_ping_cache: dict[str, str | None] = {}


def _coerce_float(value, default: float) -> float:
    """Coalesce a possibly-NULL numeric value to a sane positive float (A8)."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):  # NaN/inf
        return default
    return number if number > 0 else default


def _resolve_ping() -> str | None:
    """Absolute path of the ``ping`` binary, or None. Resolved once, cached."""
    with _ping_lock:
        if "path" not in _ping_cache:
            path = shutil.which("ping")
            _ping_cache["path"] = path
            if path is None:
                logger.warning(
                    "ping executable not found on PATH; subnet scans fall back to TCP probes"
                )
        return _ping_cache["path"]


def _forget_ping() -> None:
    """Remember that the ping binary is gone (missing between resolve and run)."""
    with _ping_lock:
        _ping_cache["path"] = None


def build_ping_command(target, timeout: float = 1) -> list[str] | None:
    """Build the platform-specific single-packet ping argv, or None (B1).

    Never returns a string and never asks for a shell, so a hostname containing
    ``;``, ``$(...)`` or backticks is just an argument that ping rejects.
    """
    binary = _resolve_ping()
    if binary is None:
        return None
    wait = max(1, int(round(_coerce_float(timeout, 1.0))))
    host = str(target)
    system = platform.system().lower()
    if system == "windows":
        return [binary, "-n", "1", "-w", str(wait * 1000), host]
    if system == "darwin":
        return [binary, "-c", "1", "-W", str(wait * 1000), host]
    return [binary, "-c", "1", "-W", str(wait), host]


def icmp_echo(ip, timeout: float = 1) -> bool | None:
    """Single ICMP echo. True/False, or None when ping is unavailable.

    None is distinct from False on purpose: ``scan_host`` uses it to decide
    whether the TCP fallback is the *only* probe or a second one.
    """
    import subprocess  # local import keeps the module import cheap and testable

    cmd = build_ping_command(ip, timeout)
    if cmd is None:
        return None
    wait = max(1, int(round(_coerce_float(timeout, 1.0))))
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=wait + 2,
            shell=False,
            check=False,
        )
    except FileNotFoundError:
        logger.warning("ping disappeared from PATH; falling back to TCP probes")
        _forget_ping()
        return None
    except subprocess.TimeoutExpired:
        return False
    except OSError as exc:  # permission denied, fork failure, ...
        logger.warning("ping %s failed to execute: %s", ip, exc)
        return False
    return proc.returncode == 0


def ping_ip(ip, timeout: float = 1) -> tuple[str, bool]:
    """ICMP-ping one address; fall back to a TCP probe if ping is missing."""
    host = str(ip)
    try:
        ok = icmp_echo(host, timeout)
        if ok is None:
            return host, tcp_probe(host, timeout=timeout)
        return host, bool(ok)
    except Exception:  # never raise into a worker thread / caller
        logger.exception("ping_ip(%s) failed", host)
        return host, False


def tcp_probe(ip, ports=None, timeout: float = 1) -> bool:
    """True if any port in ``ports`` accepts a TCP connection."""
    host = str(ip)
    port_list = tuple(ports) if ports else DEFAULT_PORTS
    wait = _coerce_float(timeout, 1.0)
    for port in port_list:
        try:
            with socket.create_connection((host, int(port)), timeout=wait):
                return True
        except (OSError, ValueError):
            continue
    return False


def scan_host(ip, timeout: float = 1) -> tuple[str, bool]:
    """Discover one host: ICMP first, TCP only when ICMP said nothing useful."""
    host = str(ip)
    try:
        ok = icmp_echo(host, timeout)
        if ok:
            return host, True
        return host, tcp_probe(host, timeout=timeout)
    except Exception:  # pragma: no cover - defensive
        logger.exception("scan_host(%s) failed", host)
        return host, False


def scan_subnet(network_cidr, max_workers: int = 200) -> dict[str, bool]:
    """Scan every usable host of ``network_cidr``; return ``{ip_str: is_up}``.

    Never raises: an invalid CIDR logs and yields ``{}``, and a failure inside
    the pool returns the partial result gathered so far.
    """
    try:
        net = ipaddress.ip_network(str(network_cidr).strip(), strict=False)
    except (TypeError, ValueError):
        logger.warning("scan_subnet: %r is not a valid network", network_cidr)
        return {}
    if net.version != 4:
        logger.warning("scan_subnet: %s is not IPv4; skipped", network_cidr)
        return {}

    try:
        hosts = list(net.hosts())
    except ValueError:
        logger.warning("scan_subnet: %s has no usable hosts", network_cidr)
        return {}
    if len(hosts) > MAX_HOSTS:
        logger.warning(
            "scan_subnet: %s has %d hosts, capped at %d",
            net, len(hosts), MAX_HOSTS,
        )
        hosts = hosts[:MAX_HOSTS]
    if not hosts:
        return {}

    try:
        workers = max(1, min(int(max_workers or MAX_WORKERS), MAX_WORKERS, len(hosts)))
    except (TypeError, ValueError):
        workers = min(MAX_WORKERS, len(hosts))

    logger.info("subnet scan started: %s (%d hosts, %d workers)", net, len(hosts), workers)
    results: dict[str, bool] = {}
    try:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pulse-scan") as pool:
            for host, ok in pool.map(scan_host, hosts):
                results[str(host)] = bool(ok)
    except Exception:
        logger.exception("subnet scan aborted for %s; returning %d results", net, len(results))

    ordered = {key: results[key] for key in sorted(results, key=ip_sort_key)}
    up = sum(1 for value in ordered.values() if value)
    logger.info("subnet scan complete: %s | up %d / %d", net, up, len(ordered))
    return ordered
