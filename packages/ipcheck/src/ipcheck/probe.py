"""TCP reachability probe."""
from __future__ import annotations

import socket
import time

from .config import PING_PORTS
from .net import clean_target, resolve_all


def find_port(ips, ports, timeout):
    for ip in ips:
        for p in ports:
            try:
                socket.create_connection((ip, p), timeout=timeout).close()
                return ip, p
            except OSError:
                continue
    return None


def ping(target: str, count: int = 1, timeout: float = 1.0):
    """Quiet TCP ping. Returns a stats dict or None if unresolved."""
    host = clean_target(target)
    try:
        v4, v6 = resolve_all(host)
    except socket.gaierror:
        return None
    ips = v4 + v6
    if not ips:
        return None
    found = find_port(ips, PING_PORTS, timeout)
    if not found:
        return {"host": host, "ip": ips[0], "status": "down"}
    ip, port = found
    times = []
    for i in range(count):
        try:
            start = time.perf_counter()
            socket.create_connection((ip, port), timeout=timeout).close()
            times.append((time.perf_counter() - start) * 1000)
        except OSError:
            pass
        if i + 1 < count:
            time.sleep(0.2)
    if not times:
        return {"host": host, "ip": ip, "port": port, "status": "down"}
    return {
        "host": host,
        "ip": ip,
        "port": port,
        "status": "up",
        "avg_ms": round(sum(times) / len(times), 2),
        "min_ms": round(min(times), 2),
    }
