"""TCP and ICMP reachability probes."""
from __future__ import annotations

import platform
import re
import socket
import subprocess
import time

from .config import PING_PORTS
from .net import clean_target, is_ip, resolve_all

_RTT_RE = re.compile(
    r"(?:round-trip|rtt)\s+min/avg/max(?:/(?:stddev|mdev))?\s*=\s*"
    r"([\d.]+)/([\d.]+)/([\d.]+)",
    re.I,
)
_TIME_RE = re.compile(r"time[=<]([\d.]+)\s*ms", re.I)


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


def _ping_cmd(ip: str, count: int, timeout: float) -> list[str]:
    """Build a system ``ping`` argv for the current platform."""
    system = platform.system()
    v6 = ":" in ip
    if system == "Windows":
        wait_ms = max(1, int(timeout * 1000))
        cmd = ["ping", "-n", str(count), "-w", str(wait_ms)]
        if v6:
            cmd.append("-6")
        cmd.append(ip)
        return cmd
    # macOS / BSD: -W is milliseconds; Linux: -W is seconds
    if system == "Darwin":
        wait = str(max(1, int(timeout * 1000)))
        binary = "ping6" if v6 else "ping"
        return [binary, "-c", str(count), "-W", wait, ip]
    # Linux and others
    wait = str(max(1, int(timeout)))
    cmd = ["ping", "-c", str(count), "-W", wait]
    if v6:
        cmd.append("-6")
    cmd.append(ip)
    return cmd


def _parse_icmp_output(text: str) -> tuple[float | None, float | None, int, int]:
    """Return (min_ms, avg_ms, transmitted, received) from ping stdout/stderr."""
    tx = rx = 0
    m = re.search(r"(\d+)\s+packets?\s+transmitted.*?(\d+)\s+(?:packets?\s+)?received", text, re.I | re.S)
    if m:
        tx, rx = int(m.group(1)), int(m.group(2))
    # Windows: "Packets: Sent = 4, Received = 4"
    if not tx:
        m = re.search(r"Sent\s*=\s*(\d+).*?Received\s*=\s*(\d+)", text, re.I | re.S)
        if m:
            tx, rx = int(m.group(1)), int(m.group(2))

    m = _RTT_RE.search(text)
    if m:
        return float(m.group(1)), float(m.group(2)), tx, rx

    # Windows: "Minimum = 12ms, Maximum = 15ms, Average = 13ms"
    m = re.search(
        r"Minimum\s*=\s*([\d.]+)ms.*?Maximum\s*=\s*([\d.]+)ms.*?Average\s*=\s*([\d.]+)ms",
        text,
        re.I | re.S,
    )
    if m:
        return float(m.group(1)), float(m.group(3)), tx, rx

    times = [float(x) for x in _TIME_RE.findall(text)]
    if times:
        return min(times), sum(times) / len(times), tx or len(times), rx or len(times)
    return None, None, tx, rx


def icmp_ping(target: str, count: int = 3, timeout: float = 2.0):
    """ICMP echo via the system ``ping`` binary.

    Returns a stats dict, or None if the host cannot be resolved / ping is missing.
    """
    host = clean_target(target)
    if is_ip(host):
        ip = host
    else:
        try:
            v4, v6 = resolve_all(host)
        except socket.gaierror:
            return None
        ips = v4 + v6
        if not ips:
            return None
        ip = ips[0]

    cmd = _ping_cmd(ip, count, timeout)
    # Hard cap so a hung ping never freezes the report.
    overall = timeout * count + 2.0
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=overall,
        )
    except FileNotFoundError:
        return {
            "host": host,
            "ip": ip,
            "status": "unavailable",
            "error": "ping binary not found",
        }
    except subprocess.TimeoutExpired:
        return {"host": host, "ip": ip, "status": "down", "error": "timed out"}

    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    min_ms, avg_ms, tx, rx = _parse_icmp_output(text)
    if rx > 0 and (avg_ms is not None or min_ms is not None):
        out = {
            "host": host,
            "ip": ip,
            "status": "up",
            "sent": tx or count,
            "received": rx,
        }
        if avg_ms is not None:
            out["avg_ms"] = round(avg_ms, 2)
        if min_ms is not None:
            out["min_ms"] = round(min_ms, 2)
        return out
    if "Operation not permitted" in text or "Permission denied" in text:
        return {
            "host": host,
            "ip": ip,
            "status": "unavailable",
            "error": "ICMP not permitted",
        }
    return {
        "host": host,
        "ip": ip,
        "status": "down",
        "sent": tx or count,
        "received": rx,
    }
