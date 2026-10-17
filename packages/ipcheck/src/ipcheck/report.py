"""Full IP / URL report."""
from __future__ import annotations

import socket

from .dns import cmd_blocklist, cmd_dns, cmd_email
from .geo import fetch_geo, ip_properties, print_geo, print_vpn_assessment
from .history import history_add
from .net import is_ip, is_onion, parse_target, resolve_all, resolve_tor_socks, reverse_dns, run_with_timeout
from .output import bad, dim, good, row, say, section
from .probe import icmp_ping, ping
from .web import cmd_range, cmd_secure, cmd_web, dns_records_doh, registered_domain, whois_info


def _safe_step(label: str, fn, timeout: float = 25.0) -> None:
    say(dim(f"  → {label}…"))
    try:
        run_with_timeout(fn, timeout)
    except TimeoutError:
        section(label)
        row("Error", f"timed out after {timeout:.0f}s — skipped", bad)
    except KeyboardInterrupt:
        raise
    except Exception as e:
        section(label)
        row("Error", f"step failed ({e})", bad)


def _lookup_onion(host: str, path: str, scheme: str, socks_spec: str | None) -> bool:
    """Onion targets: Tor SOCKS only — skip DNS/geo/WHOIS/blocklists."""
    say(dim(f"Looking up {host} via Tor SOCKS…"))
    section("Tor / onion mode")
    row("Address", host)
    row("Type", "onion (Tor hidden service)")
    if scheme or path not in ("/", ""):
        row("Input", (f"{scheme}://" if scheme else "") + host + (path if path != "/" else ""))
    row("Skipped", "DNS, geo, WHOIS, RDAP, blocklists, clearnet probe")

    try:
        socks = resolve_tor_socks(socks_spec, timeout=4.0)
        row("SOCKS", f"{socks[0]}:{socks[1]}")
        row("Proxy", "SOCKS5 reachable", good)
    except (OSError, TimeoutError) as e:
        row("Proxy", f"unreachable ({e})", bad)
        say(dim("Start Tor (9050) or Tor Browser (9150), or pass --socks HOST:PORT / IPCHECK_SOCKS."))
        return False

    _safe_step(
        "Website",
        lambda: cmd_web(host, path=path, prefer_scheme=scheme, socks=socks),
        60,
    )
    _safe_step(
        "TLS & security",
        lambda: cmd_secure(host, socks=socks),
        90,
    )
    history_add(host, host, None)
    say(dim("\n(Onion lookups only report page/TLS metadata reachable over Tor.)"))
    return True


def _reachability(host: str) -> None:
    section(f"Reachability ({host})")
    say(dim("  ICMP ping…"))
    icmp = icmp_ping(host, count=3, timeout=1.5)
    if not icmp:
        row("ICMP", "unresolved", bad)
    elif icmp.get("status") == "up":
        lat = icmp.get("avg_ms", icmp.get("min_ms", "-"))
        rx = icmp.get("received", "?")
        tx = icmp.get("sent", "?")
        row("ICMP", f"up — {lat} ms avg ({rx}/{tx})", good)
        row("IP used", icmp.get("ip", "-"))
    elif icmp.get("status") == "unavailable":
        row("ICMP", f"unavailable ({icmp.get('error', 'unknown')})", dim)
    else:
        row("ICMP", "no reply / filtered", bad)
        if icmp.get("ip"):
            row("IP", icmp.get("ip"))

    say(dim("  TCP probe…"))
    r = ping(host, count=1, timeout=1.0)
    if not r:
        row("TCP", "unresolved", bad)
        return
    if r.get("status") == "up":
        row("TCP", "up", good)
        if not icmp or icmp.get("ip") != r.get("ip"):
            row("IP used", r.get("ip", "-"))
        row("Port", r.get("port", "-"))
        row("Latency", f"{r.get('avg_ms', r.get('min_ms', '-'))} ms")
    else:
        row("TCP", "down / no open 80/443/53", bad)
        if not icmp or not icmp.get("ip"):
            row("IP", r.get("ip", "-"))


def lookup(target: str = "", *, socks: str | None = None) -> bool:
    """Run every available check for an IP, domain, or URL.

    For ``.onion`` hosts, uses Tor SOCKS (see ``socks`` / ``IPCHECK_SOCKS``)
    and skips DNS/geo/WHOIS — only website + TLS metadata over Tor.
    """
    host, path, scheme = parse_target(target) if target else ("", "/", "")

    if host and is_onion(host):
        return _lookup_onion(host, path, scheme, socks)

    if not host:
        say(dim("Looking up your public IP…"))
        try:
            geo = fetch_geo("")
        except (ConnectionError, ValueError) as e:
            say(f"Error: {e}")
            return False
        ip = geo["query"]
        section("Your public IP")
        row("IPv6" if ":" in ip else "IPv4", ip)
        say(dim("  reverse DNS…"))
        rdns = reverse_dns(ip)
        row("Reverse DNS", rdns)
        ip_properties(ip)
        section("Location & network")
        print_geo(geo)
        section("VPN / proxy check")
        print_vpn_assessment(geo, rdns)
        history_add("(my IP)", ip, geo)
        _safe_step("IP block owner", lambda: cmd_range(ip), 12)
        _safe_step("Blocklist", lambda: cmd_blocklist(ip), 10)
        _safe_step("Reachability", lambda: _reachability(ip), 15)
        return True

    say(dim(f"Looking up {host}…"))
    try:
        v4, v6 = resolve_all(host, timeout=4.0)
    except socket.gaierror as e:
        say(f"Error: could not resolve '{host}': {e}")
        return False
    if not (v4 or v6) and not is_ip(host):
        say(f"Error: no addresses for '{host}'")
        return False

    section(f"Addresses for {host}")
    if scheme or path not in ("/", ""):
        row("Input", (f"{scheme}://" if scheme else "") + host + (path if path != "/" else ""))
    if is_ip(host):
        row("Type", "IPv6" if ":" in host else "IPv4")
        row("Address", host)
        primary = host
    else:
        for ip in v4:
            row("IPv4 (A)", ip)
        for ip in v6:
            row("IPv6 (AAAA)", ip)
        if not v6:
            row("IPv6 (AAAA)", "none")
        primary = (v4 or v6)[0]
    say(dim("  reverse DNS…"))
    rdns = reverse_dns(primary)
    row("Reverse DNS", rdns)
    ip_properties(primary)

    section(f"Location & network ({primary})")
    geo = None
    try:
        geo = fetch_geo(primary)
        print_geo(geo)
        section("VPN / proxy check")
        print_vpn_assessment(geo, rdns)
    except (ConnectionError, ValueError) as e:
        row("Error", e)
    history_add(host, primary, geo)

    _safe_step("IP block owner", lambda: cmd_range(primary), 12)
    _safe_step("Blocklist", lambda: cmd_blocklist(primary), 10)
    _safe_step("Reachability", lambda: _reachability(host), 15)

    if is_ip(host):
        say(dim("\n(DNS / WHOIS / website / TLS / email checks need a domain name, not a bare IP.)"))
        return True

    apex = registered_domain(host)
    # Host records (A/AAAA/CNAME) + apex records (NS/MX/SOA/CAA/TXT) — www often has no MX/NS
    _safe_step(
        "DNS records",
        lambda: (
            section(f"DNS records for {host}"),
            dns_records_doh(host, types=("A", "AAAA", "CNAME", "TXT")),
            None if apex == host else (
                section(f"DNS records for {apex} (apex)"),
                dns_records_doh(apex, types=("NS", "MX", "TXT", "SOA", "CAA")),
            ),
        ),
        25,
    )
    _safe_step(
        "DNS resolvers",
        lambda: (cmd_dns(host, qtype="A"), cmd_dns(host, qtype="AAAA")),
        20,
    )
    _safe_step("Email DNS", lambda: cmd_email(apex), 15)
    _safe_step("WHOIS", lambda: (section("WHOIS"), whois_info(host)), 15)
    _safe_step("Website", lambda: cmd_web(host, path=path, prefer_scheme=scheme), 25)
    _safe_step("TLS & security", lambda: cmd_secure(host), 25)
    return True


# backwards-compatible alias
check_ip = lookup
