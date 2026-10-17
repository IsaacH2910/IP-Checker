"""Geolocation and VPN heuristics."""
import ipaddress
import json
import urllib.error
import urllib.parse

from .config import API_URL
from .net import http_get
from .output import bad, good, row, warn, yes_no

def fetch_geo(ip: str = "", timeout: float = 6.0) -> dict:
    """Empty ip = your own public IP."""
    try:
        # Quote so IPv6 colons are path-safe.
        target = urllib.parse.quote(ip, safe="") if ip else ""
        data = json.loads(http_get(API_URL.format(target=target), timeout=timeout).decode())
    except urllib.error.HTTPError as e:
        raise ConnectionError(f"ip-api.com returned HTTP {e.code} (rate limit? free tier allows ~45/min).") from e
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise ConnectionError(f"Could not reach ip-api.com ({reason}). Check your internet.") from e
    except json.JSONDecodeError as e:
        raise ConnectionError(f"Bad response from ip-api.com: {e}") from e
    if data.get("status") != "success":
        raise ValueError(data.get("message", "lookup failed"))
    return data


def print_geo(geo: dict) -> None:
    row("Country", f"{geo.get('country', '-')} ({geo.get('countryCode', '')})")
    row("Region", f"{geo.get('regionName', '-')} ({geo.get('region', '')})")
    row("City", geo.get("city") or "-")
    row("Postal code", geo.get("zip") or "-")
    lat, lon = geo.get("lat"), geo.get("lon")
    row("Lat, Lon", f"{lat}, {lon}" if lat is not None else "-")
    if lat is not None and lon is not None:
        row("Map", f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=12/{lat}/{lon}")
    row("Timezone", geo.get("timezone") or "-")
    row("ISP", geo.get("isp") or "-")
    row("Organization", geo.get("org") or "-")
    row("AS", geo.get("as") or "-")
    row("AS name", geo.get("asname") or "-")
    row("Reverse (API)", geo.get("reverse") or "-")
    row("Mobile network", yes_no(geo.get("mobile")))
    row("Proxy / VPN", yes_no(geo.get("proxy")))
    row("Hosting / DC", yes_no(geo.get("hosting")))


VPN_KEYWORDS = ("vpn", "proxy", "tor exit", "nord", "expressvpn", "proton", "mullvad", "surfshark",
                "cyberghost", "private internet access", "windscribe", "m247", "datacamp",
                "hide.me", "ipvanish", "tunnel", "anonymi")


def vpn_signals(geo: dict, rdns: str):
    """Return (level, signals): level 2 = likely VPN/proxy, 1 = datacenter IP, 0 = not detected."""
    signals = []
    if geo.get("proxy"):
        signals.append("flagged as proxy / VPN / Tor by the lookup service")
    if geo.get("hosting"):
        signals.append("belongs to a hosting / datacenter network")
    text = " ".join(str(geo.get(k, "")) for k in ("isp", "org", "asname")).lower() + " " + (rdns or "").lower()
    hits = [k for k in VPN_KEYWORDS if k in text]
    if hits:
        signals.append("provider / hostname mentions: " + ", ".join(hits))
    level = 2 if (geo.get("proxy") or hits) else 1 if geo.get("hosting") else 0
    return level, signals


def print_vpn_assessment(geo: dict, rdns: str) -> None:
    """Best-effort guess whether an IP belongs to a VPN/proxy/datacenter. Not proof."""
    level, signals = vpn_signals(geo, rdns)
    if level == 2:
        row("VPN verdict", "LIKELY VPN/PROXY", bad)
    elif level == 1:
        row("VPN verdict", "POSSIBLE (datacenter IP - VPN, proxy or server)", warn)
    else:
        row("VPN verdict", "not detected (looks like a normal residential/business connection)", good)
    for s in signals:
        row("Signal", s)
    row("Note", "heuristic only; some VPNs are undetectable and none can be 'unmasked' from the IP alone")


def ip_properties(ip: str) -> None:
    a = ipaddress.ip_address(ip)
    kind = ("private" if a.is_private and not a.is_loopback else
            "loopback" if a.is_loopback else
            "link-local" if a.is_link_local else
            "multicast" if a.is_multicast else
            "reserved" if a.is_reserved else "public (global)")
    row("IP type", kind)

