"""Website, WHOIS, RDAP, TLS and security header checks."""
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
import warnings

from .config import UA
from .net import (
    clean_target,
    connect_tcp,
    fetch_http,
    http_get,
    is_ip,
    parse_target,
    resolve,
    run_with_timeout,
)
from .output import bad, dim, good, row, say, section, warn


def _print_verified_cert(cert: dict) -> None:
    def flat(items):
        return {k: v for rdn in items for (k, v) in rdn}

    subject, issuer = flat(cert.get("subject", ())), flat(cert.get("issuer", ()))
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    days = int((expires - time.time()) // 86400)
    row("Subject (CN)", subject.get("commonName", "-"))
    row("Issuer", issuer.get("organizationName", issuer.get("commonName", "-")))
    if cert.get("serialNumber"):
        row("Serial", cert["serialNumber"])
    row("Valid from", cert["notBefore"])
    row("Valid until", f"{cert['notAfter']} ({days} days left)", good if days > 30 else bad)
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    if sans:
        row("Alt names", ", ".join(sans[:5]) + (f" (+{len(sans) - 5} more)" if len(sans) > 5 else ""))


def tls_info(host: str, timeout: float = 6.0, socks: tuple[str, int] | None = None) -> None:
    try:
        raw = connect_tcp(host, 443, timeout=timeout, socks=socks)
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                cert = ss.getpeercert()
                row("TLS version", ss.version())
                row("Cipher", ss.cipher()[0])
                if cert:
                    _print_verified_cert(cert)
                return
        except ssl.SSLError:
            raw.close()
            raw = connect_tcp(host, 443, timeout=timeout, socks=socks)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                row("TLS version", ss.version())
                row("Cipher", ss.cipher()[0])
                der = ss.getpeercert(binary_form=True)
                if der:
                    row("Fingerprint (SHA256)", hashlib.sha256(der).hexdigest())
                    row("Note", "peer cert present but not publicly trusted (common for .onion)", dim)
                else:
                    row("Certificate", "none presented", warn)
    except (OSError, ssl.SSLError) as e:
        row("Error", f"TLS check failed ({e})", bad)


def whois_query(server: str, query: str, timeout: float = 6.0) -> str:
    def _do():
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall((query + "\r\n").encode())
            chunks = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode(errors="replace")
    return run_with_timeout(_do, timeout + 2.0)


def registered_domain(host: str) -> str:
    """Rough guess at the registrable domain (handles common co.uk style suffixes)."""
    parts = host.lower().split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def whois_info(host: str) -> None:
    domain = registered_domain(host)
    tld = domain.split(".")[-1]
    try:
        iana = whois_query("whois.iana.org", tld)
        server = next((l.split(":", 1)[1].strip() for l in iana.splitlines()
                       if l.lower().startswith(("refer:", "whois:")) and "://" not in l), None)
        if not server:
            row("Error", "no WHOIS server found for this TLD")
            return
        text = whois_query(server, domain)
        # Thin registries (e.g. Verisign) point at the registrar WHOIS
        thin = next((l.split(":", 1)[1].strip() for l in text.splitlines()
                     if l.lower().startswith("registrar whois server:") and l.split(":", 1)[1].strip()), None)
        if thin and thin.lower() != server.lower():
            try:
                text = whois_query(thin, domain) + "\n" + text
                server = f"{thin} (via {server})"
            except OSError:
                pass
    except OSError as e:
        row("Error", f"WHOIS failed ({e})")
        return

    wanted = ("domain name", "registrar", "creation date", "created", "registry expiry date",
              "expiry date", "expires", "updated date", "last updated", "name server",
              "nserver", "domain status", "status", "registrant organization", "registrant country",
              "registrant email", "admin email", "tech email", "dnssec")
    seen, shown = set(), 0
    row("Domain", domain)
    row("WHOIS server", server)
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = (x.strip() for x in line.split(":", 1))
        if val and any(key.lower().startswith(w) for w in wanted) and (key, val) not in seen:
            seen.add((key, val))
            row(key[:22], val)
            shown += 1
            if shown >= 18:
                break
    if shown == 0:
        row("Info", "no readable fields (registry may hide WHOIS data)")


_DNS_CODES = {"A": 1, "AAAA": 28, "CNAME": 5, "NS": 2, "MX": 15, "TXT": 16, "SOA": 6, "CAA": 257}


def dns_records_doh(host: str, timeout: float = 4.0, types=None) -> None:
    """DNS records via Google's public DNS-over-HTTPS JSON API."""
    codes = {k: _DNS_CODES[k] for k in (types or _DNS_CODES) if k in _DNS_CODES}
    any_ok = False
    for rtype, want in codes.items():
        url = f"https://dns.google/resolve?name={urllib.parse.quote(host)}&type={rtype}"
        try:
            answers = json.loads(http_get(url, timeout=timeout).decode()).get("Answer", [])
            any_ok = True
        except (OSError, ValueError) as e:
            row("Error", f"DNS {rtype} lookup failed ({e})")
            continue
        vals = [a["data"] for a in answers if a.get("type") == want]
        if not vals and rtype in ("SOA", "CAA"):
            continue
        for v in vals[:6]:
            row(rtype, v if len(v) <= 90 else v[:87] + "...")
        if len(vals) > 6:
            row(rtype, f"(+{len(vals) - 6} more)")
        if not vals and rtype not in ("SOA", "CAA"):
            row(rtype, "none")
    if not any_ok:
        row("Error", "all DNS lookups failed")
def _vcard_field(entity: dict, name: str):
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == name:
                val = item[3]
                if isinstance(val, list):
                    return " ".join(str(x) for x in val if x)
                return val
    except (KeyError, IndexError, TypeError):
        pass
    return None


def _vcard_name(entity: dict):
    return _vcard_field(entity, "fn")


def cmd_range(target: str) -> None:
    host = clean_target(target)
    try:
        ip = host if is_ip(host) else resolve(host)
    except (socket.gaierror, ValueError) as e:
        say(f"Error: could not resolve '{host}': {e}")
        return
    section(f"IP block owner for {ip}")
    say(dim("  fetching RDAP…"))
    try:
        # IPv6 colons must stay unencoded — rdap.org rejects %3A form.
        data = json.loads(http_get(f"https://rdap.org/ip/{ip}", timeout=8,
                                   headers={"Accept": "application/rdap+json"}).decode())
    except (OSError, ValueError) as e:
        row("Error", f"RDAP lookup failed ({getattr(e, 'reason', e)})")
        return
    row("Network name", data.get("name", "-"))
    row("Handle", data.get("handle", "-"))
    start, end = data.get("startAddress"), data.get("endAddress")
    if start and end:
        row("Range", f"{start} - {end}")
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c['length']}" for c in data.get("cidr0_cidrs", [])]
    if not cidrs and start and end:
        try:
            cidrs = [str(n) for n in ipaddress.summarize_address_range(
                ipaddress.ip_address(start), ipaddress.ip_address(end))][:6]
        except ValueError:
            pass
    for c in cidrs:
        row("CIDR", c)
    row("Type", data.get("type", "-"))
    row("Country", data.get("country", "-"))
    if data.get("parentHandle"):
        row("Parent", data["parentHandle"])
    for status in data.get("status", [])[:6]:
        row("Status", status)
    for ev in data.get("events", []):
        row(ev.get("eventAction", "event").title(), ev.get("eventDate", "-"))
    for ent in data.get("entities", []):
        roles = ", ".join(ent.get("roles", [])) or "contact"
        name = _vcard_name(ent)
        if name:
            row("Organization", f"{name} ({roles})")
        email = _vcard_field(ent, "email")
        if email:
            row("Abuse/contact", f"{email} ({roles})")
        phone = _vcard_field(ent, "tel")
        if phone:
            row("Phone", f"{phone} ({roles})")
        for link in ent.get("links", [])[:2]:
            if link.get("href") and link.get("rel") in ("self", "about", "alternate", None):
                row("Contact URL", link["href"])
    for rem in data.get("remarks", [])[:2]:
        for line in rem.get("description", [])[:3]:
            row("Remark", line)
    for link in data.get("links", [])[:3]:
        if link.get("href") and "rdap" not in (link.get("rel") or ""):
            row("More info", link["href"])


CDN_HEADERS = {"cf-ray": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront", "x-fastly-request-id": "Fastly",
               "x-served-by": "Fastly / Varnish", "x-akamai-transformed": "Akamai", "x-vercel-id": "Vercel",
               "x-nf-request-id": "Netlify", "x-azure-ref": "Azure Front Door", "x-sucuri-id": "Sucuri",
               "x-github-request-id": "GitHub Pages", "fly-request-id": "Fly.io"}
TECH_HINTS = (("wp-content", "WordPress"), ("/_next/", "Next.js"), ("__next_data__", "Next.js"),
              ("cdn.shopify.com", "Shopify"), ("drupal", "Drupal"), ("joomla", "Joomla"),
              ("/_nuxt/", "Nuxt"), ("ng-version", "Angular"), ("gatsby", "Gatsby"),
              ("wixstatic", "Wix"), ("squarespace", "Squarespace"), ("data-reactroot", "React"),
              ("cdn.jsdelivr.net/npm/vue", "Vue"), ("bootstrap", "Bootstrap"), ("jquery", "jQuery"))


def cmd_web(target: str, path: str = "/", prefer_scheme: str = "", socks: tuple[str, int] | None = None) -> None:
    host, parsed_path, parsed_scheme = parse_target(target)
    if path == "/" and parsed_path:
        path = parsed_path
    if not prefer_scheme:
        prefer_scheme = parsed_scheme
    schemes = []
    if prefer_scheme in ("https", "http"):
        schemes.append(prefer_scheme)
    for s in ("https", "http"):
        if s not in schemes:
            schemes.append(s)
    # Tor is slower; give onion fetches more time.
    timeout = 20.0 if socks else 6.0
    res, last = None, None
    for scheme in schemes:
        try:
            res = fetch_http(f"{scheme}://{host}{path or '/'}", timeout=timeout, socks=socks)
            break
        except (OSError, http.client.HTTPException, TimeoutError) as e:
            last = e
    if not res:
        say(f"Error: could not fetch {host} ({last})")
        return
    h = res["headers"]
    section(f"Website info for {host}")
    row("Final URL", res["url"])
    row("Status", f"{res['status']} {res['reason']}")
    if len(res["chain"]) > 1:
        for i, (code, url) in enumerate(res["chain"], 1):
            row(f"Hop {i}", f"{code}  {url}")
    for key, label in (("server", "Server"), ("x-powered-by", "Powered by"), ("via", "Via"),
                       ("content-type", "Content-Type"), ("content-length", "Size (bytes)"),
                       ("content-language", "Language"), ("x-frame-options", "X-Frame-Options"),
                       ("strict-transport-security", "HSTS"), ("cache-control", "Cache-Control")):
        if h.get(key):
            row(label, h[key] if len(h[key]) < 80 else h[key][:77] + "...")
    cdns = sorted({name for hdr, name in CDN_HEADERS.items() if hdr in h})
    server = h.get("server", "").lower()
    for s, name in (("cloudflare", "Cloudflare"), ("akamai", "Akamai"), ("cloudfront", "Amazon CloudFront")):
        if s in server and name not in cdns:
            cdns.append(name)
    row("CDN / host", ", ".join(cdns) if cdns else "none detected")
    body = res["body"].decode(errors="replace")
    low = body.lower()

    def _meta(*patterns):
        for pat in patterns:
            m = re.search(pat, body, re.I | re.S)
            if m:
                return " ".join(m.group(1).split())
        return None

    title = _meta(r"<title[^>]*>(.*?)</title>")
    og_title = _meta(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)',
                     r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:title["\']')
    row("Page title", (title or og_title or "(empty)")[:100])
    desc = _meta(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)',
                 r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']description["\']',
                 r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)')
    if desc:
        row("Description", desc[:120])
    gen = _meta(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']')
    if gen:
        row("Generator", gen[:100])
    techs = []
    for needle, name in TECH_HINTS:
        if needle in low and name not in techs:
            techs.append(name)
    row("Tech hints", ", ".join(techs) if techs else "none detected (page is minimal or hides it)")
    if res["cookies"]:
        names = []
        for c in res["cookies"][:8]:
            name = c.split("=", 1)[0]
            flags = []
            cl = c.lower()
            if "httponly" in cl:
                flags.append("HttpOnly")
            if "secure" in cl:
                flags.append("Secure")
            names.append(name + (f" ({', '.join(flags)})" if flags else ""))
        row("Cookies set", ", ".join(names))
    base = res["url"]
    for extra_path, label in (
        ("/robots.txt", "robots.txt"),
        ("/favicon.ico", "favicon"),
        ("/.well-known/security.txt", "security.txt"),
        ("/sitemap.xml", "sitemap.xml"),
    ):
        try:
            er = fetch_http(
                urllib.parse.urljoin(base, extra_path),
                read_limit=512,
                max_redirects=2,
                timeout=12 if socks else 4,
                socks=socks,
            )
            row(label, f"{er['status']} {er['reason']} @ {er['url']}")
        except (OSError, http.client.HTTPException, TimeoutError):
            row(label, "unreachable", dim)


SEC_HEADERS = (("strict-transport-security", "HSTS"), ("content-security-policy", "CSP"),
               ("x-frame-options", "X-Frame-Options"), ("x-content-type-options", "X-Content-Type-Options"),
               ("referrer-policy", "Referrer-Policy"), ("permissions-policy", "Permissions-Policy"))


def tls_versions(host: str, socks: tuple[str, int] | None = None) -> None:
    conn_timeout = 12.0 if socks else 3.0
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3)):
        weak = name in ("TLS 1.0", "TLS 1.1")
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = ver
            with connect_tcp(host, 443, timeout=conn_timeout, socks=socks) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    pass
            row(name, "supported" + (" (outdated - should be disabled)" if weak else ""), bad if weak else good)
        except ssl.SSLError:
            row(name, "not supported", good if weak else warn)
        except (ValueError, OSError) as e:
            row(name, f"could not test ({e})", dim)


def _port_open(host: str, port: int, socks: tuple[str, int] | None = None, timeout: float = 8.0) -> bool:
    try:
        with connect_tcp(host, port, timeout=timeout, socks=socks):
            return True
    except (OSError, TimeoutError):
        return False


def _print_security_headers(headers: dict) -> None:
    present = 0
    for key, label in SEC_HEADERS:
        val = headers.get(key)
        if not val and key == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
            val = "(covered by CSP frame-ancestors)"
        if val:
            present += 1
            row(label, val if len(val) < 70 else val[:67] + "...", good)
        else:
            row(label, "MISSING", bad)
    leaks = [f"{k}: {headers[k]}" for k in ("server", "x-powered-by") if re.search(r"\d", headers.get(k, ""))]
    for leak in leaks:
        row("Version leak", leak, warn)
    grade = "A" if present == 6 else "B" if present >= 5 else "C" if present >= 3 else "D" if present >= 1 else "F"
    row("Score", f"{present}/{len(SEC_HEADERS)} headers present (grade {grade})",
        good if present >= 5 else warn if present >= 3 else bad)


def cmd_secure(target: str, socks: tuple[str, int] | None = None) -> None:
    host = clean_target(target)
    probe_timeout = 12.0 if socks else 3.0
    https_ok = _port_open(host, 443, socks=socks, timeout=probe_timeout)

    if not https_ok:
        section(f"TLS / HTTPS for {host}")
        row("HTTPS", "not available (port 443 closed / refused)", warn)
        row("Note", "skipping TLS checks — common for HTTP-only .onion sites", dim)
        section("HTTP security headers")
        try:
            res = fetch_http(
                f"http://{host}/",
                read_limit=1,
                timeout=20.0 if socks else 6.0,
                socks=socks,
            )
        except (OSError, http.client.HTTPException, TimeoutError) as e:
            row("Error", f"could not fetch headers ({e})", bad)
            return
        row("Fetched via", res["url"], dim)
        _print_security_headers(res["headers"])
        return

    section(f"TLS protocols for {host}")
    tls_versions(host, socks=socks)
    section("Certificate")
    try:
        ctx = ssl.create_default_context()
        with connect_tcp(host, 443, timeout=15.0 if socks else 6.0, socks=socks) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                row("Trust", "valid and trusted, hostname matches", good)
    except ssl.SSLCertVerificationError as e:
        msg = getattr(e, "verify_message", None) or str(e)
        note = " (common for .onion)" if socks else ""
        row("Trust", f"INVALID: {msg}{note}", bad if not socks else warn)
    except (OSError, ssl.SSLError) as e:
        row("Trust", f"could not connect ({e})", bad)
    tls_info(host, timeout=15.0 if socks else 6.0, socks=socks)

    section("HTTP security headers")
    try:
        res = fetch_http(
            f"https://{host}/",
            read_limit=1,
            timeout=20.0 if socks else 6.0,
            socks=socks,
        )
    except (OSError, http.client.HTTPException, TimeoutError) as e:
        row("Error", f"could not fetch headers ({e})", bad)
        return
    _print_security_headers(res["headers"])
