use crate::config::UA;
use crate::net::{
    clean_target, fetch_http, http_client, http_client_socks, http_get, is_ip, parse_target,
    resolve, socks5_connect_std, HttpResult,
};
use crate::output::{bad, dim, good, row, row_colored, say, section, warn};
use openssl::hash::MessageDigest;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use regex::Regex;
use serde_json::Value;
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcp;
use tokio::time::timeout;
use url::Url;

type SocksAddr = (String, u16);

fn connect_443(host: &str, socks: Option<&SocksAddr>, timeout_secs: f64) -> Result<TcpStream, String> {
    if let Some((ph, pp)) = socks {
        socks5_connect_std(ph, *pp, host, 443, timeout_secs)
    } else {
        let addr = resolve_443(host)?;
        TcpStream::connect_timeout(&addr, Duration::from_secs_f64(timeout_secs))
            .map_err(|e| e.to_string())
    }
}

fn port_open(host: &str, port: u16, socks: Option<&SocksAddr>, timeout_secs: f64) -> bool {
    let result = if let Some((ph, pp)) = socks {
        socks5_connect_std(ph, *pp, host, port, timeout_secs)
    } else {
        use std::net::ToSocketAddrs;
        match (host, port).to_socket_addrs() {
            Ok(mut addrs) => match addrs.next() {
                Some(addr) => TcpStream::connect_timeout(&addr, Duration::from_secs_f64(timeout_secs))
                    .map_err(|e| e.to_string()),
                None => Err("resolve failed".into()),
            },
            Err(e) => Err(e.to_string()),
        }
    };
    result.map(|s| {
        drop(s);
        true
    })
    .unwrap_or(false)
}

fn print_security_headers(headers: &std::collections::HashMap<String, String>) {
    let mut present = 0;
    for (key, label) in SEC_HEADERS {
        let mut val = headers.get(*key).cloned();
        if val.is_none()
            && *key == "x-frame-options"
            && headers
                .get("content-security-policy")
                .map(|c| c.contains("frame-ancestors"))
                .unwrap_or(false)
        {
            val = Some("(covered by CSP frame-ancestors)".into());
        }
        match val {
            Some(v) => {
                present += 1;
                let shown = if v.len() < 70 {
                    v
                } else {
                    format!("{}...", &v[..67])
                };
                row_colored(label, shown, good);
            }
            None => row_colored(label, "MISSING", bad),
        }
    }
    for k in ["server", "x-powered-by"] {
        if let Some(v) = headers.get(k) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                row_colored("Version leak", format!("{k}: {v}"), warn);
            }
        }
    }
    let grade = if present == 6 {
        "A"
    } else if present >= 5 {
        "B"
    } else if present >= 3 {
        "C"
    } else if present >= 1 {
        "D"
    } else {
        "F"
    };
    row_colored(
        "Score",
        format!("{present}/{} headers present (grade {grade})", SEC_HEADERS.len()),
        if present >= 5 {
            good
        } else if present >= 3 {
            warn
        } else {
            bad
        },
    );
}

pub async fn whois_query(server: &str, query: &str, timeout_secs: f64) -> Result<String, String> {
    let overall = Duration::from_secs_f64(timeout_secs + 2.0);
    timeout(overall, async {
        let addr = format!("{server}:43");
        let mut stream = timeout(
            Duration::from_secs_f64(timeout_secs),
            TokioTcp::connect(&addr),
        )
        .await
        .map_err(|_| "WHOIS connect timed out".to_string())?
        .map_err(|e| e.to_string())?;
        let payload = format!("{query}\r\n");
        stream
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = timeout(
                Duration::from_secs_f64(timeout_secs),
                stream.read(&mut tmp),
            )
            .await
            .map_err(|_| "WHOIS read timed out".to_string())?
            .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 512_000 {
                break;
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    })
    .await
    .map_err(|_| "WHOIS timed out".to_string())?
}

pub fn registered_domain(host: &str) -> String {
    let lower = host.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3
        && parts[parts.len() - 1].len() == 2
        && matches!(
            parts[parts.len() - 2],
            "co" | "com" | "org" | "net" | "gov" | "ac" | "edu"
        )
    {
        return parts[parts.len() - 3..].join(".");
    }
    if parts.len() >= 2 {
        parts[parts.len() - 2..].join(".")
    } else {
        host.to_string()
    }
}

pub async fn whois_info(host: &str) {
    let domain = registered_domain(host);
    let tld = domain.split('.').next_back().unwrap_or("");
    let (server, text) = match async {
        let iana = whois_query("whois.iana.org", tld, 6.0).await?;
        let server = iana
            .lines()
            .find(|l| {
                let ll = l.to_lowercase();
                (ll.starts_with("refer:") || ll.starts_with("whois:")) && !l.contains("://")
            })
            .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()))
            .ok_or_else(|| "no WHOIS server found for this TLD".to_string())?;
        let mut text = whois_query(&server, &domain, 6.0).await?;
        let thin = text.lines().find_map(|l| {
            let ll = l.to_lowercase();
            if ll.starts_with("registrar whois server:") {
                l.split_once(':').map(|(_, v)| v.trim().to_string())
            } else {
                None
            }
        });
        let mut server_label = server.clone();
        if let Some(thin) = thin {
            if !thin.is_empty() && thin.to_lowercase() != server.to_lowercase() {
                if let Ok(extra) = whois_query(&thin, &domain, 6.0).await {
                    text = format!("{extra}\n{text}");
                    server_label = format!("{thin} (via {server})");
                }
            }
        }
        Ok::<_, String>((server_label, text))
    }
    .await
    {
        Ok(v) => v,
        Err(e) => {
            if e.starts_with("no WHOIS") {
                row("Error", e);
            } else {
                row("Error", format!("WHOIS failed ({e})"));
            }
            return;
        }
    };

    let wanted = [
        "domain name",
        "registrar",
        "creation date",
        "created",
        "registry expiry date",
        "expiry date",
        "expires",
        "updated date",
        "last updated",
        "name server",
        "nserver",
        "domain status",
        "status",
        "registrant organization",
        "registrant country",
        "registrant email",
        "admin email",
        "tech email",
        "dnssec",
    ];
    let mut seen = std::collections::HashSet::new();
    let mut shown = 0;
    row("Domain", &domain);
    row("WHOIS server", &server);
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        let kl = key.to_lowercase();
        if !wanted.iter().any(|w| kl.starts_with(w)) {
            continue;
        }
        let pair = (key.to_string(), val.to_string());
        if seen.contains(&pair) {
            continue;
        }
        seen.insert(pair);
        let key_shown: String = key.chars().take(22).collect();
        row(&key_shown, val);
        shown += 1;
        if shown >= 18 {
            break;
        }
    }
    if shown == 0 {
        row("Info", "no readable fields (registry may hide WHOIS data)");
    }
}

const DNS_CODES: &[(&str, u16)] = &[
    ("A", 1),
    ("AAAA", 28),
    ("CNAME", 5),
    ("NS", 2),
    ("MX", 15),
    ("TXT", 16),
    ("SOA", 6),
    ("CAA", 257),
];

pub async fn dns_records_doh(host: &str, types: &[&str]) {
    let client = http_client();
    let mut any_ok = false;
    for rtype in types {
        let want = DNS_CODES
            .iter()
            .find(|(n, _)| n == rtype)
            .map(|(_, c)| *c);
        let Some(want) = want else { continue };
        let url = format!(
            "https://dns.google/resolve?name={}&type={rtype}",
            urlencoding_encode(host)
        );
        let answers = match http_get(&client, &url, 4.0, &[], None).await {
            Ok(data) => {
                any_ok = true;
                serde_json::from_slice::<Value>(&data)
                    .ok()
                    .and_then(|v| v.get("Answer").cloned())
                    .and_then(|a| a.as_array().cloned())
                    .unwrap_or_default()
            }
            Err(e) => {
                row("Error", format!("DNS {rtype} lookup failed ({e})"));
                continue;
            }
        };
        let vals: Vec<String> = answers
            .iter()
            .filter(|a| a.get("type").and_then(|t| t.as_u64()) == Some(want as u64))
            .filter_map(|a| a.get("data").and_then(|d| d.as_str()).map(|s| s.to_string()))
            .collect();
        if vals.is_empty() && (*rtype == "SOA" || *rtype == "CAA") {
            continue;
        }
        for v in vals.iter().take(6) {
            let shown = if v.len() <= 90 {
                v.clone()
            } else {
                format!("{}...", &v[..87])
            };
            row(rtype, shown);
        }
        if vals.len() > 6 {
            row(rtype, format!("(+{} more)", vals.len() - 6));
        }
        if vals.is_empty() && *rtype != "SOA" && *rtype != "CAA" {
            row(rtype, "none");
        }
    }
    if !any_ok {
        row("Error", "all DNS lookups failed");
    }
}

fn urlencoding_encode(s: &str) -> String {
    Url::parse("https://dns.google/")
        .ok()
        .map(|mut u| {
            u.query_pairs_mut().append_pair("name", s);
            u.query()
                .unwrap_or("")
                .strip_prefix("name=")
                .unwrap_or(s)
                .to_string()
        })
        .unwrap_or_else(|| s.to_string())
}

fn vcard_field(entity: &Value, name: &str) -> Option<String> {
    let arr = entity.get("vcardArray")?.get(1)?.as_array()?;
    for item in arr {
        let a = item.as_array()?;
        if a.first()?.as_str()? == name {
            let val = a.get(3)?;
            if let Some(list) = val.as_array() {
                let parts: Vec<String> = list
                    .iter()
                    .filter_map(|x| {
                        if x.is_null() {
                            None
                        } else {
                            Some(x.to_string().trim_matches('"').to_string())
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                return Some(parts.join(" "));
            }
            return val.as_str().map(|s| s.to_string());
        }
    }
    None
}

pub async fn cmd_range(target: &str) {
    let host = clean_target(target);
    let ip = if is_ip(&host) {
        host.clone()
    } else {
        match resolve(&host).await {
            Ok(i) => i,
            Err(e) => {
                say(format!("Error: could not resolve '{host}': {e}"));
                return;
            }
        }
    };
    section(&format!("IP block owner for {ip}"));
    say(dim("  fetching RDAP…"));
    let client = http_client();
    // IPv6 colons must stay unencoded — rdap.org rejects %3A form.
    let data = match http_get(
        &client,
        &format!("https://rdap.org/ip/{ip}"),
        8.0,
        &[("Accept", "application/rdap+json")],
        None,
    )
    .await
    {
        Ok(b) => match serde_json::from_slice::<Value>(&b) {
            Ok(v) => v,
            Err(e) => {
                row("Error", format!("RDAP lookup failed ({e})"));
                return;
            }
        },
        Err(e) => {
            row("Error", format!("RDAP lookup failed ({e})"));
            return;
        }
    };

    row(
        "Network name",
        data.get("name").and_then(|v| v.as_str()).unwrap_or("-"),
    );
    row(
        "Handle",
        data.get("handle").and_then(|v| v.as_str()).unwrap_or("-"),
    );
    let start = data.get("startAddress").and_then(|v| v.as_str());
    let end = data.get("endAddress").and_then(|v| v.as_str());
    if let (Some(s), Some(e)) = (start, end) {
        row("Range", format!("{s} - {e}"));
    }
    if let Some(cidrs) = data.get("cidr0_cidrs").and_then(|v| v.as_array()) {
        for c in cidrs {
            let prefix = c
                .get("v4prefix")
                .or_else(|| c.get("v6prefix"))
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let len = c.get("length").and_then(|v| v.as_u64()).unwrap_or(0);
            row("CIDR", format!("{prefix}/{len}"));
        }
    } else if let (Some(s), Some(e)) = (start, end) {
        row("CIDR", format!("{s} - {e}"));
    }
    row(
        "Type",
        data.get("type").and_then(|v| v.as_str()).unwrap_or("-"),
    );
    row(
        "Country",
        data.get("country").and_then(|v| v.as_str()).unwrap_or("-"),
    );
    if let Some(p) = data.get("parentHandle").and_then(|v| v.as_str()) {
        row("Parent", p);
    }
    if let Some(statuses) = data.get("status").and_then(|v| v.as_array()) {
        for status in statuses.iter().take(6) {
            if let Some(s) = status.as_str() {
                row("Status", s);
            }
        }
    }
    if let Some(events) = data.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            let action = ev
                .get("eventAction")
                .and_then(|v| v.as_str())
                .unwrap_or("event");
            let mut title = action.to_string();
            if let Some(c) = title.get_mut(0..1) {
                c.make_ascii_uppercase();
            }
            let date = ev
                .get("eventDate")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            row(&title, date);
        }
    }
    if let Some(entities) = data.get("entities").and_then(|v| v.as_array()) {
        for ent in entities {
            let roles = ent
                .get("roles")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "contact".into());
            if let Some(name) = vcard_field(ent, "fn") {
                row("Organization", format!("{name} ({roles})"));
            }
            if let Some(email) = vcard_field(ent, "email") {
                row("Abuse/contact", format!("{email} ({roles})"));
            }
            if let Some(phone) = vcard_field(ent, "tel") {
                row("Phone", format!("{phone} ({roles})"));
            }
            if let Some(links) = ent.get("links").and_then(|v| v.as_array()) {
                for link in links.iter().take(2) {
                    let rel = link.get("rel").and_then(|v| v.as_str());
                    if matches!(rel, Some("self" | "about" | "alternate") | None) {
                        if let Some(href) = link.get("href").and_then(|v| v.as_str()) {
                            row("Contact URL", href);
                        }
                    }
                }
            }
        }
    }
    if let Some(remarks) = data.get("remarks").and_then(|v| v.as_array()) {
        for rem in remarks.iter().take(2) {
            if let Some(desc) = rem.get("description").and_then(|v| v.as_array()) {
                for line in desc.iter().take(3) {
                    if let Some(s) = line.as_str() {
                        row("Remark", s);
                    }
                }
            }
        }
    }
    if let Some(links) = data.get("links").and_then(|v| v.as_array()) {
        for link in links.iter().take(3) {
            let rel = link.get("rel").and_then(|v| v.as_str()).unwrap_or("");
            if !rel.contains("rdap") {
                if let Some(href) = link.get("href").and_then(|v| v.as_str()) {
                    row("More info", href);
                }
            }
        }
    }
}

const CDN_HEADERS: &[(&str, &str)] = &[
    ("cf-ray", "Cloudflare"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-fastly-request-id", "Fastly"),
    ("x-served-by", "Fastly / Varnish"),
    ("x-akamai-transformed", "Akamai"),
    ("x-vercel-id", "Vercel"),
    ("x-nf-request-id", "Netlify"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-sucuri-id", "Sucuri"),
    ("x-github-request-id", "GitHub Pages"),
    ("fly-request-id", "Fly.io"),
];

const TECH_HINTS: &[(&str, &str)] = &[
    ("wp-content", "WordPress"),
    ("/_next/", "Next.js"),
    ("__next_data__", "Next.js"),
    ("cdn.shopify.com", "Shopify"),
    ("drupal", "Drupal"),
    ("joomla", "Joomla"),
    ("/_nuxt/", "Nuxt"),
    ("ng-version", "Angular"),
    ("gatsby", "Gatsby"),
    ("wixstatic", "Wix"),
    ("squarespace", "Squarespace"),
    ("data-reactroot", "React"),
    ("cdn.jsdelivr.net/npm/vue", "Vue"),
    ("bootstrap", "Bootstrap"),
    ("jquery", "jQuery"),
];

fn meta(body: &str, patterns: &[&str]) -> Option<String> {
    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(c) = re.captures(body) {
                if let Some(m) = c.get(1) {
                    let s: String = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
                    return Some(s);
                }
            }
        }
    }
    None
}

pub async fn cmd_web(target: &str, path: &str, prefer_scheme: &str, socks: Option<&SocksAddr>) {
    let parsed = parse_target(target);
    let host = parsed.host;
    let mut path = if path == "/" && !parsed.path.is_empty() {
        parsed.path.clone()
    } else {
        path.to_string()
    };
    if path.is_empty() {
        path = "/".into();
    }
    let mut prefer = prefer_scheme.to_string();
    if prefer.is_empty() {
        prefer = parsed.scheme;
    }
    let mut schemes = Vec::new();
    if prefer == "https" || prefer == "http" {
        schemes.push(prefer.clone());
    }
    for s in ["https", "http"] {
        if !schemes.iter().any(|x| x == s) {
            schemes.push(s.to_string());
        }
    }

    let client = if let Some((ph, pp)) = socks {
        match http_client_socks(&format!("socks5h://{ph}:{pp}")) {
            Ok(c) => c,
            Err(e) => {
                say(format!("Error: SOCKS client ({e})"));
                return;
            }
        }
    } else {
        http_client()
    };
    let req_timeout = if socks.is_some() { 20.0 } else { 6.0 };
    let mut res: Option<HttpResult> = None;
    let mut last = String::new();
    for scheme in schemes {
        match fetch_http(
            &client,
            &format!("{scheme}://{host}{path}"),
            req_timeout,
            6,
            204800,
        )
        .await
        {
            Ok(r) => {
                res = Some(r);
                break;
            }
            Err(e) => last = e,
        }
    }
    let Some(res) = res else {
        say(format!("Error: could not fetch {host} ({last})"));
        return;
    };
    let h = &res.headers;
    section(&format!("Website info for {host}"));
    row("Final URL", &res.url);
    row("Status", format!("{} {}", res.status, res.reason));
    if res.chain.len() > 1 {
        for (i, (code, url)) in res.chain.iter().enumerate() {
            row(&format!("Hop {}", i + 1), format!("{code}  {url}"));
        }
    }
    for (key, label) in [
        ("server", "Server"),
        ("x-powered-by", "Powered by"),
        ("via", "Via"),
        ("content-type", "Content-Type"),
        ("content-length", "Size (bytes)"),
        ("content-language", "Language"),
        ("x-frame-options", "X-Frame-Options"),
        ("strict-transport-security", "HSTS"),
        ("cache-control", "Cache-Control"),
    ] {
        if let Some(val) = h.get(key) {
            let shown = if val.len() < 80 {
                val.clone()
            } else {
                format!("{}...", &val[..77])
            };
            row(label, shown);
        }
    }
    let mut cdns: Vec<&str> = CDN_HEADERS
        .iter()
        .filter(|(hdr, _)| h.contains_key(*hdr))
        .map(|(_, name)| *name)
        .collect();
    cdns.sort();
    cdns.dedup();
    let server = h.get("server").map(|s| s.to_lowercase()).unwrap_or_default();
    for (needle, name) in [
        ("cloudflare", "Cloudflare"),
        ("akamai", "Akamai"),
        ("cloudfront", "Amazon CloudFront"),
    ] {
        if server.contains(needle) && !cdns.contains(&name) {
            cdns.push(name);
        }
    }
    row(
        "CDN / host",
        if cdns.is_empty() {
            "none detected".into()
        } else {
            cdns.join(", ")
        },
    );

    let body = String::from_utf8_lossy(&res.body);
    let low = body.to_lowercase();
    let title = meta(&body, &[r"(?is)<title[^>]*>(.*?)</title>"]);
    let og_title = meta(
        &body,
        &[
            r#"(?is)<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)"#,
            r#"(?is)<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']"#,
        ],
    );
    let page_title = title.or(og_title).unwrap_or_else(|| "(empty)".into());
    row(
        "Page title",
        page_title.chars().take(100).collect::<String>(),
    );
    if let Some(desc) = meta(
        &body,
        &[
            r#"(?is)<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)"#,
            r#"(?is)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']"#,
            r#"(?is)<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)"#,
        ],
    ) {
        row("Description", desc.chars().take(120).collect::<String>());
    }
    if let Some(gen) = meta(
        &body,
        &[
            r#"(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)"#,
            r#"(?is)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']"#,
        ],
    ) {
        row("Generator", gen.chars().take(100).collect::<String>());
    }
    let mut techs = Vec::new();
    for (needle, name) in TECH_HINTS {
        if low.contains(needle) && !techs.contains(name) {
            techs.push(*name);
        }
    }
    row(
        "Tech hints",
        if techs.is_empty() {
            "none detected (page is minimal or hides it)".into()
        } else {
            techs.join(", ")
        },
    );
    if !res.cookies.is_empty() {
        let mut names = Vec::new();
        for c in res.cookies.iter().take(8) {
            let name = c.split('=').next().unwrap_or(c);
            let cl = c.to_lowercase();
            let mut flags = Vec::new();
            if cl.contains("httponly") {
                flags.push("HttpOnly");
            }
            if cl.contains("secure") {
                flags.push("Secure");
            }
            if flags.is_empty() {
                names.push(name.to_string());
            } else {
                names.push(format!("{name} ({})", flags.join(", ")));
            }
        }
        row("Cookies set", names.join(", "));
    }

    let base = &res.url;
    for (extra_path, label) in [
        ("/robots.txt", "robots.txt"),
        ("/favicon.ico", "favicon"),
        ("/.well-known/security.txt", "security.txt"),
        ("/sitemap.xml", "sitemap.xml"),
    ] {
        let joined = Url::parse(base)
            .ok()
            .and_then(|u| u.join(extra_path).ok())
            .map(|u| u.to_string())
            .unwrap_or_else(|| format!("{base}{extra_path}"));
        let extra_timeout = if socks.is_some() { 12.0 } else { 4.0 };
        match fetch_http(&client, &joined, extra_timeout, 2, 512).await {
            Ok(er) => row(label, format!("{} {} @ {}", er.status, er.reason, er.url)),
            Err(_) => row_colored(label, "unreachable", dim),
        }
    }
}

const SEC_HEADERS: &[(&str, &str)] = &[
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
];

fn asn1_str(s: &openssl::asn1::Asn1StringRef) -> Option<String> {
    // Prefer UTF-8 view; fall back to lossy bytes.
    #[allow(deprecated)]
    if let Ok(u) = s.as_utf8() {
        return Some(u.to_string());
    }
    Some(String::from_utf8_lossy(s.as_slice()).into_owned())
}

fn resolve_443(host: &str) -> Result<std::net::SocketAddr, String> {
    use std::net::ToSocketAddrs;
    (host, 443u16)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "resolve failed".to_string())
}

fn ssl_connector_verified() -> Result<openssl::ssl::SslConnector, String> {
    // Vendored OpenSSL needs help finding the OS trust store (esp. on macOS).
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    let probe = openssl_probe::probe();
    if let Some(file) = probe.cert_file.as_ref() {
        builder
            .set_ca_file(file)
            .map_err(|e| e.to_string())?;
    } else {
        builder
            .set_default_verify_paths()
            .map_err(|e| e.to_string())?;
    }
    Ok(builder.build())
}

fn tls_versions(host: &str, socks: Option<&SocksAddr>) {
    let versions = [
        ("TLS 1.0", SslVersion::TLS1),
        ("TLS 1.1", SslVersion::TLS1_1),
        ("TLS 1.2", SslVersion::TLS1_2),
        ("TLS 1.3", SslVersion::TLS1_3),
    ];
    let conn_timeout = if socks.is_some() { 12.0 } else { 3.0 };
    for (name, ver) in versions {
        let weak = name == "TLS 1.0" || name == "TLS 1.1";
        let result = (|| {
            let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
            builder.set_verify(SslVerifyMode::NONE);
            let _ = builder.set_min_proto_version(Some(ver));
            let _ = builder.set_max_proto_version(Some(ver));
            let connector = builder.build();
            let stream = connect_443(host, socks, conn_timeout)?;
            stream
                .set_read_timeout(Some(Duration::from_secs_f64(conn_timeout)))
                .ok();
            stream
                .set_write_timeout(Some(Duration::from_secs_f64(conn_timeout)))
                .ok();
            let mut cfg = connector.configure().map_err(|e| e.to_string())?;
            cfg.set_verify_hostname(false);
            let _ssl = cfg.connect(host, stream).map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        })();
        match result {
            Ok(()) => row_colored(
                name,
                if weak {
                    "supported (outdated - should be disabled)"
                } else {
                    "supported"
                },
                if weak { bad } else { good },
            ),
            Err(e)
                if e.to_lowercase().contains("ssl")
                    || e.to_lowercase().contains("tls")
                    || e.to_lowercase().contains("handshake")
                    || e.to_lowercase().contains("protocol")
                    || e.to_lowercase().contains("wrong version")
                    || e.to_lowercase().contains("unsupported")
                    || e.to_lowercase().contains("alert") =>
            {
                row_colored(
                    name,
                    "not supported",
                    if weak { good } else { warn },
                );
            }
            Err(e) => row_colored(name, format!("could not test ({e})"), dim),
        }
    }
}

fn tls_info(host: &str, socks: Option<&SocksAddr>) {
    let conn_timeout = if socks.is_some() { 15.0 } else { 6.0 };
    let result = (|| {
        // Show peer cert even if chain validation is picky; trust is reported separately.
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
        builder.set_verify(SslVerifyMode::NONE);
        let connector = builder.build();
        let stream = connect_443(host, socks, conn_timeout)?;
        stream
            .set_read_timeout(Some(Duration::from_secs_f64(conn_timeout)))
            .ok();
        stream
            .set_write_timeout(Some(Duration::from_secs_f64(conn_timeout)))
            .ok();
        let mut cfg = connector.configure().map_err(|e| e.to_string())?;
        cfg.set_verify_hostname(false);
        let ssl = cfg.connect(host, stream).map_err(|e| e.to_string())?;
        let version = ssl.ssl().version_str().to_string();
        let cipher = ssl
            .ssl()
            .current_cipher()
            .map(|c| c.name().to_string())
            .unwrap_or_else(|| "-".into());
        row("TLS version", version);
        row("Cipher", cipher);

        let cert = ssl
            .ssl()
            .peer_certificate()
            .ok_or_else(|| "no peer certificate".to_string())?;
        if let Ok(digest) = cert.digest(MessageDigest::sha256()) {
            row(
                "Fingerprint (SHA256)",
                digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            );
        }
        let subject = cert
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::COMMONNAME)
            .next()
            .and_then(|e| asn1_str(e.data()))
            .unwrap_or_else(|| "-".into());
        let issuer = cert
            .issuer_name()
            .entries_by_nid(openssl::nid::Nid::ORGANIZATIONNAME)
            .next()
            .and_then(|e| asn1_str(e.data()))
            .or_else(|| {
                cert.issuer_name()
                    .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                    .next()
                    .and_then(|e| asn1_str(e.data()))
            })
            .unwrap_or_else(|| "-".into());
        row("Subject (CN)", subject);
        row("Issuer", issuer);
        if let Ok(serial) = cert.serial_number().to_bn() {
            if let Ok(hex) = serial.to_hex_str() {
                row("Serial", hex.to_string());
            }
        }
        let not_before = cert.not_before().to_string();
        let not_after = cert.not_after().to_string();
        row("Valid from", not_before);
        // Approximate days left via ASN1 time string parse is messy; show raw + compute if possible
        let days = days_until_asn1(cert.not_after());
        let until = if let Some(d) = days {
            format!("{not_after} ({d} days left)")
        } else {
            not_after
        };
        if let Some(d) = days {
            row_colored("Valid until", until, if d > 30 { good } else { bad });
        } else {
            row("Valid until", until);
        }
        if let Some(sans) = cert.subject_alt_names() {
            let dns: Vec<String> = sans
                .iter()
                .filter_map(|g| g.dnsname().map(|s| s.to_string()))
                .collect();
            if !dns.is_empty() {
                let extra = if dns.len() > 5 {
                    format!(" (+{} more)", dns.len() - 5)
                } else {
                    String::new()
                };
                row(
                    "Alt names",
                    format!("{}{extra}", dns.iter().take(5).cloned().collect::<Vec<_>>().join(", ")),
                );
            }
        }
        let _ = UA; // silence if unused in some builds
        Ok::<_, String>(())
    })();
    if let Err(e) = result {
        row_colored("Error", format!("TLS check failed ({e})"), bad);
    }
}

fn days_until_asn1(t: &openssl::asn1::Asn1TimeRef) -> Option<i64> {
    // Compare via diff against now
    let now = openssl::asn1::Asn1Time::days_from_now(0).ok()?;
    let diff = now.diff(t).ok()?;
    Some(diff.days as i64)
}

pub async fn cmd_secure(target: &str, socks: Option<&SocksAddr>) {
    let host = clean_target(target);
    let probe_timeout = if socks.is_some() { 12.0 } else { 3.0 };
    let host_probe = host.clone();
    let socks_probe = socks.cloned();
    let https_ok = tokio::task::spawn_blocking(move || {
        port_open(&host_probe, 443, socks_probe.as_ref(), probe_timeout)
    })
    .await
    .unwrap_or(false);

    let client = if let Some((ph, pp)) = socks {
        match http_client_socks(&format!("socks5h://{ph}:{pp}")) {
            Ok(c) => c,
            Err(e) => {
                row_colored("Error", format!("SOCKS client ({e})"), bad);
                return;
            }
        }
    } else {
        http_client()
    };
    let hdr_timeout = if socks.is_some() { 20.0 } else { 6.0 };

    if !https_ok {
        section(&format!("TLS / HTTPS for {host}"));
        row_colored("HTTPS", "not available (port 443 closed / refused)", warn);
        row_colored(
            "Note",
            "skipping TLS checks — common for HTTP-only .onion sites",
            dim,
        );
        section("HTTP security headers");
        let res = match fetch_http(&client, &format!("http://{host}/"), hdr_timeout, 6, 1).await {
            Ok(r) => r,
            Err(e) => {
                row_colored("Error", format!("could not fetch headers ({e})"), bad);
                return;
            }
        };
        row_colored("Fetched via", &res.url, dim);
        print_security_headers(&res.headers);
        return;
    }

    section(&format!("TLS protocols for {host}"));
    let host_owned = host.clone();
    let socks_owned = socks.cloned();
    let _ = tokio::task::spawn_blocking(move || {
        tls_versions(&host_owned, socks_owned.as_ref())
    })
    .await;

    section("Certificate");
    let host_trust = host.clone();
    let socks_trust = socks.cloned();
    let via_socks = socks.is_some();
    let trust = tokio::task::spawn_blocking(move || {
        let connector = ssl_connector_verified()?;
        let stream = connect_443(
            &host_trust,
            socks_trust.as_ref(),
            if socks_trust.is_some() { 15.0 } else { 6.0 },
        )?;
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
        match connector.connect(&host_trust, stream) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    })
    .await;
    match trust {
        Ok(Ok(())) => {
            row_colored("Trust", "valid and trusted, hostname matches", good)
        }
        Ok(Err(e))
            if e.to_lowercase().contains("certificate") || e.to_lowercase().contains("verify") =>
        {
            let msg = if via_socks {
                format!("INVALID: {e} (common for .onion)")
            } else {
                format!("INVALID: {e}")
            };
            row_colored("Trust", msg, if via_socks { warn } else { bad })
        }
        Ok(Err(e)) => row_colored("Trust", format!("could not connect ({e})"), bad),
        Err(e) => row_colored("Trust", format!("could not connect ({e})"), bad),
    }
    let host_info = host.clone();
    let socks_info = socks.cloned();
    let _ = tokio::task::spawn_blocking(move || tls_info(&host_info, socks_info.as_ref())).await;

    section("HTTP security headers");
    let res = match fetch_http(&client, &format!("https://{host}/"), hdr_timeout, 6, 1).await {
        Ok(r) => r,
        Err(e) => {
            row_colored("Error", format!("could not fetch headers ({e})"), bad);
            return;
        }
    };
    print_security_headers(&res.headers);
    let _ = SystemTime::now().duration_since(UNIX_EPOCH);
}
