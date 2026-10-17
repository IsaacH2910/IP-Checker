use crate::config::{DEFAULT_TOR_SOCKS, TOR_SOCKS_FALLBACKS, UA};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream as StdTcp};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcp;
use tokio::time::timeout;
use url::Url;

#[derive(Debug, Clone)]
pub struct ParsedTarget {
    pub host: String,
    pub path: String,
    pub scheme: String,
}

pub fn parse_target(target: &str) -> ParsedTarget {
    let t = target.trim();
    if t.is_empty() {
        return ParsedTarget {
            host: String::new(),
            path: "/".into(),
            scheme: String::new(),
        };
    }

    // Bare IP literals must be handled before URL parsing — IPv6 colons look like ports.
    // Accepts: 8.8.8.8, 2001:db8::1, [2001:db8::1]
    if !t.contains("://") {
        let bare = if t.starts_with('[') && t.ends_with(']') {
            &t[1..t.len() - 1]
        } else {
            t
        };
        let ip_part = bare.split('%').next().unwrap_or(bare);
        if ip_part.parse::<IpAddr>().is_ok() {
            return ParsedTarget {
                host: ip_part.to_string(),
                path: "/".into(),
                scheme: String::new(),
            };
        }
    }

    // Match Python: if no scheme, prepend "//" then urlsplit.
    let (scheme, rest) = if let Some((s, r)) = t.split_once("://") {
        (s.to_string(), r.to_string())
    } else {
        (String::new(), t.to_string())
    };

    // Strip credentials / path / query / fragment for host extraction.
    let authority_and_path = rest.clone();
    let (authority, path_part) = if let Some(i) = authority_and_path.find('/') {
        (&authority_and_path[..i], &authority_and_path[i..])
    } else if let Some(i) = authority_and_path.find('?') {
        (&authority_and_path[..i], &authority_and_path[i..])
    } else {
        (authority_and_path.as_str(), "")
    };

    let host = if let Some(at) = authority.rfind('@') {
        &authority[at + 1..]
    } else {
        authority
    };
    // Drop port; handle [ipv6]
    let host = if host.starts_with('[') {
        host.trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host)
            .to_string()
    } else {
        host.split(':').next().unwrap_or(host).to_string()
    };

    let mut path = if path_part.is_empty() || path_part.starts_with('?') {
        format!("/{path_part}")
    } else {
        path_part.to_string()
    };
    if path == "/" && authority_and_path.contains('?') && !path.contains('?') {
        if let Some(q) = authority_and_path.split_once('?') {
            path = format!("/?{}", q.1.split('#').next().unwrap_or(""));
        }
    }
    // Normalize empty path
    if path.is_empty() {
        path = "/".into();
    }

    // Prefer Url parsing when a real scheme is present for query retention.
    if !scheme.is_empty() {
        if let Ok(u) = Url::parse(&format!("{scheme}://{rest}")) {
            // url::Url::host_str() wraps IPv6 in brackets — strip them.
            let host = u
                .host_str()
                .map(|h| {
                    h.trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_string()
                })
                .unwrap_or(host);
            let mut path = if u.path().is_empty() {
                "/".to_string()
            } else {
                u.path().to_string()
            };
            if let Some(q) = u.query() {
                path.push('?');
                path.push_str(q);
            }
            return ParsedTarget {
                host,
                path,
                scheme: u.scheme().to_string(),
            };
        }
    }

    ParsedTarget { host, path, scheme }
}

pub fn clean_target(target: &str) -> String {
    parse_target(target).host
}

pub fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

pub fn is_onion(host: &str) -> bool {
    host.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion")
}

/// Parse `host:port` or `socks5(h)://host:port`. Env: IPCHECK_SOCKS, TOR_SOCKS.
pub fn parse_socks(addr: Option<&str>) -> (String, u16) {
    let raw = addr
        .map(|s| s.to_string())
        .or_else(|| std::env::var("IPCHECK_SOCKS").ok())
        .or_else(|| std::env::var("TOR_SOCKS").ok())
        .unwrap_or_else(|| DEFAULT_TOR_SOCKS.to_string());
    let mut raw = raw.trim().to_string();
    let lower = raw.to_ascii_lowercase();
    for prefix in ["socks5h://", "socks5://"] {
        if lower.starts_with(prefix) {
            raw = raw[prefix.len()..].to_string();
            break;
        }
    }
    if let Some(i) = raw.find("://") {
        raw = raw[i + 3..].to_string();
    }
    if let Some(i) = raw.find('/') {
        raw.truncate(i);
    }
    let (host, port_s) = if raw.starts_with('[') {
        if let Some(end) = raw.find(']') {
            let host = raw[1..end].to_string();
            let port_s = raw[end + 1..].trim_start_matches(':');
            (host, if port_s.is_empty() { "9050" } else { port_s })
        } else {
            (raw, "9050")
        }
    } else if let Some((h, p)) = raw.rsplit_once(':') {
        if h.chars().filter(|c| *c == ':').count() == 0 {
            (h.to_string(), p)
        } else {
            (raw.clone(), "9050")
        }
    } else {
        (raw, "9050")
    };
    let port = port_s.parse().unwrap_or(9050);
    (host, port)
}

pub fn socks_proxy_url(host: &str, port: u16) -> String {
    format!("socks5h://{host}:{port}")
}

fn socks5_handshake_std(stream: &mut StdTcp, dest_host: &str, dest_port: u16) -> Result<(), String> {
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| e.to_string())?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).map_err(|e| e.to_string())?;
    if resp[0] != 5 || resp[1] != 0 {
        return Err(format!("SOCKS5 handshake failed (got {:02x}{:02x})", resp[0], resp[1]));
    }
    let host_b = dest_host.as_bytes();
    if host_b.len() > 255 {
        return Err("hostname too long for SOCKS5".into());
    }
    let mut req = Vec::with_capacity(7 + host_b.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_b.len() as u8]);
    req.extend_from_slice(host_b);
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if hdr[0] != 5 {
        return Err("bad SOCKS5 response version".into());
    }
    if hdr[1] != 0 {
        let reason = match hdr[1] {
            1 => "general SOCKS server failure",
            2 => "connection not allowed",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!(
            "SOCKS5 connect failed ({reason}, rep={}) — is Tor running / onion up?",
            hdr[1]
        ));
    }
    match hdr[3] {
        1 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        3 => {
            let mut ln = [0u8; 1];
            stream.read_exact(&mut ln).map_err(|e| e.to_string())?;
            let mut skip = vec![0u8; ln[0] as usize + 2];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        4 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        other => return Err(format!("bad SOCKS5 address type {other}")),
    }
    Ok(())
}

/// Blocking SOCKS5 CONNECT (remote DNS) for TLS checks.
pub fn socks5_connect_std(
    proxy_host: &str,
    proxy_port: u16,
    dest_host: &str,
    dest_port: u16,
    timeout_secs: f64,
) -> Result<StdTcp, String> {
    use std::net::ToSocketAddrs;
    let timeout = Duration::from_secs_f64(timeout_secs);
    let sa = (proxy_host, proxy_port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "SOCKS proxy resolve failed".to_string())?;
    let mut stream = StdTcp::connect_timeout(&sa, timeout).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    socks5_handshake_std(&mut stream, dest_host, dest_port)?;
    Ok(stream)
}

pub async fn probe_socks(proxy_host: &str, proxy_port: u16, timeout_secs: f64) -> Result<(), String> {
    let overall = Duration::from_secs_f64(timeout_secs + 1.0);
    timeout(overall, async {
        let addr = format!("{proxy_host}:{proxy_port}");
        let mut stream = timeout(
            Duration::from_secs_f64(timeout_secs),
            TokioTcp::connect(&addr),
        )
        .await
        .map_err(|_| "SOCKS connect timed out".to_string())?
        .map_err(|e| e.to_string())?;
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
        if resp[0] != 5 {
            return Err("not a SOCKS5 proxy".into());
        }
        Ok(())
    })
    .await
    .map_err(|_| "SOCKS probe timed out".to_string())?
}

/// Pick a reachable SOCKS proxy. Explicit `--socks` / env wins; else try 9050 then 9150.
pub async fn resolve_tor_socks(addr: Option<&str>, timeout_secs: f64) -> Result<(String, u16), String> {
    let explicit = addr
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("IPCHECK_SOCKS").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("TOR_SOCKS").ok().filter(|s| !s.trim().is_empty()));

    let candidates: Vec<(String, u16)> = if let Some(raw) = explicit {
        vec![parse_socks(Some(&raw))]
    } else {
        TOR_SOCKS_FALLBACKS
            .iter()
            .map(|c| parse_socks(Some(c)))
            .collect()
    };

    let mut errors = Vec::new();
    for (host, port) in &candidates {
        match probe_socks(host, *port, timeout_secs).await {
            Ok(()) => return Ok((host.clone(), *port)),
            Err(e) => errors.push(format!("{host}:{port} ({e})")),
        }
    }
    Err(format!(
        "no Tor SOCKS proxy reachable — tried {}. Start Tor (9050) or Tor Browser (9150), or pass --socks HOST:PORT.",
        if errors.is_empty() {
            "none".into()
        } else {
            errors.join("; ")
        }
    ))
}

/// HTTP client routed through SOCKS5h (remote DNS — required for .onion).
pub fn http_client_socks(proxy_url: &str) -> Result<reqwest::Client, String> {
    let url = if proxy_url.contains("://") {
        proxy_url.to_string()
    } else {
        format!("socks5h://{proxy_url}")
    };
    let proxy = reqwest::Proxy::all(&url).map_err(|e| e.to_string())?;
    reqwest::Client::builder()
        .proxy(proxy)
        .user_agent(UA)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        // Onion sites often use self-signed / non-public certs.
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| e.to_string())
}

pub async fn resolve_all(host: &str, timeout_secs: f64) -> Result<(Vec<String>, Vec<String>), String> {
    let host = host.to_string();
    let fut = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let addrs = (host.as_str(), 0)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?;
        for sa in addrs {
            match sa.ip() {
                IpAddr::V4(ip) => {
                    let s = ip.to_string();
                    if !v4.contains(&s) {
                        v4.push(s);
                    }
                }
                IpAddr::V6(ip) => {
                    let s = ip.to_string();
                    if !v6.contains(&s) {
                        v6.push(s);
                    }
                }
            }
        }
        Ok::<_, String>((v4, v6))
    });
    match timeout(Duration::from_secs_f64(timeout_secs), fut).await {
        Ok(Ok(Ok(r))) => Ok(r),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("DNS timed out after {timeout_secs:.0}s")),
    }
}

pub async fn resolve(target: &str) -> Result<String, String> {
    let host = clean_target(target);
    if is_ip(&host) {
        return Ok(host);
    }
    let (v4, v6) = resolve_all(&host, 4.0).await?;
    v4.into_iter()
        .chain(v6)
        .next()
        .ok_or_else(|| format!("no addresses for '{host}'"))
}

pub async fn reverse_dns(ip: &str, timeout_secs: f64) -> String {
    let ip_parsed: IpAddr = match ip.parse() {
        Ok(a) => a,
        Err(_) => return "-".into(),
    };
    let fut = async {
        use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
        use hickory_resolver::TokioAsyncResolver;
        use std::net::SocketAddr;

        let mut config = ResolverConfig::new();
        for ns in ["1.1.1.1:53", "8.8.8.8:53"] {
            if let Ok(addr) = ns.parse::<SocketAddr>() {
                config.add_name_server(NameServerConfig::new(addr, Protocol::Udp));
            }
        }
        let resolver = TokioAsyncResolver::tokio(config, ResolverOpts::default());
        match resolver.reverse_lookup(ip_parsed).await {
            Ok(lookup) => lookup
                .iter()
                .next()
                .map(|n| n.to_string().trim_end_matches('.').to_string())
                .unwrap_or_else(|| "-".into()),
            Err(_) => "-".into(),
        }
    };
    match timeout(Duration::from_secs_f64(timeout_secs), fut).await {
        Ok(name) => name,
        Err(_) => "-".into(),
    }
}

/// Client that does not follow redirects (used by `fetch_http` for hop tracking).
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(UA)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

/// Client that follows redirects (ip-api, DoH, RDAP).
pub fn http_client_follow() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(UA)
        .redirect(reqwest::redirect::Policy::limited(8))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

pub async fn http_get(
    client: &reqwest::Client,
    url: &str,
    timeout_secs: f64,
    headers: &[(&str, &str)],
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, String> {
    // Prefer a redirect-following client for one-shot GETs (RDAP bootstrap, DoH, ip-api).
    let follow = http_client_follow();
    let mut req = follow.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let _ = client; // caller may pass either; we always follow for http_get
    let fut = async {
        let resp = req.send().await.map_err(|e| {
            if e.is_status() {
                format!("HTTP {}", e.status().map(|s| s.as_u16()).unwrap_or(0))
            } else {
                e.to_string()
            }
        })?;
        let status = resp.status();
        if status.as_u16() == 429 || status.is_server_error() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        let data = if let Some(limit) = max_bytes {
            bytes[..bytes.len().min(limit)].to_vec()
        } else {
            bytes.to_vec()
        };
        Ok::<_, String>(data)
    };
    timeout(Duration::from_secs_f64(timeout_secs + 2.0), fut)
        .await
        .map_err(|_| format!("timed out after {timeout_secs}s"))?
}

#[derive(Debug, Clone)]
pub struct HttpResult {
    pub status: u16,
    pub reason: String,
    pub headers: HashMap<String, String>,
    pub cookies: Vec<String>,
    pub body: Vec<u8>,
    pub url: String,
    pub chain: Vec<(u16, String)>,
}

pub async fn fetch_http(
    client: &reqwest::Client,
    url: &str,
    timeout_secs: f64,
    max_redirects: usize,
    read_limit: usize,
) -> Result<HttpResult, String> {
    let overall = Duration::from_secs_f64(timeout_secs * (max_redirects as f64 + 1.0) + 2.0);
    timeout(
        overall,
        fetch_http_inner(client, url, timeout_secs, max_redirects, read_limit),
    )
    .await
    .map_err(|_| "HTTP fetch timed out".to_string())?
}

async fn fetch_http_inner(
    client: &reqwest::Client,
    url: &str,
    timeout_secs: f64,
    max_redirects: usize,
    read_limit: usize,
) -> Result<HttpResult, String> {
    let mut cur = url.to_string();
    let mut chain = Vec::new();
    let mut result: Option<HttpResult> = None;

    for _ in 0..=max_redirects {
        let resp = timeout(
            Duration::from_secs_f64(timeout_secs),
            client
                .get(&cur)
                .header("Accept-Encoding", "identity")
                .header("Accept", "*/*")
                .send(),
        )
        .await
        .map_err(|_| "request timed out".to_string())?
        .map_err(|e| e.to_string())?;

        let status = resp.status().as_u16();
        let reason = resp
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string();

        let mut headers = HashMap::new();
        let mut cookies = Vec::new();
        for (k, v) in resp.headers().iter() {
            let key = k.as_str().to_ascii_lowercase();
            let val = v.to_str().unwrap_or("").to_string();
            if key == "set-cookie" {
                cookies.push(val);
            } else {
                headers.insert(key, val);
            }
        }

        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        let body = bytes[..bytes.len().min(read_limit)].to_vec();

        chain.push((status, cur.clone()));
        result = Some(HttpResult {
            status,
            reason,
            headers: headers.clone(),
            cookies,
            body,
            url: cur.clone(),
            chain: chain.clone(),
        });

        let loc = headers.get("location").cloned();
        if matches!(status, 301 | 302 | 303 | 307 | 308) && loc.is_some() && chain.len() <= max_redirects
        {
            let loc = loc.unwrap();
            cur = Url::parse(&cur)
                .ok()
                .and_then(|base| base.join(&loc).ok())
                .map(|u| u.to_string())
                .unwrap_or(loc);
            continue;
        }
        break;
    }
    result.ok_or_else(|| "empty HTTP result".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_ipv6() {
        let p = parse_target("2001:4860:4860::8888");
        assert_eq!(p.host, "2001:4860:4860::8888");
        assert!(is_ip(&p.host));
    }

    #[test]
    fn parse_bracketed_ipv6() {
        let p = parse_target("[2001:4860:4860::8888]");
        assert_eq!(p.host, "2001:4860:4860::8888");
    }

    #[test]
    fn parse_ipv6_url() {
        let p = parse_target("https://[2001:4860:4860::8888]/");
        assert_eq!(p.host, "2001:4860:4860::8888");
        assert_eq!(p.scheme, "https");
    }

    #[test]
    fn parse_ipv4_unchanged() {
        let p = parse_target("8.8.8.8");
        assert_eq!(p.host, "8.8.8.8");
    }
}
