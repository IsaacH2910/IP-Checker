use crate::net::{clean_target, is_ip, resolve};
use crate::output::{bad, dim, good, row, row_colored, say, section, warn};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const QTYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("SOA", 6),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
];

fn qtype_num(name: &str) -> Option<u16> {
    QTYPES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

fn qtype_name(n: u16) -> String {
    QTYPES
        .iter()
        .find(|(_, v)| *v == n)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| n.to_string())
}

const RCODES: &[(u16, &str)] = &[
    (0, "NOERROR"),
    (1, "FORMERR"),
    (2, "SERVFAIL"),
    (3, "NXDOMAIN"),
    (4, "NOTIMP"),
    (5, "REFUSED"),
];

fn rcode_name(c: u16) -> String {
    RCODES
        .iter()
        .find(|(k, _)| *k == c)
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| c.to_string())
}

fn read_name(msg: &[u8], mut off: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut end: Option<usize> = None;
    let mut hops = 0;
    loop {
        if off >= msg.len() {
            return Err("DNS name overflow".into());
        }
        let l = msg[off];
        if l == 0 {
            off += 1;
            break;
        }
        if l & 0xC0 == 0xC0 {
            if end.is_none() {
                end = Some(off + 2);
            }
            if off + 1 >= msg.len() {
                return Err("DNS pointer overflow".into());
            }
            off = (((l & 0x3F) as usize) << 8) | msg[off + 1] as usize;
            hops += 1;
            if hops > 30 {
                return Err("DNS compression loop".into());
            }
            continue;
        }
        off += 1;
        let end_lab = off + l as usize;
        if end_lab > msg.len() {
            return Err("DNS label overflow".into());
        }
        labels.push(String::from_utf8_lossy(&msg[off..end_lab]).into_owned());
        off = end_lab;
    }
    Ok((labels.join("."), end.unwrap_or(off)))
}

fn build_dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let tid = (Instant::now().elapsed().as_nanos() as u16).wrapping_mul(31);
    let mut buf = Vec::new();
    buf.extend_from_slice(&tid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    for lab in name.trim_end_matches('.').split('.') {
        let encoded = lab.as_bytes();
        buf.push(encoded.len() as u8);
        buf.extend_from_slice(encoded);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf
}

fn parse_dns_response(msg: &[u8]) -> Result<(u16, bool, Vec<(String, u32, String)>), String> {
    if msg.len() < 12 {
        return Err("short DNS response".into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        let (_, n) = read_name(msg, off)?;
        off = n + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, n) = read_name(msg, off)?;
        off = n;
        if off + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            break;
        }
        let rdata = &msg[off..off + rdlen];
        let text = match rtype {
            1 if rdlen == 4 => {
                format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3])
            }
            28 if rdlen == 16 => {
                let arr: [u8; 16] = rdata.try_into().unwrap();
                IpAddr::V6(arr.into()).to_string()
            }
            2 | 5 => read_name(msg, off).map(|(n, _)| n).unwrap_or_default(),
            15 if rdlen >= 2 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                let name = read_name(msg, off + 2)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                format!("{pref} {name}")
            }
            16 => {
                let mut parts = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let n = rdata[i] as usize;
                    i += 1;
                    if i + n > rdata.len() {
                        break;
                    }
                    parts.push(String::from_utf8_lossy(&rdata[i..i + n]).into_owned());
                    i += n;
                }
                parts.join("")
            }
            _ => format!("({rdlen} bytes)"),
        };
        answers.push((qtype_name(rtype), ttl, text));
        off += rdlen;
    }
    Ok((flags & 0xF, flags & 0x200 != 0, answers))
}

async fn query_dns_udp(
    name: &str,
    qtype: &str,
    server: &str,
    timeout_secs: f64,
) -> Result<(u16, Vec<(String, u32, String)>, f64), String> {
    let qn = qtype_num(qtype).ok_or_else(|| format!("bad qtype {qtype}"))?;
    let q = build_dns_query(name, qn);
    let addr = dns_server_addr(server)?;
    let start = Instant::now();
    let sock = UdpSocket::bind(if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
    .map_err(|e| e.to_string())?;
    timeout(Duration::from_secs_f64(timeout_secs), sock.send_to(&q, addr))
        .await
        .map_err(|_| "DNS send timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let (n, _) = timeout(
        Duration::from_secs_f64(timeout_secs),
        sock.recv_from(&mut buf),
    )
    .await
    .map_err(|_| "DNS recv timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let (rcode, truncated, answers) = parse_dns_response(&buf[..n])?;
    if truncated {
        return query_dns_tcp(name, qtype, server, timeout_secs, &q).await;
    }
    Ok((rcode, answers, start.elapsed().as_secs_f64() * 1000.0))
}

fn dns_server_addr(server: &str) -> Result<SocketAddr, String> {
    let s = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:53")
    } else {
        format!("{server}:53")
    };
    s.parse().map_err(|e| format!("{e}"))
}

async fn query_dns_tcp(
    _name: &str,
    _qtype: &str,
    server: &str,
    timeout_secs: f64,
    q: &[u8],
) -> Result<(u16, Vec<(String, u32, String)>, f64), String> {
    let start = Instant::now();
    let addr = dns_server_addr(server)?;
    let mut stream = timeout(
        Duration::from_secs_f64(timeout_secs),
        TcpStream::connect(addr),
    )
    .await
    .map_err(|_| "TCP connect timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let mut framed = Vec::with_capacity(q.len() + 2);
    framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(q);
    timeout(
        Duration::from_secs_f64(timeout_secs),
        stream.write_all(&framed),
    )
    .await
    .map_err(|_| "TCP write timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let mut lenbuf = [0u8; 2];
    timeout(
        Duration::from_secs_f64(timeout_secs),
        stream.read_exact(&mut lenbuf),
    )
    .await
    .map_err(|_| "TCP read timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let ln = u16::from_be_bytes(lenbuf) as usize;
    let mut buf = vec![0u8; ln];
    timeout(
        Duration::from_secs_f64(timeout_secs),
        stream.read_exact(&mut buf),
    )
    .await
    .map_err(|_| "TCP body timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let (rcode, _, answers) = parse_dns_response(&buf)?;
    Ok((rcode, answers, start.elapsed().as_secs_f64() * 1000.0))
}

pub async fn query_dns(
    name: &str,
    qtype: &str,
    server: &str,
    timeout_secs: f64,
) -> Result<(u16, Vec<(String, u32, String)>, f64), String> {
    query_dns_udp(name, qtype, server, timeout_secs).await
}

pub fn system_resolver() -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0] == "nameserver" {
                let ip = parts[1].split('%').next().unwrap_or(parts[1]);
                if is_ip(ip) {
                    return ip.to_string();
                }
            }
        }
    }
    "1.1.1.1".into()
}

async fn lookup_txt(name: &str) -> Option<Vec<String>> {
    for server in [system_resolver(), "1.1.1.1".into()] {
        match query_dns(name, "TXT", &server, 3.0).await {
            Ok((rcode, answers, _)) if rcode == 0 || rcode == 3 => {
                return Some(
                    answers
                        .into_iter()
                        .filter(|(t, _, _)| t == "TXT")
                        .map(|(_, _, d)| d)
                        .collect(),
                );
            }
            _ => continue,
        }
    }
    None
}

pub async fn cmd_dns(host: &str) {
    cmd_dns_type(host, "A").await;
    cmd_dns_type(host, "AAAA").await;
}

pub async fn cmd_dns_type(host: &str, qtype: &str) {
    let host = clean_target(host);
    let qtype = qtype.to_ascii_uppercase();
    let resolvers = [
        ("System", system_resolver()),
        ("Cloudflare", "1.1.1.1".into()),
        ("Google", "8.8.8.8".into()),
        ("Quad9", "9.9.9.9".into()),
    ];
    section(&format!("DNS {qtype} for {host}"));
    let mut answer_sets: Vec<HashSet<String>> = Vec::new();
    for (label, srv) in &resolvers {
        match query_dns(&host, &qtype, srv, 3.0).await {
            Ok((rcode, answers, ms)) => {
                if rcode != 0 {
                    row_colored(
                        &format!("{label} {srv}"),
                        format!("{} ({:.0} ms)", rcode_name(rcode), ms),
                        warn,
                    );
                    continue;
                }
                let vals: Vec<String> = answers
                    .iter()
                    .map(|(t, _, d)| {
                        if t != &qtype {
                            format!("{t} {d}")
                        } else {
                            d.clone()
                        }
                    })
                    .collect();
                let shown = if vals.is_empty() {
                    "(no records)".into()
                } else {
                    vals.join(", ")
                };
                answer_sets.push(
                    answers
                        .into_iter()
                        .filter(|(t, _, _)| t == &qtype)
                        .map(|(_, _, d)| d)
                        .collect(),
                );
                row(
                    &format!("{label} {srv}"),
                    format!("{shown}  ({:.0} ms)", ms),
                );
            }
            Err(e) => {
                row_colored(&format!("{label} {srv}"), format!("failed ({e})"), bad);
            }
        }
    }
    let mut unique = HashSet::new();
    for s in &answer_sets {
        unique.insert(s.iter().cloned().collect::<Vec<_>>().join(","));
    }
    if unique.len() > 1 {
        row_colored(
            "Note",
            "resolvers returned different answers (normal for CDNs, suspicious otherwise)",
            warn,
        );
    }
}

pub async fn cmd_email(domain: &str) {
    let d = clean_target(domain);
    section(&format!("Email DNS checks for {d}"));

    let mut mx: Option<Vec<String>> = None;
    let mut rcode = 0u16;
    for srv in [system_resolver(), "1.1.1.1".into()] {
        match query_dns(&d, "MX", &srv, 3.0).await {
            Ok((rc, ans, _)) if rc == 0 || rc == 3 => {
                rcode = rc;
                mx = Some(
                    ans.into_iter()
                        .filter(|(t, _, _)| t == "MX")
                        .map(|(_, _, d)| d)
                        .collect(),
                );
                break;
            }
            _ => continue,
        }
    }
    let Some(mut mx) = mx else {
        say("Error: DNS lookups failed (check your connection).");
        return;
    };
    if rcode == 3 {
        say(bad(&format!("Error: the domain '{d}' does not exist (NXDOMAIN).")));
        return;
    }
    mx.sort();
    for m in &mx {
        row("MX", m);
    }
    if mx.is_empty() {
        row_colored("MX", "none - this domain cannot receive email", warn);
    }

    let txt = lookup_txt(&d).await.unwrap_or_default();
    let spf = txt
        .iter()
        .find(|t| t.to_lowercase().starts_with("v=spf1"));
    match spf {
        None => row_colored("SPF", "missing", bad),
        Some(spf) => {
            let strict = spf.contains("-all");
            let soft = spf.contains("~all");
            let weak = spf.contains("+all") || spf.contains("?all");
            if weak {
                row_colored("SPF", spf, bad);
            } else if strict {
                row_colored("SPF", spf, good);
            } else {
                row_colored("SPF", spf, warn);
            }
            let policy = if strict {
                "reject (-all)"
            } else if soft {
                "soft fail (~all)"
            } else if weak {
                "weak / permissive"
            } else {
                "no 'all' mechanism"
            };
            row_colored(
                "SPF policy",
                policy,
                if strict { good } else { warn },
            );
        }
    }

    let dmarc_txt = lookup_txt(&format!("_dmarc.{d}")).await.unwrap_or_default();
    let dmarc = dmarc_txt
        .iter()
        .find(|t| t.to_lowercase().starts_with("v=dmarc1"));
    match dmarc {
        None => row_colored("DMARC", "missing", bad),
        Some(dmarc) => {
            let pol = regex::Regex::new(r"\bp=(\w+)")
                .ok()
                .and_then(|re| re.captures(dmarc))
                .and_then(|c| c.get(1).map(|m| m.as_str().to_lowercase()))
                .unwrap_or_else(|| "?".into());
            let strong = pol == "quarantine" || pol == "reject";
            row_colored("DMARC", dmarc, if strong { good } else { warn });
            let label = if pol == "none" {
                format!("{pol}  (monitoring only)")
            } else {
                pol.clone()
            };
            row_colored(
                "DMARC policy",
                label,
                if strong { good } else { warn },
            );
        }
    }

    let selectors = [
        "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2",
        "smtp",
    ];
    let mut found_dkim = Vec::new();
    for sel in selectors {
        let t = lookup_txt(&format!("{sel}._domainkey.{d}"))
            .await
            .unwrap_or_default();
        for x in t {
            let xl = x.to_lowercase().replace(' ', "");
            if xl.contains("v=dkim1")
                && xl.contains("p=")
                && !xl.ends_with("p=")
                && !xl.contains("p=;")
            {
                found_dkim.push(sel.to_string());
                break;
            }
        }
    }
    if found_dkim.is_empty() {
        row_colored(
            "DKIM",
            "no common selector found (DKIM may still exist under a custom name)",
            warn,
        );
    } else {
        row_colored(
            "DKIM",
            format!("found selectors: {}", found_dkim.join(", ")),
            good,
        );
    }

    let sts_txt = lookup_txt(&format!("_mta-sts.{d}"))
        .await
        .unwrap_or_default();
    let sts = sts_txt
        .iter()
        .find(|t| t.to_lowercase().contains("v=stsv1"));
    match sts {
        Some(s) => row_colored("MTA-STS", s, good),
        None => row_colored("MTA-STS", "not configured", dim),
    }
}

const DNSBLS: &[(&str, &str)] = &[
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Barracuda", "b.barracudacentral.org"),
    ("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
    ("PSBL", "psbl.surriel.com"),
    ("DroneBL", "dnsbl.dronebl.org"),
];

async fn dnsbl_check(ip: &str, zone: &str) -> String {
    let rev: String = ip
        .split('.')
        .rev()
        .collect::<Vec<_>>()
        .join(".");
    let name = format!("{rev}.{zone}");
    let lookup = tokio::task::spawn_blocking({
        let name = name.clone();
        move || -> Result<Option<String>, String> {
            use std::net::ToSocketAddrs;
            match (name.as_str(), 0).to_socket_addrs() {
                Ok(mut i) => Ok(i.next().map(|s| s.ip().to_string())),
                Err(_) => Ok(None),
            }
        }
    });
    match timeout(Duration::from_secs(3), lookup).await {
        Err(_) => "timeout".into(),
        Ok(Ok(Ok(Some(a)))) => {
            if a.starts_with("127.255.255.") {
                "refused".into()
            } else {
                format!("listed ({a})")
            }
        }
        Ok(Ok(Ok(None))) => "clean".into(),
        Ok(Ok(Err(_))) | Ok(Err(_)) => "error".into(),
    }
}

pub async fn cmd_blocklist(target: &str) {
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
    let addr: IpAddr = match ip.parse() {
        Ok(a) => a,
        Err(e) => {
            say(format!("Error: could not resolve '{host}': {e}"));
            return;
        }
    };
    match addr {
        IpAddr::V6(_) => {
            say("Blocklist check currently supports IPv4 only.");
            return;
        }
        IpAddr::V4(v4) => {
            if !is_global_v4(v4) {
                say("That is a private/reserved address; blocklists only cover public IPs.");
                return;
            }
        }
    }

    section(&format!("Blocklist check for {ip}"));
    say(dim("  querying DNSBLs…"));

    let mut handles = Vec::new();
    for &(name, zone) in DNSBLS {
        let ip = ip.clone();
        let zone = zone.to_string();
        handles.push(tokio::spawn(async move {
            (name.to_string(), dnsbl_check(&ip, &zone).await)
        }));
    }

    let mut results: HashMap<String, String> = HashMap::new();
    let collect = async {
        for h in handles {
            if let Ok((name, r)) = h.await {
                results.insert(name, r);
            }
        }
    };
    let _ = timeout(Duration::from_secs(8), collect).await;

    let mut listed = 0;
    for &(name, _) in DNSBLS {
        let r = results
            .get(name)
            .cloned()
            .unwrap_or_else(|| "timeout".into());
        if r.starts_with("listed") {
            listed += 1;
            row_colored(name, &r, bad);
        } else if r == "clean" {
            row_colored(name, &r, good);
        } else {
            row_colored(
                name,
                format!("{r} (this resolver can't query this list)"),
                warn,
            );
        }
    }
    row_colored(
        "Result",
        format!("listed on {listed} of {} lists", DNSBLS.len()),
        if listed > 0 { bad } else { good },
    );
    row(
        "Note",
        "being listed doesn't prove malicious activity; results depend on your DNS resolver",
    );
}

fn is_global_v4(a: Ipv4Addr) -> bool {
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_documentation()
        || a.is_unspecified()
        || a.is_multicast())
}
