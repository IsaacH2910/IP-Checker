use crate::dns::{cmd_blocklist, cmd_dns, cmd_email};
use crate::geo::{fetch_geo, ip_properties, print_geo, print_vpn_assessment};
use crate::history::history_add;
use crate::net::{is_ip, is_onion, parse_target, resolve_all, resolve_tor_socks, reverse_dns};
use crate::output::{bad, dim, good, row, row_colored, say, section};
use crate::probe::{icmp_ping, ping};
use crate::web::{
    cmd_range, cmd_secure, cmd_web, dns_records_doh, registered_domain, whois_info,
};
use std::future::Future;
use std::time::Duration;
use tokio::time::timeout;

async fn safe_step<F, Fut>(label: &str, timeout_secs: f64, f: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    say(dim(&format!("  → {label}…")));
    match timeout(Duration::from_secs_f64(timeout_secs), f()).await {
        Ok(()) => {}
        Err(_) => {
            section(label);
            row_colored(
                "Error",
                format!("timed out after {timeout_secs:.0}s — skipped"),
                bad,
            );
        }
    }
}

async fn reachability(host: &str) {
    section(&format!("Reachability ({host})"));
    say(dim("  ICMP ping…"));
    let icmp = icmp_ping(host, 3, 1.5).await;
    let icmp_ip = match &icmp {
        None => {
            row_colored("ICMP", "unresolved", bad);
            None
        }
        Some(r) if r.status == "up" => {
            let lat = r
                .avg_ms
                .or(r.min_ms)
                .map(|m| format!("{m}"))
                .unwrap_or_else(|| "-".into());
            let rx = r
                .received
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into());
            let tx = r.sent.map(|n| n.to_string()).unwrap_or_else(|| "?".into());
            row_colored("ICMP", format!("up — {lat} ms avg ({rx}/{tx})"), good);
            row("IP used", &r.ip);
            Some(r.ip.clone())
        }
        Some(r) if r.status == "unavailable" => {
            let err = r.error.as_deref().unwrap_or("unknown");
            row_colored("ICMP", format!("unavailable ({err})"), dim);
            Some(r.ip.clone())
        }
        Some(r) => {
            row_colored("ICMP", "no reply / filtered", bad);
            row("IP", &r.ip);
            Some(r.ip.clone())
        }
    };

    say(dim("  TCP probe…"));
    let r = ping(host, 1, 1.0).await;
    let Some(r) = r else {
        row_colored("TCP", "unresolved", bad);
        return;
    };
    if r.status == "up" {
        row_colored("TCP", "up", good);
        if icmp_ip.as_deref() != Some(r.ip.as_str()) {
            row("IP used", &r.ip);
        }
        row(
            "Port",
            r.port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into()),
        );
        let lat = r
            .avg_ms
            .or(r.min_ms)
            .map(|m| format!("{m} ms"))
            .unwrap_or_else(|| "-".into());
        row("Latency", lat);
    } else {
        row_colored("TCP", "down / no open 80/443/53", bad);
        if icmp_ip.is_none() {
            row("IP", &r.ip);
        }
    }
}

async fn lookup_onion(host: &str, path: &str, scheme: &str, socks_spec: Option<&str>) -> bool {
    say(dim(&format!("Looking up {host} via Tor SOCKS…")));
    section("Tor / onion mode");
    row("Address", host);
    row("Type", "onion (Tor hidden service)");
    if !scheme.is_empty() || (path != "/" && !path.is_empty()) {
        let input = format!(
            "{}{}{}",
            if scheme.is_empty() {
                String::new()
            } else {
                format!("{scheme}://")
            },
            host,
            if path == "/" { "" } else { path }
        );
        row("Input", input);
    }
    row(
        "Skipped",
        "DNS, geo, WHOIS, RDAP, blocklists, clearnet probe",
    );

    let socks = match resolve_tor_socks(socks_spec, 4.0).await {
        Ok(s) => {
            row("SOCKS", format!("{}:{}", s.0, s.1));
            row_colored("Proxy", "SOCKS5 reachable", good);
            s
        }
        Err(e) => {
            row_colored("Proxy", format!("unreachable ({e})"), bad);
            say(dim(
                "Start Tor (9050) or Tor Browser (9150), or pass --socks HOST:PORT / IPCHECK_SOCKS.",
            ));
            return false;
        }
    };

    let host_web = host.to_string();
    let path_web = path.to_string();
    let scheme_web = scheme.to_string();
    let socks_web = socks.clone();
    safe_step("Website", 60.0, || async move {
        cmd_web(&host_web, &path_web, &scheme_web, Some(&socks_web)).await;
    })
    .await;

    let host_tls = host.to_string();
    let socks_tls = socks.clone();
    safe_step("TLS & security", 90.0, || async move {
        cmd_secure(&host_tls, Some(&socks_tls)).await;
    })
    .await;

    history_add(host, host, None);
    say(dim(
        "\n(Onion lookups only report page/TLS metadata reachable over Tor.)",
    ));
    true
}

/// Run every available check for an IP, domain, or URL.
/// Empty target looks up the caller's public IP.
/// For `.onion` hosts, uses Tor SOCKS and skips DNS/geo/WHOIS.
pub async fn lookup_async(target: &str) -> bool {
    lookup_async_with_socks(target, None).await
}

pub async fn lookup_async_with_socks(target: &str, socks: Option<&str>) -> bool {
    let parsed = if target.is_empty() {
        parse_target("")
    } else {
        parse_target(target)
    };
    let host = parsed.host;
    let path = parsed.path;
    let scheme = parsed.scheme;

    if !host.is_empty() && is_onion(&host) {
        return lookup_onion(&host, &path, &scheme, socks).await;
    }

    if host.is_empty() {
        say(dim("Looking up your public IP…"));
        let geo = match fetch_geo("").await {
            Ok(g) => g,
            Err(e) => {
                say(format!("Error: {e}"));
                return false;
            }
        };
        let ip = geo.query.clone().unwrap_or_default();
        section("Your public IP");
        if ip.contains(':') {
            row("IPv6", &ip);
        } else {
            row("IPv4", &ip);
        }
        say(dim("  reverse DNS…"));
        let rdns = reverse_dns(&ip, 2.0).await;
        row("Reverse DNS", &rdns);
        ip_properties(&ip);
        section("Location & network");
        print_geo(&geo);
        section("VPN / proxy check");
        print_vpn_assessment(&geo, &rdns);
        history_add("(my IP)", &ip, Some(&geo));
        let ip1 = ip.clone();
        safe_step("IP block owner", 12.0, || async move { cmd_range(&ip1).await }).await;
        let ip2 = ip.clone();
        safe_step("Blocklist", 10.0, || async move { cmd_blocklist(&ip2).await }).await;
        let ip3 = ip.clone();
        safe_step("Reachability", 15.0, || async move { reachability(&ip3).await }).await;
        return true;
    }

    say(dim(&format!("Looking up {host}…")));
    let (v4, v6) = match resolve_all(&host, 4.0).await {
        Ok(r) => r,
        Err(e) => {
            say(format!("Error: could not resolve '{host}': {e}"));
            return false;
        }
    };
    if v4.is_empty() && v6.is_empty() && !is_ip(&host) {
        say(format!("Error: no addresses for '{host}'"));
        return false;
    }

    section(&format!("Addresses for {host}"));
    if !scheme.is_empty() || (path != "/" && !path.is_empty()) {
        let input = format!(
            "{}{}{}",
            if scheme.is_empty() {
                String::new()
            } else {
                format!("{scheme}://")
            },
            host,
            if path == "/" { "" } else { path.as_str() }
        );
        row("Input", input);
    }
    let primary = if is_ip(&host) {
        if host.contains(':') {
            row("Type", "IPv6");
        } else {
            row("Type", "IPv4");
        }
        row("Address", &host);
        host.clone()
    } else {
        for ip in &v4 {
            row("IPv4 (A)", ip);
        }
        for ip in &v6 {
            row("IPv6 (AAAA)", ip);
        }
        if v6.is_empty() {
            row("IPv6 (AAAA)", "none");
        }
        v4.first()
            .or(v6.first())
            .cloned()
            .unwrap_or_else(|| host.clone())
    };

    say(dim("  reverse DNS…"));
    let rdns = reverse_dns(&primary, 2.0).await;
    row("Reverse DNS", &rdns);
    ip_properties(&primary);

    section(&format!("Location & network ({primary})"));
    let geo = match fetch_geo(&primary).await {
        Ok(geo) => {
            print_geo(&geo);
            section("VPN / proxy check");
            print_vpn_assessment(&geo, &rdns);
            Some(geo)
        }
        Err(e) => {
            row("Error", e);
            None
        }
    };
    history_add(&host, &primary, geo.as_ref());

    let p1 = primary.clone();
    safe_step("IP block owner", 12.0, || async move { cmd_range(&p1).await }).await;
    let p2 = primary.clone();
    safe_step("Blocklist", 10.0, || async move { cmd_blocklist(&p2).await }).await;
    let h_reach = host.clone();
    safe_step("Reachability", 15.0, || async move { reachability(&h_reach).await }).await;

    if is_ip(&host) {
        say(dim(
            "\n(DNS / WHOIS / website / TLS / email checks need a domain name, not a bare IP.)",
        ));
        return true;
    }

    let apex = registered_domain(&host);
    let host_dns = host.clone();
    let apex_dns = apex.clone();
    safe_step("DNS records", 25.0, || async move {
        section(&format!("DNS records for {host_dns}"));
        dns_records_doh(&host_dns, &["A", "AAAA", "CNAME", "TXT"]).await;
        if apex_dns != host_dns {
            section(&format!("DNS records for {apex_dns} (apex)"));
            dns_records_doh(&apex_dns, &["NS", "MX", "TXT", "SOA", "CAA"]).await;
        }
    })
    .await;

    let host_res = host.clone();
    safe_step("DNS resolvers", 20.0, || async move { cmd_dns(&host_res).await }).await;
    let apex_email = apex.clone();
    safe_step("Email DNS", 15.0, || async move { cmd_email(&apex_email).await }).await;
    let host_whois = host.clone();
    safe_step("WHOIS", 15.0, || async move {
        section("WHOIS");
        whois_info(&host_whois).await;
    })
    .await;
    let host_web = host.clone();
    let path_web = path.clone();
    let scheme_web = scheme.clone();
    safe_step("Website", 25.0, || async move {
        cmd_web(&host_web, &path_web, &scheme_web, None).await;
    })
    .await;
    let host_tls = host.clone();
    safe_step("TLS & security", 25.0, || async move {
        cmd_secure(&host_tls, None).await;
    })
    .await;

    true
}

/// Sync wrapper matching the Python `lookup(target) -> bool` API.
pub fn lookup(target: &str) -> bool {
    lookup_with_socks(target, None)
}

pub fn lookup_with_socks(target: &str, socks: Option<&str>) -> bool {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(lookup_async_with_socks(target, socks))
}
