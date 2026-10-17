pub const UA: &str = "Mozilla/5.0 (compatible; ipchecker)";

pub const FIELDS: &str = concat!(
    "status,message,country,countryCode,region,regionName,city,zip,lat,lon,",
    "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
);

pub fn api_url(target: &str) -> String {
    // Percent-encode so IPv6 colons are path-safe.
    let encoded: String = target
        .bytes()
        .flat_map(|b| {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' {
                vec![b as char]
            } else {
                format!("%{b:02X}").chars().collect()
            }
        })
        .collect();
    format!("http://ip-api.com/json/{encoded}?fields={FIELDS}")
}

pub const PING_PORTS: &[u16] = &[80, 443, 53];

/// Tor daemon default; Tor Browser often uses 9150. Override with --socks / IPCHECK_SOCKS.
pub const DEFAULT_TOR_SOCKS: &str = "127.0.0.1:9050";

/// Tried in order when no explicit SOCKS is set.
pub const TOR_SOCKS_FALLBACKS: &[&str] = &["127.0.0.1:9050", "127.0.0.1:9150"];
