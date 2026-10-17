use crate::config::api_url;
use crate::net::{http_client, http_get};
use crate::output::{bad, good, row, row_colored, warn, yes_no};
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Deserialize)]
pub struct GeoData {
    pub status: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default, rename = "countryCode")]
    pub country_code: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default, rename = "regionName")]
    pub region_name: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub zip: Option<String>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default, rename = "as")]
    pub asn: Option<String>,
    #[serde(default)]
    pub asname: Option<String>,
    #[serde(default)]
    pub reverse: Option<String>,
    #[serde(default)]
    pub mobile: Option<bool>,
    #[serde(default)]
    pub proxy: Option<bool>,
    #[serde(default)]
    pub hosting: Option<bool>,
    #[serde(default)]
    pub query: Option<String>,
}

pub async fn fetch_geo(ip: &str) -> Result<GeoData, String> {
    let client = http_client();
    let url = api_url(ip);
    let data = http_get(&client, &url, 6.0, &[], None)
        .await
        .map_err(|e| {
            if e.starts_with("HTTP ") {
                format!("ip-api.com returned {e} (rate limit? free tier allows ~45/min).")
            } else {
                format!("Could not reach ip-api.com ({e}). Check your internet.")
            }
        })?;
    let geo: GeoData = serde_json::from_slice(&data)
        .map_err(|e| format!("Bad response from ip-api.com: {e}"))?;
    if geo.status != "success" {
        return Err(geo
            .message
            .unwrap_or_else(|| "lookup failed".into()));
    }
    Ok(geo)
}

fn or_dash(s: &Option<String>) -> &str {
    s.as_deref().filter(|x| !x.is_empty()).unwrap_or("-")
}

pub fn print_geo(geo: &GeoData) {
    row(
        "Country",
        format!(
            "{} ({})",
            or_dash(&geo.country),
            geo.country_code.as_deref().unwrap_or("")
        ),
    );
    row(
        "Region",
        format!(
            "{} ({})",
            or_dash(&geo.region_name),
            geo.region.as_deref().unwrap_or("")
        ),
    );
    row("City", or_dash(&geo.city));
    row("Postal code", or_dash(&geo.zip));
    match (geo.lat, geo.lon) {
        (Some(lat), Some(lon)) => {
            row("Lat, Lon", format!("{lat}, {lon}"));
            row(
                "Map",
                format!("https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=12/{lat}/{lon}"),
            );
        }
        _ => row("Lat, Lon", "-"),
    }
    row("Timezone", or_dash(&geo.timezone));
    row("ISP", or_dash(&geo.isp));
    row("Organization", or_dash(&geo.org));
    row("AS", or_dash(&geo.asn));
    row("AS name", or_dash(&geo.asname));
    row("Reverse (API)", or_dash(&geo.reverse));
    row("Mobile network", yes_no(geo.mobile.unwrap_or(false)));
    row("Proxy / VPN", yes_no(geo.proxy.unwrap_or(false)));
    row("Hosting / DC", yes_no(geo.hosting.unwrap_or(false)));
}

const VPN_KEYWORDS: &[&str] = &[
    "vpn",
    "proxy",
    "tor exit",
    "nord",
    "expressvpn",
    "proton",
    "mullvad",
    "surfshark",
    "cyberghost",
    "private internet access",
    "windscribe",
    "m247",
    "datacamp",
    "hide.me",
    "ipvanish",
    "tunnel",
    "anonymi",
];

pub fn vpn_signals(geo: &GeoData, rdns: &str) -> (u8, Vec<String>) {
    let mut signals = Vec::new();
    if geo.proxy.unwrap_or(false) {
        signals.push("flagged as proxy / VPN / Tor by the lookup service".into());
    }
    if geo.hosting.unwrap_or(false) {
        signals.push("belongs to a hosting / datacenter network".into());
    }
    let text = format!(
        "{} {} {} {}",
        geo.isp.as_deref().unwrap_or(""),
        geo.org.as_deref().unwrap_or(""),
        geo.asname.as_deref().unwrap_or(""),
        rdns
    )
    .to_lowercase();
    let hits: Vec<&str> = VPN_KEYWORDS
        .iter()
        .copied()
        .filter(|k| text.contains(k))
        .collect();
    if !hits.is_empty() {
        signals.push(format!("provider / hostname mentions: {}", hits.join(", ")));
    }
    let level = if geo.proxy.unwrap_or(false) || !hits.is_empty() {
        2
    } else if geo.hosting.unwrap_or(false) {
        1
    } else {
        0
    };
    (level, signals)
}

pub fn print_vpn_assessment(geo: &GeoData, rdns: &str) {
    let (level, signals) = vpn_signals(geo, rdns);
    match level {
        2 => row_colored("VPN verdict", "LIKELY VPN/PROXY", bad),
        1 => row_colored(
            "VPN verdict",
            "POSSIBLE (datacenter IP - VPN, proxy or server)",
            warn,
        ),
        _ => row_colored(
            "VPN verdict",
            "not detected (looks like a normal residential/business connection)",
            good,
        ),
    }
    for s in signals {
        row("Signal", s);
    }
    row(
        "Note",
        "heuristic only; some VPNs are undetectable and none can be 'unmasked' from the IP alone",
    );
}

pub fn ip_properties(ip: &str) {
    let kind = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            if a.is_loopback() {
                "loopback"
            } else if a.is_private() {
                "private"
            } else if a.is_link_local() {
                "link-local"
            } else if a.is_multicast() {
                "multicast"
            } else if a.is_broadcast() || a.is_unspecified() {
                "reserved"
            } else {
                "public (global)"
            }
        }
        Ok(IpAddr::V6(a)) => {
            if a.is_loopback() {
                "loopback"
            } else if a.is_unique_local() {
                "private"
            } else if a.is_unicast_link_local() {
                "link-local"
            } else if a.is_multicast() {
                "multicast"
            } else if a.is_unspecified() {
                "reserved"
            } else {
                "public (global)"
            }
        }
        Err(_) => "unknown",
    };
    row("IP type", kind);
}
