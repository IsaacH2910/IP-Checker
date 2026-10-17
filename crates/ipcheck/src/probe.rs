use crate::config::PING_PORTS;
use crate::net::{clean_target, is_ip, resolve_all};
use regex::Regex;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct PingResult {
    pub host: String,
    pub ip: String,
    pub port: Option<u16>,
    pub status: String,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub sent: Option<u32>,
    pub received: Option<u32>,
    pub error: Option<String>,
}

fn socket_addr(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

async fn find_port(ips: &[String], ports: &[u16], timeout_secs: f64) -> Option<(String, u16)> {
    for ip in ips {
        for &p in ports {
            let addr = socket_addr(ip, p);
            if timeout(
                Duration::from_secs_f64(timeout_secs),
                TcpStream::connect(&addr),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
            {
                return Some((ip.clone(), p));
            }
        }
    }
    None
}

pub async fn ping(target: &str, count: usize, timeout_secs: f64) -> Option<PingResult> {
    let host = clean_target(target);
    let (v4, v6) = resolve_all(&host, 4.0).await.ok()?;
    let ips: Vec<String> = v4.into_iter().chain(v6).collect();
    if ips.is_empty() {
        return None;
    }
    let found = find_port(&ips, PING_PORTS, timeout_secs).await;
    let Some((ip, port)) = found else {
        return Some(PingResult {
            host,
            ip: ips[0].clone(),
            port: None,
            status: "down".into(),
            avg_ms: None,
            min_ms: None,
            sent: None,
            received: None,
            error: None,
        });
    };

    let mut times = Vec::new();
    for i in 0..count {
        let addr = socket_addr(&ip, port);
        let start = Instant::now();
        if timeout(
            Duration::from_secs_f64(timeout_secs),
            TcpStream::connect(&addr),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some()
        {
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        if i + 1 < count {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    if times.is_empty() {
        return Some(PingResult {
            host,
            ip,
            port: Some(port),
            status: "down".into(),
            avg_ms: None,
            min_ms: None,
            sent: None,
            received: None,
            error: None,
        });
    }
    let avg = times.iter().sum::<f64>() / times.len() as f64;
    let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
    Some(PingResult {
        host,
        ip,
        port: Some(port),
        status: "up".into(),
        avg_ms: Some((avg * 100.0).round() / 100.0),
        min_ms: Some((min * 100.0).round() / 100.0),
        sent: None,
        received: None,
        error: None,
    })
}

fn ping_cmd(ip: &str, count: u32, timeout_secs: f64) -> Vec<String> {
    let system = std::env::consts::OS;
    let v6 = ip.contains(':');
    match system {
        "windows" => {
            let wait_ms = ((timeout_secs * 1000.0) as i64).max(1);
            let mut cmd = vec![
                "ping".into(),
                "-n".into(),
                count.to_string(),
                "-w".into(),
                wait_ms.to_string(),
            ];
            if v6 {
                cmd.push("-6".into());
            }
            cmd.push(ip.into());
            cmd
        }
        "macos" => {
            let wait = ((timeout_secs * 1000.0) as i64).max(1);
            let binary = if v6 { "ping6" } else { "ping" };
            vec![
                binary.into(),
                "-c".into(),
                count.to_string(),
                "-W".into(),
                wait.to_string(),
                ip.into(),
            ]
        }
        _ => {
            // Linux and others: -W is seconds
            let wait = (timeout_secs as i64).max(1);
            let mut cmd = vec![
                "ping".into(),
                "-c".into(),
                count.to_string(),
                "-W".into(),
                wait.to_string(),
            ];
            if v6 {
                cmd.push("-6".into());
            }
            cmd.push(ip.into());
            cmd
        }
    }
}

fn parse_icmp_output(text: &str) -> (Option<f64>, Option<f64>, u32, u32) {
    static PKT: OnceLock<Regex> = OnceLock::new();
    static PKT_WIN: OnceLock<Regex> = OnceLock::new();
    static RTT: OnceLock<Regex> = OnceLock::new();
    static RTT_WIN: OnceLock<Regex> = OnceLock::new();
    static TIME: OnceLock<Regex> = OnceLock::new();

    let pkt = PKT.get_or_init(|| {
        Regex::new(r"(?is)(\d+)\s+packets?\s+transmitted.*?(\d+)\s+(?:packets?\s+)?received")
            .expect("pkt re")
    });
    let pkt_win = PKT_WIN.get_or_init(|| {
        Regex::new(r"(?is)Sent\s*=\s*(\d+).*?Received\s*=\s*(\d+)").expect("pkt win re")
    });
    let rtt = RTT.get_or_init(|| {
        Regex::new(
            r"(?i)(?:round-trip|rtt)\s+min/avg/max(?:/(?:stddev|mdev))?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)",
        )
        .expect("rtt re")
    });
    let rtt_win = RTT_WIN.get_or_init(|| {
        Regex::new(
            r"(?is)Minimum\s*=\s*([\d.]+)ms.*?Maximum\s*=\s*([\d.]+)ms.*?Average\s*=\s*([\d.]+)ms",
        )
        .expect("rtt win re")
    });
    let time_re = TIME.get_or_init(|| Regex::new(r"(?i)time[=<]([\d.]+)\s*ms").expect("time re"));

    let mut tx = 0u32;
    let mut rx = 0u32;
    if let Some(c) = pkt.captures(text) {
        tx = c[1].parse().unwrap_or(0);
        rx = c[2].parse().unwrap_or(0);
    } else if let Some(c) = pkt_win.captures(text) {
        tx = c[1].parse().unwrap_or(0);
        rx = c[2].parse().unwrap_or(0);
    }

    if let Some(c) = rtt.captures(text) {
        let min: f64 = c[1].parse().unwrap_or(0.0);
        let avg: f64 = c[2].parse().unwrap_or(0.0);
        return (Some(min), Some(avg), tx, rx);
    }
    if let Some(c) = rtt_win.captures(text) {
        let min: f64 = c[1].parse().unwrap_or(0.0);
        let avg: f64 = c[3].parse().unwrap_or(0.0);
        return (Some(min), Some(avg), tx, rx);
    }
    let times: Vec<f64> = time_re
        .captures_iter(text)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    if !times.is_empty() {
        let min = times.iter().cloned().fold(f64::INFINITY, f64::min);
        let avg = times.iter().sum::<f64>() / times.len() as f64;
        let n = times.len() as u32;
        return (Some(min), Some(avg), if tx == 0 { n } else { tx }, if rx == 0 { n } else { rx });
    }
    (None, None, tx, rx)
}

/// ICMP echo via the system ``ping`` binary.
pub async fn icmp_ping(target: &str, count: u32, timeout_secs: f64) -> Option<PingResult> {
    let host = clean_target(target);
    let ip = if is_ip(&host) {
        host.clone()
    } else {
        let (v4, v6) = resolve_all(&host, 4.0).await.ok()?;
        v4.into_iter().chain(v6).next()?
    };

    let argv = ping_cmd(&ip, count, timeout_secs);
    let overall = Duration::from_secs_f64(timeout_secs * count as f64 + 2.0);
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = match timeout(overall, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some(PingResult {
                host,
                ip,
                port: None,
                status: "unavailable".into(),
                avg_ms: None,
                min_ms: None,
                sent: None,
                received: None,
                error: Some("ping binary not found".into()),
            });
        }
        Ok(Err(_)) | Err(_) => {
            return Some(PingResult {
                host,
                ip,
                port: None,
                status: "down".into(),
                avg_ms: None,
                min_ms: None,
                sent: None,
                received: None,
                error: Some("timed out".into()),
            });
        }
    };

    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let (min_ms, avg_ms, tx, rx) = parse_icmp_output(&text);
    if rx > 0 && (avg_ms.is_some() || min_ms.is_some()) {
        return Some(PingResult {
            host,
            ip,
            port: None,
            status: "up".into(),
            avg_ms: avg_ms.map(|v| (v * 100.0).round() / 100.0),
            min_ms: min_ms.map(|v| (v * 100.0).round() / 100.0),
            sent: Some(if tx == 0 { count } else { tx }),
            received: Some(rx),
            error: None,
        });
    }
    if text.contains("Operation not permitted") || text.contains("Permission denied") {
        return Some(PingResult {
            host,
            ip,
            port: None,
            status: "unavailable".into(),
            avg_ms: None,
            min_ms: None,
            sent: None,
            received: None,
            error: Some("ICMP not permitted".into()),
        });
    }
    Some(PingResult {
        host,
        ip,
        port: None,
        status: "down".into(),
        avg_ms: None,
        min_ms: None,
        sent: Some(if tx == 0 { count } else { tx }),
        received: Some(rx),
        error: None,
    })
}
