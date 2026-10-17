use crate::config::PING_PORTS;
use crate::net::{clean_target, resolve_all};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct PingResult {
    pub host: String,
    pub ip: String,
    pub port: Option<u16>,
    pub status: String,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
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
    })
}
