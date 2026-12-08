use crate::tor_http::TorHttpClient;
use crate::{BroadcastPermit, NetError, StreamIsolationKey};
use serde::Deserialize;
use std::time::Duration;
use tracing::{info, warn};
use url::Url;

const MAX_ECHO_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct LeakCheckConfig {
    pub primary_tor_check_url: Url,
    pub secondary_echo_urls: Vec<Url>,
    pub timeout: Duration,
}

impl Default for LeakCheckConfig {
    fn default() -> Self {
        Self {
            primary_tor_check_url: Url::parse("https://check.torproject.org/api/ip")
                .expect("valid primary Tor check URL"),
            secondary_echo_urls: vec![
                Url::parse("https://ifconfig.co/json").expect("valid ifconfig.co URL"),
                Url::parse("https://api.ipify.org?format=json").expect("valid ipify URL"),
            ],
            timeout: Duration::from_secs(20),
        }
    }
}

#[derive(Deserialize)]
struct TorProjectCheckResp {
    #[serde(rename = "IsTor")]
    is_tor: bool,
    #[serde(rename = "IP")]
    ip: String,
}

#[derive(Deserialize)]
struct GenericEchoResp {
    ip: String,
}

pub async fn verify_tor_exit(
    tor: &TorHttpClient,
    isolation: &StreamIsolationKey,
    cfg: &LeakCheckConfig,
) -> Result<BroadcastPermit, NetError> {
    let (status_a, body_a) = tor
        .get_bytes(
            isolation,
            &cfg.primary_tor_check_url,
            cfg.timeout,
            MAX_ECHO_BYTES,
        )
        .await?;
    if !(200..300).contains(&status_a) {
        return Err(NetError::HttpStatus {
            endpoint: "check.torproject.org".to_string(),
            status: status_a,
        });
    }

    let primary: TorProjectCheckResp = serde_json::from_slice(&body_a)
        .map_err(|_| NetError::InvalidEchoPayload("check.torproject.org".to_string()))?;
    if !primary.is_tor {
        return Err(NetError::NotTorExit);
    }

    let mut last_err = None;
    for sec_url in &cfg.secondary_echo_urls {
        let host_label = sec_url.host_str().unwrap_or("echo-service").to_string();
        match tor
            .get_bytes(isolation, sec_url, cfg.timeout, MAX_ECHO_BYTES)
            .await
        {
            Ok((status_b, body_b)) if (200..300).contains(&status_b) => {
                let sec_ip = parse_secondary_ip(&body_b, &host_label)?;
                let permit =
                    BroadcastPermit::from_echo_checks(&primary.ip, primary.is_tor, &sec_ip)?;
                info!(
                    "[tor] IP leak self-test passed (isolation={}, exit_ip={}, secondary_host={})",
                    isolation.socks_username(),
                    permit.exit_ip(),
                    host_label
                );
                return Ok(permit);
            }
            Ok((status_b, _)) => {
                warn!(
                    "[tor] secondary echo {} returned HTTP {}, trying fallback",
                    host_label, status_b
                );
                last_err = Some(NetError::HttpStatus {
                    endpoint: host_label,
                    status: status_b,
                });
            }
            Err(err) => {
                warn!(
                    "[tor] secondary echo {} failed ({}), trying fallback",
                    host_label, err
                );
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| NetError::InvalidEchoPayload("no secondary echo URL".into())))
}

fn parse_secondary_ip(body: &[u8], label: &str) -> Result<String, NetError> {
    if let Ok(parsed) = serde_json::from_slice::<GenericEchoResp>(body) {
        let trimmed = parsed.ip.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| NetError::InvalidEchoPayload(label.to_string()))?
        .trim();
    if !text.is_empty() && text.len() <= 64 && !text.contains('<') {
        return Ok(text.to_string());
    }
    Err(NetError::InvalidEchoPayload(label.to_string()))
}
