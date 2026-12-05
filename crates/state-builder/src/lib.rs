#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use alloy_primitives::{Address, Bytes};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use twithdraw_core::registry::SupportedChain;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum EnvRpcError {
    #[error("failed to locate workspace .env file")]
    DotenvNotFound,
    #[error("failed to read workspace .env file")]
    DotenvReadError,
    #[error("missing RPC variable {0} in .env")]
    MissingVar(&'static str),
    #[error("HTTP call failed for {env_key}: status {status}")]
    HttpStatus { env_key: &'static str, status: u16 },
    #[error("transport failure for {env_key}")]
    Transport { env_key: &'static str },
    #[error("JSON-RPC error on {env_key}: code {code}, message {message}")]
    RpcError {
        env_key: &'static str,
        code: i64,
        message: String,
    },
    #[error("missing result in JSON-RPC response from {env_key}")]
    MissingResult { env_key: &'static str },
    #[error("invalid hex data returned from {env_key}")]
    InvalidHex { env_key: &'static str },
}

#[derive(Clone)]
pub struct RedactedRpcUrl {
    env_key: &'static str,
    url: Zeroizing<String>,
}

impl fmt::Debug for RedactedRpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<env:{}>", self.env_key)
    }
}

impl fmt::Display for RedactedRpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<env:{}>", self.env_key)
    }
}

impl RedactedRpcUrl {
    pub fn env_key(&self) -> &'static str {
        self.env_key
    }

    pub(crate) fn secret_url(&self) -> &str {
        self.url.as_str()
    }
}

pub struct DotenvEndpoints {
    vars: HashMap<String, Zeroizing<String>>,
}

impl DotenvEndpoints {
    pub fn load_default() -> Result<Self, EnvRpcError> {
        let candidates = [
            PathBuf::from("../.env"),
            PathBuf::from("../../.env"),
            PathBuf::from("../../../.env"),
            PathBuf::from(".env"),
        ];
        for candidate in &candidates {
            if candidate.is_file() {
                return Self::load_from_path(candidate);
            }
        }
        Err(EnvRpcError::DotenvNotFound)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, EnvRpcError> {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|_| EnvRpcError::DotenvReadError)?,
        );
        let mut vars = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('\u{0023}') {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let clean_key = key.trim().to_string();
                let unquoted = val.trim().trim_matches('"').trim_matches('\'');
                if !clean_key.is_empty() && !unquoted.is_empty() {
                    vars.insert(clean_key, Zeroizing::new(unquoted.to_string()));
                }
            }
        }
        Ok(Self { vars })
    }

    pub fn get_chain_rpc(&self, chain: SupportedChain) -> Result<RedactedRpcUrl, EnvRpcError> {
        let env_key = chain.env_rpc_key();
        let value = self
            .vars
            .get(env_key)
            .ok_or(EnvRpcError::MissingVar(env_key))?;
        Ok(RedactedRpcUrl {
            env_key,
            url: value.clone(),
        })
    }
}

#[derive(Serialize)]
struct JsonRpcReq<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: T,
}

#[derive(Deserialize)]
struct JsonRpcResp<R> {
    result: Option<R>,
    error: Option<JsonRpcErrObj>,
}

#[derive(Deserialize)]
struct JsonRpcErrObj {
    code: i64,
    message: String,
}

pub struct ArchiveRpcClient {
    http: Client,
    endpoint: RedactedRpcUrl,
}

impl ArchiveRpcClient {
    pub fn new(endpoint: RedactedRpcUrl) -> Result<Self, EnvRpcError> {
        let env_key = endpoint.env_key();
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| EnvRpcError::Transport { env_key })?;
        Ok(Self { http, endpoint })
    }

    pub async fn call_raw<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let payload = JsonRpcReq {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };
        let resp = self
            .http
            .post(self.endpoint.secret_url())
            .json(&payload)
            .send()
            .await
            .map_err(|_| EnvRpcError::Transport { env_key })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(EnvRpcError::HttpStatus {
                env_key,
                status: status.as_u16(),
            });
        }
        let parsed: JsonRpcResp<R> = resp
            .json()
            .await
            .map_err(|_| EnvRpcError::Transport { env_key })?;
        if let Some(err) = parsed.error {
            return Err(EnvRpcError::RpcError {
                env_key,
                code: err.code,
                message: sanitize_error_text(&err.message, self.endpoint.secret_url()),
            });
        }
        parsed.result.ok_or(EnvRpcError::MissingResult { env_key })
    }

    pub async fn chain_id(&self) -> Result<u64, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let hex_str: String = self.call_raw("eth_chainId", serde_json::json!([])).await?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
        u64::from_str_radix(stripped, 16).map_err(|_| EnvRpcError::InvalidHex { env_key })
    }

    pub async fn eth_call_latest(&self, to: Address, data: Bytes) -> Result<Bytes, EnvRpcError> {
        let env_key = self.endpoint.env_key();
        let call_obj = serde_json::json!({
            "to": format!("{to:#x}"),
            "data": format!("0x{}", hex::encode(data.as_ref())),
        });
        let hex_str: String = self
            .call_raw("eth_call", serde_json::json!([call_obj, "latest"]))
            .await?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
        let decoded = hex::decode(stripped).map_err(|_| EnvRpcError::InvalidHex { env_key })?;
        Ok(Bytes::from(decoded))
    }
}

fn sanitize_error_text(msg: &str, secret_url: &str) -> String {
    if secret_url.is_empty() {
        return msg.to_string();
    }
    msg.replace(secret_url, "<redacted-rpc>")
}
