use crate::{redact_rpc_url, NetError, StreamIsolationKey, TorMode};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{BootstrapBehavior, DataStream, TorClient};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::{TokioExecutor, TokioIo};
use reqwest::Client as ReqwestClient;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tor_rtcompat::PreferredRuntime;
use tower::Service;
use tracing::{info, warn};
use url::Url;

type ArtiHyperPool = HyperClient<hyper_rustls::HttpsConnector<ArtiConnector>, Full<Bytes>>;

#[derive(Clone)]
pub struct TorHttpClient {
    inner: Arc<TorHttpBackend>,
}

enum TorHttpBackend {
    Arti {
        base_client: TorClient<PreferredRuntime>,
        isolated_pools: Mutex<HashMap<StreamIsolationKey, ArtiHyperPool>>,
    },
    Socks5h {
        proxy_url: Url,
        isolated_clients: Mutex<HashMap<StreamIsolationKey, ReqwestClient>>,
    },
    Offline,
}

impl TorHttpClient {
    pub fn offline() -> Self {
        Self {
            inner: Arc::new(TorHttpBackend::Offline),
        }
    }

    #[allow(deprecated)]
    pub async fn connect(mode: TorMode) -> Result<Self, NetError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        match mode {
            TorMode::EmbeddedArti { state_dir } => {
                info!(
                    "[tor] initializing embedded Arti Tor client (local directory cache enabled)"
                );
                let mut builder = TorClientConfigBuilder::from_directories(
                    state_dir.join("state"),
                    state_dir.join("cache"),
                );
                builder.storage().permissions().dangerously_trust_everyone();
                let cfg = builder
                    .build()
                    .map_err(|e| NetError::TorUnavailable(e.to_string()))?;

                let base_client = TorClient::builder()
                    .config(cfg)
                    .bootstrap_behavior(BootstrapBehavior::Manual)
                    .create_unbootstrapped()
                    .map_err(|e| NetError::TorUnavailable(e.to_string()))?;

                let monitor_client = base_client.clone();
                let boot_start = Instant::now();
                let monitor_handle = tokio::spawn(async move {
                    let mut last_summary = String::new();
                    let mut ticks = 0u64;
                    let mut interval = tokio::time::interval(Duration::from_millis(1000));
                    loop {
                        interval.tick().await;
                        ticks += 1;
                        let st = monitor_client.bootstrap_status();
                        let pct = (st.as_frac() * 100.0).round() as u32;
                        let summary = st.to_string();
                        if let Some(blockage) = st.blocked() {
                            warn!(
                                "[tor] bootstrap blocked at {}% ({}) — if direct Tor guards are filtered on your network, pass --tor-socks socks5h://127.0.0.1:9050",
                                pct, blockage
                            );
                        } else if summary != last_summary || ticks.is_multiple_of(3) {
                            info!(
                                "[tor] bootstrap {}% — {} (elapsed={:.1}s)",
                                pct,
                                summary,
                                boot_start.elapsed().as_secs_f64()
                            );
                        }
                        last_summary = summary;
                    }
                });

                info!("[tor] starting Tor network directory consensus & guard handshake...");
                let boot_res =
                    tokio::time::timeout(Duration::from_secs(120), base_client.bootstrap()).await;
                monitor_handle.abort();

                match boot_res {
                    Ok(Ok(())) => {
                        info!(
                            "[tor] embedded Arti bootstrap 100% complete in {:.1}s",
                            boot_start.elapsed().as_secs_f64()
                        );
                    }
                    Ok(Err(e)) => {
                        return Err(NetError::TorUnavailable(format!(
                            "Arti bootstrap failed: {e}"
                        )));
                    }
                    Err(_) => {
                        return Err(NetError::TorUnavailable(
                            "Arti bootstrap timed out after 120s (pass --tor-socks socks5h://127.0.0.1:9050 if direct Tor is blocked)".to_string(),
                        ));
                    }
                }

                Ok(Self {
                    inner: Arc::new(TorHttpBackend::Arti {
                        base_client,
                        isolated_pools: Mutex::new(HashMap::new()),
                    }),
                })
            }
            TorMode::ExternalSocks5h { proxy_url } => {
                if proxy_url.scheme() != "socks5h" {
                    return Err(NetError::InvalidTorProxyScheme(
                        proxy_url.scheme().to_string(),
                    ));
                }
                info!(
                    "[tor] configured external SOCKS5h daemon at {}:{}",
                    proxy_url.host_str().unwrap_or("localhost"),
                    proxy_url.port().unwrap_or(9050)
                );
                Ok(Self {
                    inner: Arc::new(TorHttpBackend::Socks5h {
                        proxy_url,
                        isolated_clients: Mutex::new(HashMap::new()),
                    }),
                })
            }
        }
    }

    pub async fn get_bytes(
        &self,
        isolation: &StreamIsolationKey,
        url: &Url,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<(u16, Vec<u8>), NetError> {
        self.exchange(isolation, "GET", url, None, timeout, max_bytes)
            .await
    }

    pub async fn post_json_bytes(
        &self,
        isolation: &StreamIsolationKey,
        url: &Url,
        body: &[u8],
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<(u16, Vec<u8>), NetError> {
        self.exchange(
            isolation,
            "POST",
            url,
            Some(("application/json", body)),
            timeout,
            max_bytes,
        )
        .await
    }

    async fn exchange(
        &self,
        isolation: &StreamIsolationKey,
        method: &str,
        url: &Url,
        content_and_body: Option<(&str, &[u8])>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<(u16, Vec<u8>), NetError> {
        let redacted = redact_rpc_url(url.as_str());
        let stream_label = isolation.socks_username();
        let req_start = Instant::now();

        let outcome = match &*self.inner {
            TorHttpBackend::Offline => return Err(NetError::OfflineMode),
            TorHttpBackend::Arti {
                base_client,
                isolated_pools,
            } => {
                let mut pool = {
                    let mut guard = isolated_pools.lock().expect("arti pool mutex");
                    if let Some(existing) = guard.get(isolation) {
                        existing.clone()
                    } else {
                        info!(
                            "[tor] allocating isolated circuit group stream={}",
                            stream_label
                        );
                        let created = build_arti_pool(base_client.isolated_client());
                        guard.insert(isolation.clone(), created.clone());
                        created
                    }
                };

                let mut req_builder = http::Request::builder()
                    .method(method)
                    .uri(url.as_str())
                    .header("accept", "application/json, text/plain, */*")
                    .header(
                        "user-agent",
                        "Mozilla/5.0 (rv:128.0) Gecko/20100101 Firefox/128.0",
                    );

                let payload_bytes = if let Some((content_type, raw)) = content_and_body {
                    req_builder = req_builder.header("content-type", content_type);
                    Bytes::copy_from_slice(raw)
                } else {
                    Bytes::new()
                };

                let request = req_builder
                    .body(Full::new(payload_bytes))
                    .map_err(|e| NetError::HttpExchange(e.to_string()))?;

                let fut = async move {
                    let resp = Service::call(&mut pool, request)
                        .await
                        .map_err(|e| NetError::TorUnavailable(e.to_string()))?;
                    let status = resp.status().as_u16();
                    if (300..400).contains(&status) {
                        return Err(NetError::RedirectBlocked(status));
                    }
                    let limited = Limited::new(resp.into_body(), max_bytes);
                    let collected = limited
                        .collect()
                        .await
                        .map_err(|e| NetError::HttpExchange(e.to_string()))?
                        .to_bytes();
                    Ok((status, collected.to_vec()))
                };

                match tokio::time::timeout(timeout, fut).await {
                    Ok(res) => res,
                    Err(_) => Err(NetError::Timeout),
                }
            }
            TorHttpBackend::Socks5h {
                proxy_url,
                isolated_clients,
            } => {
                let client = {
                    let mut guard = isolated_clients.lock().expect("socks pool mutex");
                    if let Some(existing) = guard.get(isolation) {
                        existing.clone()
                    } else {
                        info!(
                            "[tor] allocating isolated SOCKS5h session stream={}",
                            stream_label
                        );
                        let created = build_isolated_socks_client(proxy_url, isolation)?;
                        guard.insert(isolation.clone(), created.clone());
                        created
                    }
                };

                let mut req = match method {
                    "GET" => client.get(url.as_str()),
                    "POST" => client.post(url.as_str()),
                    _ => {
                        return Err(NetError::HttpExchange(format!(
                            "unsupported method {method}"
                        )))
                    }
                };
                req = req
                    .timeout(timeout)
                    .header("accept", "application/json, text/plain, */*")
                    .header(
                        "user-agent",
                        "Mozilla/5.0 (rv:128.0) Gecko/20100101 Firefox/128.0",
                    );

                if let Some((content_type, raw)) = content_and_body {
                    req = req.header("content-type", content_type).body(raw.to_vec());
                }

                async {
                    let mut resp = req.send().await.map_err(|e| classify_reqwest_error(&e))?;
                    let status = resp.status().as_u16();
                    if (300..400).contains(&status) {
                        return Err(NetError::RedirectBlocked(status));
                    }

                    let mut buf = Vec::new();
                    while let Some(chunk) = resp
                        .chunk()
                        .await
                        .map_err(|e| NetError::HttpExchange(e.to_string()))?
                    {
                        if buf.len() + chunk.len() > max_bytes {
                            return Err(NetError::ResponseTooLarge(max_bytes));
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Ok((status, buf))
                }
                .await
            }
        };

        let elapsed_ms = req_start.elapsed().as_millis();
        match &outcome {
            Ok((status, body)) => {
                info!(
                    "[tor:http] {} {} (stream={}) -> HTTP {} ({} bytes, {}ms)",
                    method,
                    redacted,
                    stream_label,
                    status,
                    body.len(),
                    elapsed_ms
                );
            }
            Err(err) => {
                warn!(
                    "[tor:http] {} {} (stream={}) -> FAILED after {}ms: {}",
                    method, redacted, stream_label, elapsed_ms, err
                );
            }
        }
        outcome
    }
}

fn classify_reqwest_error(err: &reqwest::Error) -> NetError {
    if err.is_timeout() {
        NetError::Timeout
    } else if err.is_connect() {
        NetError::TorUnavailable("failed to connect via SOCKS5h Tor proxy".to_string())
    } else {
        NetError::HttpExchange("request failed over Tor proxy".to_string())
    }
}

fn build_isolated_socks_client(
    base_proxy: &Url,
    isolation: &StreamIsolationKey,
) -> Result<ReqwestClient, NetError> {
    let mut isolated_url = base_proxy.clone();
    isolated_url
        .set_username(&isolation.socks_username())
        .map_err(|_| NetError::InvalidTorProxyUrl)?;
    isolated_url
        .set_password(Some("tor"))
        .map_err(|_| NetError::InvalidTorProxyUrl)?;

    let proxy =
        reqwest::Proxy::all(isolated_url.as_str()).map_err(|_| NetError::InvalidTorProxyUrl)?;
    ReqwestClient::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| NetError::TorUnavailable(e.to_string()))
}

fn build_arti_pool(client: TorClient<PreferredRuntime>) -> ArtiHyperPool {
    let https = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(ArtiConnector(client));
    HyperClient::builder(TokioExecutor::new()).build(https)
}

#[derive(Clone)]
struct ArtiConnector(TorClient<PreferredRuntime>);

type ArtiConnectFut = Pin<Box<dyn Future<Output = Result<TokioIo<ArtiStream>, NetError>> + Send>>;

impl Service<http::Uri> for ArtiConnector {
    type Response = TokioIo<ArtiStream>;
    type Error = NetError;
    type Future = ArtiConnectFut;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let client = self.0.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| NetError::HttpExchange("URI missing host".to_string()))?
                .to_string();
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("http") => 80,
                _ => 443,
            });
            let connect_start = Instant::now();
            info!("[tor] building exit circuit to {}:{} ...", host, port);
            let stream = client
                .connect((host.as_str(), port))
                .await
                .map_err(|e| NetError::TorUnavailable(e.to_string()))?;
            info!(
                "[tor] circuit connected to {}:{} in {}ms",
                host,
                port,
                connect_start.elapsed().as_millis()
            );
            Ok(TokioIo::new(ArtiStream(stream)))
        })
    }
}

struct ArtiStream(DataStream);

impl Connection for ArtiStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl tokio::io::AsyncRead for ArtiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ArtiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
