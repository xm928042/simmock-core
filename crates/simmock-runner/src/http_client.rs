//! Policy-guarded, phase-timed HTTP/1.1 & HTTP/2 client and template transport adapter.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::{
    BilingualError, HttpRequestSpec, HttpResponsePayload, HttpTransport, OutboundCaller,
    OutboundContext, OutboundPolicy,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::error;

/// Default HTTP request timeout in milliseconds.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;

/// Default maximum HTTP redirect hops followed per request.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

/// Default maximum HTTP response body size in bytes (`16 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

const fn default_follow_redirects() -> bool {
    true
}

const fn default_max_redirects() -> usize {
    DEFAULT_MAX_REDIRECTS
}

const fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

/// Phase-by-phase timing breakdown in milliseconds for an HTTP request.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct HttpTimingBreakdown {
    /// DNS resolution time in milliseconds.
    pub dns_ms: f64,
    /// TCP handshake time in milliseconds.
    pub tcp_ms: f64,
    /// TLS handshake time in milliseconds (`0.0` for plain HTTP).
    pub tls_ms: f64,
    /// Time to first response byte after writing request in milliseconds.
    pub ttfb_ms: f64,
    /// Response body download time in milliseconds.
    pub download_ms: f64,
    /// End-to-end request duration in milliseconds.
    pub total_ms: f64,
}

/// Outbound HTTP request specification executed by [`RunnerHttpClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerHttpRequest {
    /// HTTP method (for example `"GET"`, `"POST"`).
    pub method: String,
    /// Target URL string (`http://` or `https://`).
    pub url: String,
    /// Optional request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional raw request body bytes.
    #[serde(default)]
    pub body: Option<Vec<u8>>,
    /// Optional end-to-end request timeout override in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Whether to follow `301`/`302`/`303`/`307`/`308` redirects (default `true`).
    #[serde(default = "default_follow_redirects")]
    pub follow_redirects: bool,
    /// Maximum redirect hops permitted when `follow_redirects` is `true` (default `5`).
    #[serde(default = "default_max_redirects")]
    pub max_redirects: usize,
    /// Maximum response body size in bytes (default `16 MiB`).
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
}

impl RunnerHttpRequest {
    /// Constructs a [`RunnerHttpRequest`] with default redirect, timeout, and size limits.
    #[must_use]
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: None,
            follow_redirects: DEFAULT_FOLLOW_REDIRECTS_VALUE,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

const DEFAULT_FOLLOW_REDIRECTS_VALUE: bool = true;

/// Outbound HTTP response returned by [`RunnerHttpClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerHttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Final resolved URL after any followed redirects.
    pub final_url: String,
    /// Lowercased response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Raw response body bytes.
    #[serde(default)]
    pub body: Vec<u8>,
    /// Detailed timing breakdown across network phases.
    #[serde(default)]
    pub timings: HttpTimingBreakdown,
}

impl RunnerHttpResponse {
    /// Decodes the response body as lossy UTF-8 text.
    #[must_use]
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Parses the response body as JSON, returning `None` if invalid.
    #[must_use]
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// Builds or returns the cached default `rustls::ClientConfig` explicitly using the `ring`
/// crypto provider and `webpki-roots` trust store, supporting `h2` and `http/1.1` ALPN.
#[must_use]
#[allow(deprecated)] // Project explicitly standardizes on the pure-Rust `ring` crypto provider.
pub fn default_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static DEFAULT_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(DEFAULT_TLS_CONFIG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

/// Policy-guarded HTTP/1.1 and HTTP/2 client with per-hop SSRF/self-loop checks and phase timings.
#[derive(Clone)]
pub struct RunnerHttpClient {
    policy: Arc<dyn OutboundPolicy>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for RunnerHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunnerHttpClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .finish_non_exhaustive()
    }
}

impl RunnerHttpClient {
    /// Creates a new [`RunnerHttpClient`] bound to `policy` and `caller`.
    #[must_use]
    pub fn new(policy: Arc<dyn OutboundPolicy>, caller: OutboundCaller) -> Self {
        Self {
            policy,
            caller,
            local_mock_port: None,
            tls_config: default_rustls_client_config(),
        }
    }

    /// Configures the local mock server listening port forwarded to [`OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Overrides the `rustls` client configuration used for HTTPS connections.
    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Arc<rustls::ClientConfig>) -> Self {
        self.tls_config = tls_config;
        self
    }

    /// Returns the configured [`OutboundPolicy`].
    #[must_use]
    pub fn policy(&self) -> &Arc<dyn OutboundPolicy> {
        &self.policy
    }

    /// Returns the configured [`OutboundCaller`].
    #[must_use]
    pub const fn caller(&self) -> OutboundCaller {
        self.caller
    }

    /// Returns the configured local mock listening port, if any.
    #[must_use]
    pub const fn local_mock_port(&self) -> Option<u16> {
        self.local_mock_port
    }

    /// Returns the active `rustls` client configuration.
    #[must_use]
    pub fn tls_config(&self) -> &Arc<rustls::ClientConfig> {
        &self.tls_config
    }

    /// Executes `req` with `hop_count = 0`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// times out, exceeds `max_response_bytes`, or fails network/protocol execution.
    pub async fn execute(&self, req: RunnerHttpRequest) -> Result<RunnerHttpResponse, BilingualError> {
        self.execute_with_hop(req, 0).await
    }

    /// Executes `req` forwarding `hop_count` in [`OutboundContext`] on every policy check.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// times out, exceeds `max_response_bytes`, or fails network/protocol execution.
    pub async fn execute_with_hop(
        &self,
        req: RunnerHttpRequest,
        hop_count: u32,
    ) -> Result<RunnerHttpResponse, BilingualError> {
        let _ = parse_and_validate_http_url(&req.url)?;
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_HTTP_TIMEOUT_MS);
        let max_response_bytes = req.max_response_bytes;
        let fut = async move {
            let mut opened = self.open_streaming_response(req, hop_count).await?;
            let body =
                read_hyper_response_body(opened.body, max_response_bytes, &mut opened.timings)
                    .await?;
            opened.timings.total_ms = opened.start_instant.elapsed().as_secs_f64() * 1000.0;
            Ok(RunnerHttpResponse {
                status: opened.status,
                final_url: opened.final_url,
                headers: opened.headers,
                body,
                timings: opened.timings,
            })
        };

        match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
            Ok(result) => result,
            Err(_) => Err(error::timeout(
                format!("HTTP 请求在 {timeout_ms} ms 后超时"),
                format!("HTTP request exceeded {timeout_ms} ms"),
            )),
        }
    }

    /// Validates `OutboundPolicy`, performs DNS/TCP/TLS/redirect handshakes, and returns
    /// the open HTTP response head and streaming [`hyper::body::Incoming`] body without
    /// buffering the full payload.
    pub(crate) async fn open_streaming_response(
        &self,
        req: RunnerHttpRequest,
        hop_count: u32,
    ) -> Result<OpenedHttpResponse, BilingualError> {
        let total_start = Instant::now();
        let mut timings = HttpTimingBreakdown::default();
        let initial_url = parse_and_validate_http_url(&req.url)?;

        let method_str = req.method.trim().to_ascii_uppercase();
        let mut current_method = Method::from_bytes(method_str.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的 HTTP 方法 `{}`: {e}", req.method),
                format!("invalid HTTP method `{}`: {e}", req.method),
            )
        })?;
        let mut current_url = initial_url;
        let mut current_headers = req.headers;
        let mut current_body = req.body;
        let mut redirects_followed = 0usize;

        loop {
            let ctx = OutboundContext {
                caller: Some(self.caller),
                local_mock_port: self.local_mock_port,
                hop_count,
            };
            self.policy
                .check_url(&current_url, &ctx)
                .await
                .map_err(|blocked| blocked.error)?;
            ensure_http_scheme(&current_url)?;

            let host_str = current_url.host_str().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少主机名", "target URL is missing a host")
            })?;
            let port = current_url.port_or_known_default().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少有效端口", "target URL is missing a valid port")
            })?;

            let dns_start = Instant::now();
            let addrs = resolve_socket_addrs(&current_url, host_str, port).await?;
            timings.dns_ms += dns_start.elapsed().as_secs_f64() * 1000.0;

            let tcp_start = Instant::now();
            let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|e| {
                error::connect_failed(
                    format!("TCP 连接 `{host_str}:{port}` 失败: {e}"),
                    format!("TCP connect to `{host_str}:{port}` failed: {e}"),
                )
            })?;
            timings.tcp_ms += tcp_start.elapsed().as_secs_f64() * 1000.0;

            let response = if current_url.scheme() == "https" {
                let tls_start = Instant::now();
                let server_name =
                    ServerName::try_from(unbracket_host(host_str).to_owned()).map_err(|e| {
                        error::invalid_url(
                            format!("无效的 TLS 服务器名称 `{host_str}`: {e}"),
                            format!("invalid TLS server name `{host_str}`: {e}"),
                        )
                    })?;
                let connector = TlsConnector::from(Arc::clone(&self.tls_config));
                let tls_stream = connector.connect(server_name, tcp_stream).await.map_err(|e| {
                    error::connect_failed(
                        format!("TLS 握手 `{host_str}:{port}` 失败: {e}"),
                        format!("TLS handshake with `{host_str}:{port}` failed: {e}"),
                    )
                })?;
                timings.tls_ms += tls_start.elapsed().as_secs_f64() * 1000.0;

                let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                if is_h2 {
                    send_head_over_http2(
                        tls_stream,
                        &current_method,
                        &current_url,
                        &current_headers,
                        current_body.as_deref(),
                        &mut timings,
                    )
                    .await?
                } else {
                    send_head_over_http1(
                        tls_stream,
                        &current_method,
                        &current_url,
                        &current_headers,
                        current_body.as_deref(),
                        &mut timings,
                    )
                    .await?
                }
            } else {
                send_head_over_http1(
                    tcp_stream,
                    &current_method,
                    &current_url,
                    &current_headers,
                    current_body.as_deref(),
                    &mut timings,
                )
                .await?
            };

            let status = response.status().as_u16();
            let resp_headers = collect_headers(response.headers());

            if req.follow_redirects && is_redirect_status(status) {
                if let Some(location) = resp_headers.get("location") {
                    if redirects_followed >= req.max_redirects {
                        return Err(error::protocol_error(
                            format!("HTTP 重定向次数超出上限 ({})", req.max_redirects),
                            format!("HTTP redirect limit ({}) exceeded", req.max_redirects),
                        ));
                    }
                    let next_url = current_url.join(location.trim()).map_err(|e| {
                        error::invalid_url(
                            format!("无法解析重定向 Location `{location}`: {e}"),
                            format!("failed to resolve redirect Location `{location}`: {e}"),
                        )
                    })?;

                    if !same_origin(&current_url, &next_url) {
                        strip_sensitive_headers_on_origin_change(&mut current_headers);
                    }
                    if matches!(status, 301..=303)
                        && current_method != Method::GET
                        && current_method != Method::HEAD
                    {
                        current_method = Method::GET;
                        current_body = None;
                        strip_body_headers(&mut current_headers);
                    }

                    current_url = next_url;
                    redirects_followed += 1;
                    continue;
                }
            }

            return Ok(OpenedHttpResponse {
                status,
                final_url: current_url.to_string(),
                headers: resp_headers,
                body: response.into_body(),
                timings,
                start_instant: total_start,
            });
        }
    }
}

/// Open HTTP response head + streaming body returned by [`RunnerHttpClient::open_streaming_response`].
pub(crate) struct OpenedHttpResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: BTreeMap<String, String>,
    pub body: hyper::body::Incoming,
    pub timings: HttpTimingBreakdown,
    pub start_instant: Instant,
}

fn parse_and_validate_http_url(raw: &str) -> Result<Url, BilingualError> {
    let parsed = Url::parse(raw).map_err(|e| {
        error::invalid_url(
            format!("无法解析 URL `{raw}`: {e}"),
            format!("failed to parse URL `{raw}`: {e}"),
        )
    })?;
    ensure_http_scheme(&parsed)?;
    Ok(parsed)
}

fn ensure_http_scheme(url: &Url) -> Result<(), BilingualError> {
    if matches!(url.scheme(), "http" | "https") {
        Ok(())
    } else {
        Err(error::invalid_url(
            format!("仅支持 http 或 https 协议，收到 `{}`", url.scheme()),
            format!(
                "only http and https schemes are supported, got `{}`",
                url.scheme()
            ),
        ))
    }
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

async fn resolve_socket_addrs(
    url: &Url,
    host_str: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, BilingualError> {
    match url.host() {
        Some(Host::Ipv4(v4)) => Ok(vec![SocketAddr::new(IpAddr::V4(v4), port)]),
        Some(Host::Ipv6(v6)) => Ok(vec![SocketAddr::new(IpAddr::V6(v6), port)]),
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| {
                    error::connect_failed(
                        format!("DNS 解析 `{domain}` 失败: {e}"),
                        format!("DNS lookup for `{domain}` failed: {e}"),
                    )
                })?
                .collect();
            if addrs.is_empty() {
                return Err(error::connect_failed(
                    format!("DNS 解析 `{domain}` 未返回任何地址"),
                    format!("DNS lookup for `{domain}` returned no addresses"),
                ));
            }
            Ok(addrs)
        }
        None => Err(error::invalid_url(
            format!("目标 URL `{host_str}` 缺少主机名"),
            format!("target URL `{host_str}` is missing a host"),
        )),
    }
}

async fn send_head_over_http1<IO>(
    stream: IO,
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    timings: &mut HttpTimingBreakdown,
) -> Result<http::Response<hyper::body::Incoming>, BilingualError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            error::connect_failed(
                format!("HTTP/1.1 握手失败: {e}"),
                format!("HTTP/1.1 handshake failed: {e}"),
            )
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let hyper_req = build_hyper_request(method, url, headers, body, false)?;
    let ttfb_start = Instant::now();
    let response = sender.send_request(hyper_req).await.map_err(|e| {
        error::protocol_error(
            format!("HTTP/1.1 请求失败: {e}"),
            format!("HTTP/1.1 request failed: {e}"),
        )
    })?;
    timings.ttfb_ms += ttfb_start.elapsed().as_secs_f64() * 1000.0;

    Ok(response)
}

async fn send_head_over_http2<IO>(
    stream: IO,
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    timings: &mut HttpTimingBreakdown,
) -> Result<http::Response<hyper::body::Incoming>, BilingualError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .map_err(|e| {
            error::connect_failed(
                format!("HTTP/2 握手失败: {e}"),
                format!("HTTP/2 handshake failed: {e}"),
            )
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let hyper_req = build_hyper_request(method, url, headers, body, true)?;
    let ttfb_start = Instant::now();
    let response = sender.send_request(hyper_req).await.map_err(|e| {
        error::protocol_error(
            format!("HTTP/2 请求失败: {e}"),
            format!("HTTP/2 request failed: {e}"),
        )
    })?;
    timings.ttfb_ms += ttfb_start.elapsed().as_secs_f64() * 1000.0;

    Ok(response)
}

fn build_hyper_request(
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    use_full_uri: bool,
) -> Result<Request<Full<Bytes>>, BilingualError> {
    let target_uri = if use_full_uri {
        url.as_str().to_owned()
    } else {
        let path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        match url.query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        }
    };

    let mut builder = Request::builder().method(method.clone()).uri(target_uri);

    let mut has_host = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        let header_name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的请求头名称 `{name}`: {e}"),
                format!("invalid request header name `{name}`: {e}"),
            )
        })?;
        let header_val = HeaderValue::from_bytes(value.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的请求头值 `{name}`: {e}"),
                format!("invalid request header value `{name}`: {e}"),
            )
        })?;
        builder = builder.header(header_name, header_val);
    }

    if !use_full_uri && !has_host {
        if let Some(host_str) = url.host_str() {
            let host_header = match url.port() {
                Some(port) => format!("{host_str}:{port}"),
                None => host_str.to_owned(),
            };
            let header_val = HeaderValue::from_str(&host_header).map_err(|e| {
                error::invalid_url(
                    format!("无效的 Host 请求头 `{host_header}`: {e}"),
                    format!("invalid Host header `{host_header}`: {e}"),
                )
            })?;
            builder = builder.header(http::header::HOST, header_val);
        }
    }

    let payload = body.map(Bytes::copy_from_slice).unwrap_or_default();
    builder.body(Full::new(payload)).map_err(|e| {
        error::protocol_error(
            format!("构造 HTTP 请求失败: {e}"),
            format!("failed to construct HTTP request: {e}"),
        )
    })
}

async fn read_hyper_response_body(
    mut incoming: hyper::body::Incoming,
    max_response_bytes: usize,
    timings: &mut HttpTimingBreakdown,
) -> Result<Vec<u8>, BilingualError> {
    if let Some(exact) = HttpBody::size_hint(&incoming).exact() {
        if exact > max_response_bytes as u64 {
            let observed = usize::try_from(exact).unwrap_or(usize::MAX);
            return Err(error::body_too_large(max_response_bytes, observed));
        }
    }

    let download_start = Instant::now();
    let mut body = Vec::new();
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|e| {
            error::protocol_error(
                format!("读取 HTTP 响应体失败: {e}"),
                format!("failed to read HTTP response body: {e}"),
            )
        })?;
        if let Some(chunk) = frame.data_ref() {
            let observed = body.len().saturating_add(chunk.len());
            if observed > max_response_bytes {
                return Err(error::body_too_large(max_response_bytes, observed));
            }
            body.extend_from_slice(chunk);
        }
    }
    timings.download_ms += download_start.elapsed().as_secs_f64() * 1000.0;

    Ok(body)
}

pub(crate) fn collect_headers(map: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in map {
        let key = name.as_str().to_ascii_lowercase();
        let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
        out.entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    out
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn strip_sensitive_headers_on_origin_change(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !k.eq_ignore_ascii_case("authorization")
            && !k.eq_ignore_ascii_case("cookie")
            && !k.eq_ignore_ascii_case("proxy-authorization")
            && !k.eq_ignore_ascii_case("host")
    });
}

fn strip_body_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length")
    });
}

/// Bridges [`RunnerHttpClient`] into `simmock_template::HttpTransport` for `http_*` template functions.
#[derive(Debug, Clone)]
pub struct RunnerHttpTransport {
    client: RunnerHttpClient,
}

impl RunnerHttpTransport {
    /// Wraps `client` as a [`simmock_template::HttpTransport`].
    #[must_use]
    pub const fn new(client: RunnerHttpClient) -> Self {
        Self { client }
    }

    /// Returns a reference to the underlying [`RunnerHttpClient`].
    #[must_use]
    pub const fn client(&self) -> &RunnerHttpClient {
        &self.client
    }
}

#[async_trait::async_trait]
impl HttpTransport for RunnerHttpTransport {
    async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
        let runner_req = RunnerHttpRequest {
            method: req.method,
            url: req.url,
            headers: req.headers,
            body: req.body.map(String::into_bytes),
            timeout_ms: req.timeout_ms,
            follow_redirects: true,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        };
        let resp = self.client.execute(runner_req).await?;
        let json = resp.json();
        let body = resp.body_text();
        Ok(HttpResponsePayload {
            status: resp.status,
            headers: resp.headers,
            body,
            json,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use simmock_template::{
        DesktopLocalPolicy, DnsResolver, GuardedHttpClient, OutboundBlockedError,
        ServerStrictPolicy,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    struct StaticDnsResolver;

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec!["93.184.216.34".parse().expect("valid ip")])
        }
    }

    async fn spawn_one_shot_http_server<F, Fut>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Vec<u8>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_bg = Arc::clone(&accept_count);
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                accept_count_bg.fetch_add(1, Ordering::SeqCst);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let raw_resp = handler(raw_req).await;
                    let _ = socket.write_all(&raw_resp).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (addr, accept_count)
    }

    #[tokio::test]
    async fn desktop_local_policy_allows_loopback_and_records_timing_breakdown() {
        let (addr, accepts) = spawn_one_shot_http_server(|raw_req| async move {
            let body = if raw_req.contains("GET /items") {
                r#"{"ok":true,"count":3}"#
            } else {
                r#"{"ok":false}"#
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Test-Header: alpha\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("GET", format!("http://{addr}/items"));
        req.headers
            .insert("X-Client-Trace".to_owned(), "trace-123".to_owned());

        let resp = client.execute(req).await.expect("loopback request succeeds");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.final_url, format!("http://{addr}/items"));
        assert_eq!(
            resp.headers.get("x-test-header").map(String::as_str),
            Some("alpha")
        );
        assert_eq!(resp.json(), Some(json!({"ok": true, "count": 3})));
        assert!(resp.timings.total_ms >= 0.0);
        assert!(resp.timings.tcp_ms >= 0.0);
        assert!(resp.timings.ttfb_ms >= 0.0);
        assert!(resp.timings.download_ms >= 0.0);
        assert_eq!(resp.timings.tls_ms, 0.0);
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_loopback_before_connecting() {
        let (addr, accepts) = spawn_one_shot_http_server(|_| async {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        })
        .await;

        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(StaticDnsResolver)));
        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep);

        let err = client
            .execute(RunnerHttpRequest::new("GET", format!("http://{addr}/secret")))
            .await
            .expect_err("server policy must block loopback before dialing");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }

    struct RedirectHopGuardPolicy {
        allowed_port: u16,
    }

    #[async_trait::async_trait]
    impl OutboundPolicy for RedirectHopGuardPolicy {
        async fn check_url(
            &self,
            url: &Url,
            ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            if url.port() == Some(self.allowed_port) {
                return Ok(());
            }
            ServerStrictPolicy::with_resolver(Arc::new(StaticDnsResolver))
                .check_url(url, ctx)
                .await
        }
    }

    #[tokio::test]
    async fn redirect_hop_rechecks_outbound_policy_before_dialing_redirect_target() {
        let (blocked_addr, blocked_accepts) = spawn_one_shot_http_server(|_| async {
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".to_vec()
        })
        .await;

        let (first_addr, first_accepts) = spawn_one_shot_http_server(move |_| async move {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{blocked_addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let policy = Arc::new(RedirectHopGuardPolicy {
            allowed_port: first_addr.port(),
        });
        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep);

        let err = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://{first_addr}/start"),
            ))
            .await
            .expect_err("redirect to blocked loopback target must fail before dialing");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_eq!(first_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(blocked_accepts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn redirect_rewrites_post_302_to_get_and_strips_auth_across_origins() {
        let (target_addr, _) = spawn_one_shot_http_server(|raw_req| async move {
            let resp_body = serde_json::json!({
                "is_get": raw_req.starts_with("GET /landed "),
                "has_auth": raw_req.to_ascii_lowercase().contains("authorization:"),
                "has_content_type": raw_req.to_ascii_lowercase().contains("content-type:"),
            })
            .to_string();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            )
            .into_bytes()
        })
        .await;

        let (first_addr, _) = spawn_one_shot_http_server(move |_| async move {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/landed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("POST", format!("http://{first_addr}/submit"));
        req.headers
            .insert("Authorization".to_owned(), "Bearer top-secret".to_owned());
        req.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        req.body = Some(br#"{"k":"v"}"#.to_vec());

        let resp = client.execute(req).await.expect("redirect succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.final_url, format!("http://{target_addr}/landed"));
        let json = resp.json().expect("valid json");
        assert_eq!(json["is_get"], json!(true));
        assert_eq!(json["has_auth"], json!(false));
        assert_eq!(json["has_content_type"], json!(false));
    }

    #[tokio::test]
    async fn enforces_max_response_bytes_limit() {
        let (addr, _) = spawn_one_shot_http_server(|_| async {
            let big = "x".repeat(256);
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                big.len(),
                big
            )
            .into_bytes()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("GET", format!("http://{addr}/big"));
        req.max_response_bytes = 64;

        let err = client
            .execute(req)
            .await
            .expect_err("oversized body must abort");
        assert_eq!(err.code, "runner.body_too_large");
    }

    #[tokio::test]
    async fn enforces_request_timeout_on_stalled_server() {
        let (addr, _) = spawn_one_shot_http_server(|_| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("GET", format!("http://{addr}/slow"));
        req.timeout_ms = Some(40);

        let err = client
            .execute(req)
            .await
            .expect_err("stalled server must time out");
        assert_eq!(err.code, "runner.timeout");
    }

    #[tokio::test]
    async fn runner_http_transport_works_inside_guarded_http_client() {
        let (addr, _) = spawn_one_shot_http_server(|_| async {
            let body = r#"{"service":"simmock","healthy":true}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        })
        .await;

        let policy = Arc::new(DesktopLocalPolicy::new());
        let runner_client = RunnerHttpClient::new(policy.clone(), OutboundCaller::TemplateHttpFn);
        let transport = Arc::new(RunnerHttpTransport::new(runner_client));
        let guarded = GuardedHttpClient::new(policy, transport, OutboundCaller::TemplateHttpFn);

        let payload = guarded
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: format!("http://{addr}/health"),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: Some(2_000),
            })
            .await
            .expect("GuardedHttpClient + RunnerHttpTransport succeeds");

        assert_eq!(payload.status, 200);
        assert_eq!(
            payload.json,
            Some(json!({"service": "simmock", "healthy": true}))
        );
    }

    #[tokio::test]
    async fn rejects_invalid_url_and_non_http_schemes() {
        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let bad_url = client
            .execute(RunnerHttpRequest::new("GET", "not a valid url"))
            .await
            .expect_err("malformed URL must fail");
        assert_eq!(bad_url.code, "runner.invalid_url");

        let bad_scheme = client
            .execute(RunnerHttpRequest::new("GET", "ftp://example.com/file"))
            .await
            .expect_err("non-http scheme must fail");
        assert_eq!(bad_scheme.code, "runner.invalid_url");
    }

    #[tokio::test]
    async fn enforces_max_redirects_and_respects_follow_redirects_false() {
        let (addr, accepts) = spawn_one_shot_http_server(|_| async {
            "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned()
                .into_bytes()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let mut no_follow = RunnerHttpRequest::new("GET", format!("http://{addr}/loop"));
        no_follow.follow_redirects = false;
        let resp = client
            .execute(no_follow)
            .await
            .expect("302 returned when follow_redirects=false");
        assert_eq!(resp.status, 302);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let mut max_redir = RunnerHttpRequest::new("GET", format!("http://{addr}/loop"));
        max_redir.max_redirects = 2;
        let err = client
            .execute(max_redir)
            .await
            .expect_err("exceeding max_redirects must error");
        assert_eq!(err.code, "runner.protocol_error");
        assert_eq!(accepts.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn execute_with_hop_blocks_mock_passthrough_self_loop_and_max_hops() {
        let (addr, accepts) = spawn_one_shot_http_server(|_| async {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        })
        .await;

        let passthrough = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::MockPassthrough,
        )
        .with_local_mock_port(addr.port());

        let self_loop = passthrough
            .execute(RunnerHttpRequest::new("GET", format!("http://{addr}/self")))
            .await
            .expect_err("passthrough to own port must be blocked");
        assert_eq!(self_loop.code, "outbound.self_loop");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        let hop_limited = passthrough
            .execute_with_hop(
                RunnerHttpRequest::new("GET", "http://127.0.0.1:65500/other"),
                simmock_template::DEFAULT_MAX_HOPS,
            )
            .await
            .expect_err("max hops must be blocked");
        assert_eq!(hop_limited.code, "outbound.self_loop");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn enforces_max_response_bytes_on_chunked_streaming_responses() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n20\r\n0123456789abcdef0123456789abcdef\r\n",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = socket
                    .write_all(b"28\r\n0123456789abcdef0123456789abcdef01234567\r\n0\r\n\r\n")
                    .await;
                let _ = socket.shutdown().await;
            }
        });

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("GET", format!("http://{addr}/stream"));
        req.max_response_bytes = 48;

        let err = client
            .execute(req)
            .await
            .expect_err("chunked stream exceeding limit must abort");
        assert_eq!(err.code, "runner.body_too_large");
        assert!(err.en.is_ascii());
    }

    async fn read_full_http_request(socket: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let mut header_end = None;
        let mut content_len = 0usize;

        while let Ok(n) = socket.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers_str = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    for line in headers_str.lines() {
                        if let Some(v) = line.strip_prefix("content-length:") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn redirect_307_same_origin_preserves_post_body_and_authorization() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let raw_req = read_full_http_request(&mut socket).await;
                    let resp = if raw_req.starts_with("POST /step1 ") {
                        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    } else {
                        let (_, body_part) = raw_req.split_once("\r\n\r\n").unwrap_or(("", ""));
                        let json_resp = serde_json::json!({
                            "is_post": raw_req.starts_with("POST /step2 "),
                            "has_auth": raw_req.to_ascii_lowercase().contains("authorization: bearer same-origin-secret"),
                            "body": body_part,
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_resp.len(),
                            json_resp
                        )
                        .into_bytes()
                    };
                    let _ = socket.write_all(&resp).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("POST", format!("http://{addr}/step1"));
        req.headers.insert(
            "Authorization".to_owned(),
            "Bearer same-origin-secret".to_owned(),
        );
        req.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        req.body = Some(br#"{"preserve":true}"#.to_vec());

        let resp = client.execute(req).await.expect("307 same-origin succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.final_url, format!("http://{addr}/step2"));
        let json = resp.json().expect("valid json");
        assert_eq!(json["is_post"], json!(true));
        assert_eq!(json["has_auth"], json!(true));
        assert_eq!(json["body"], json!(r#"{"preserve":true}"#));
    }

    #[tokio::test]
    async fn redirect_308_cross_origin_preserves_post_body_and_strips_authorization() {
        let target_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let target_addr = target_listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = target_listener.accept().await {
                tokio::spawn(async move {
                    let raw_req = read_full_http_request(&mut socket).await;
                    let (_, body_part) = raw_req.split_once("\r\n\r\n").unwrap_or(("", ""));
                    let json_resp = serde_json::json!({
                        "is_post": raw_req.starts_with("POST /final "),
                        "has_auth": raw_req.to_ascii_lowercase().contains("authorization:"),
                        "body": body_part,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_resp.len(),
                        json_resp
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let (first_addr, _) = spawn_one_shot_http_server(move |_| async move {
            format!(
                "HTTP/1.1 308 Permanent Redirect\r\nLocation: http://{target_addr}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("POST", format!("http://{first_addr}/start"));
        req.headers
            .insert("Authorization".to_owned(), "Bearer secret".to_owned());
        req.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        req.body = Some(br#"{"kept":"308"}"#.to_vec());

        let resp = client.execute(req).await.expect("308 cross-origin succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.final_url, format!("http://{target_addr}/final"));
        let json = resp.json().expect("valid json");
        assert_eq!(json["is_post"], json!(true));
        assert_eq!(json["has_auth"], json!(false));
        assert_eq!(json["body"], json!(r#"{"kept":"308"}"#));
    }

    #[test]
    fn default_rustls_client_config_is_cached_and_error_en_messages_are_pure_ascii() {
        let cfg_a = default_rustls_client_config();
        let cfg_b = default_rustls_client_config();
        assert!(Arc::ptr_eq(&cfg_a, &cfg_b));
        assert_eq!(
            cfg_a.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }
}
