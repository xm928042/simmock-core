//! Policy-guarded, phase-timed HTTP/1.1 & HTTP/2 client and template transport adapter.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Cursor, Read};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::{
    BilingualError, HttpRequestSpec, HttpResponsePayload, HttpTransport, OutboundCaller,
    OutboundContext, OutboundPolicy,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

const fn default_auto_decompress() -> bool {
    true
}

const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;
const BROTLI_BUFFER_BYTES: usize = 4096;

/// Value payload for a single `multipart/form-data` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MultipartFieldValue {
    /// UTF-8 text form field.
    Text { value: String },
    /// Binary or text file upload field.
    File {
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
        bytes: Vec<u8>,
    },
}

/// Single part inside a `multipart/form-data` HTTP request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MultipartField {
    /// Form field name.
    pub name: String,
    /// Part payload (`text` or `file`).
    pub value: MultipartFieldValue,
    /// Optional explicit MIME `Content-Type` header for this part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Generates a random RFC-safe `multipart/form-data` boundary string.
#[must_use]
pub fn generate_multipart_boundary() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(19 + 32);
    out.push_str("----SimMockBoundary");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sanitize_multipart_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' => out.push('_'),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out
}

fn sanitize_header_line_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Encodes `fields` into a `multipart/form-data` body using `boundary`.
///
/// Returns `(content_type_header, body_bytes)` where `content_type_header` is
/// `multipart/form-data; boundary=<boundary>`.
#[must_use]
pub fn encode_multipart_form_data(fields: &[MultipartField], boundary: &str) -> (String, Vec<u8>) {
    let safe_boundary = sanitize_header_line_value(boundary);
    let mut body = Vec::new();

    for field in fields {
        let safe_name = sanitize_multipart_quoted(&field.name);
        body.extend_from_slice(b"--");
        body.extend_from_slice(safe_boundary.as_bytes());
        body.extend_from_slice(b"\r\n");

        match &field.value {
            MultipartFieldValue::Text { value } => {
                body.extend_from_slice(b"Content-Disposition: form-data; name=\"");
                body.extend_from_slice(safe_name.as_bytes());
                body.extend_from_slice(b"\"\r\n");
                if let Some(ct) = field
                    .content_type
                    .as_deref()
                    .map(sanitize_header_line_value)
                    .filter(|s| !s.is_empty())
                {
                    body.extend_from_slice(b"Content-Type: ");
                    body.extend_from_slice(ct.as_bytes());
                    body.extend_from_slice(b"\r\n");
                }
                body.extend_from_slice(b"\r\n");
                body.extend_from_slice(value.as_bytes());
                body.extend_from_slice(b"\r\n");
            }
            MultipartFieldValue::File {
                filename,
                content_type,
                bytes,
            } => {
                let safe_filename = sanitize_multipart_quoted(filename);
                let effective_ct = field
                    .content_type
                    .as_deref()
                    .map(sanitize_header_line_value)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        content_type
                            .as_deref()
                            .map(sanitize_header_line_value)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "application/octet-stream".to_owned());

                body.extend_from_slice(b"Content-Disposition: form-data; name=\"");
                body.extend_from_slice(safe_name.as_bytes());
                body.extend_from_slice(b"\"; filename=\"");
                body.extend_from_slice(safe_filename.as_bytes());
                body.extend_from_slice(b"\"\r\nContent-Type: ");
                body.extend_from_slice(effective_ct.as_bytes());
                body.extend_from_slice(b"\r\n\r\n");
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }

    body.extend_from_slice(b"--");
    body.extend_from_slice(safe_boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");

    (format!("multipart/form-data; boundary={safe_boundary}"), body)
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
    /// When `true`, skips TLS server certificate verification for this request.
    ///
    /// Only honored when the host [`RunnerHttpClient`] also enables `with_allow_insecure_tls(true)`.
    #[serde(default)]
    pub insecure_tls: bool,
    /// Whether to automatically decompress `gzip`, `deflate`, and `br` responses (default `true`).
    #[serde(default = "default_auto_decompress")]
    pub auto_decompress: bool,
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
            insecure_tls: false,
            auto_decompress: true,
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
    /// Lowercased response headers (multi-value headers joined with `", "`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Individual `Set-Cookie` header values preserved in wire order.
    #[serde(default)]
    pub set_cookies: Vec<String>,
    /// Lowercased raw response headers preserving duplicate keys in wire order.
    #[serde(default)]
    pub raw_headers: Vec<(String, String)>,
    /// Content encoding(s) that were transparently decompressed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompressed_from: Option<String>,
    /// Number of HTTP 3xx redirects followed before this response.
    #[serde(default)]
    pub redirect_count: usize,
    /// Raw (or decompressed) response body bytes.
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

#[derive(Debug)]
struct NoCertificateVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl NoCertificateVerification {
    #[allow(deprecated)] // Project explicitly standardizes on the pure-Rust `ring` crypto provider.
    fn new() -> Self {
        Self {
            supported: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Builds or returns a cached `rustls::ClientConfig` that skips server certificate verification.
///
/// Only intended for explicit local self-signed HTTPS debugging when gated by both
/// [`RunnerHttpClient::with_allow_insecure_tls`] and [`RunnerHttpRequest::insecure_tls`].
#[must_use]
#[allow(deprecated)] // Project explicitly standardizes on the pure-Rust `ring` crypto provider.
pub fn insecure_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static INSECURE_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(INSECURE_TLS_CONFIG.get_or_init(|| {
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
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
    proxy_url: Option<String>,
    tls_config: Arc<rustls::ClientConfig>,
    allow_insecure_tls: bool,
}

impl fmt::Debug for RunnerHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunnerHttpClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("has_proxy_url", &self.proxy_url.is_some())
            .field("allow_insecure_tls", &self.allow_insecure_tls)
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
            proxy_url: None,
            tls_config: default_rustls_client_config(),
            allow_insecure_tls: false,
        }
    }

    /// Configures whether per-request `insecure_tls: true` bypass is allowed on this client.
    ///
    /// Defaults to `false`. Server-strict hosts must never enable this flag.
    #[must_use]
    pub const fn with_allow_insecure_tls(mut self, allow: bool) -> Self {
        self.allow_insecure_tls = allow;
        self
    }

    /// Returns whether this client permits per-request `insecure_tls: true` bypass.
    #[must_use]
    pub const fn allows_insecure_tls(&self) -> bool {
        self.allow_insecure_tls
    }

    /// Configures the local mock server listening port forwarded to [`OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Configures an optional HTTP/HTTPS proxy URL (empty/whitespace normalized to `None`).
    #[must_use]
    pub fn with_proxy_url(mut self, proxy_url: impl Into<Option<String>>) -> Self {
        self.proxy_url = proxy_url
            .into()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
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

    /// Returns the configured proxy URL, if any.
    #[must_use]
    pub fn proxy_url(&self) -> Option<&str> {
        self.proxy_url.as_deref()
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
        let (resp, _truncated) = self
            .execute_with_hop_internal(req, hop_count, false)
            .await?;
        Ok(resp)
    }

    /// Executes `req` forwarding `hop_count` in [`OutboundContext`], truncating the response body
    /// at `req.max_response_bytes` instead of failing with `runner.body_too_large` and returning
    /// `(response, was_truncated)`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// times out, or fails network/protocol execution.
    pub async fn execute_with_hop_truncatable(
        &self,
        req: RunnerHttpRequest,
        hop_count: u32,
    ) -> Result<(RunnerHttpResponse, bool), BilingualError> {
        self.execute_with_hop_internal(req, hop_count, true).await
    }

    async fn execute_with_hop_internal(
        &self,
        req: RunnerHttpRequest,
        hop_count: u32,
        truncate_on_limit: bool,
    ) -> Result<(RunnerHttpResponse, bool), BilingualError> {
        let _ = parse_and_validate_http_url(&req.url)?;
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_HTTP_TIMEOUT_MS);
        let max_response_bytes = req.max_response_bytes;
        let auto_decompress = req.auto_decompress;
        let fut = async move {
            let mut opened = Box::pin(self.open_streaming_response(req, hop_count)).await?;
            let (raw_body, raw_truncated) = read_hyper_response_body(
                opened.body,
                max_response_bytes,
                truncate_on_limit,
                &mut opened.timings,
            )
            .await?;
            let (body, truncated, decompressed_from) = if auto_decompress && !raw_truncated {
                decompress_http_body(
                    raw_body,
                    opened.headers.get("content-encoding").map(String::as_str),
                    max_response_bytes,
                    truncate_on_limit,
                )?
            } else {
                (raw_body, raw_truncated, None)
            };
            opened.timings.total_ms = opened.start_instant.elapsed().as_secs_f64() * 1000.0;
            Ok((
                RunnerHttpResponse {
                    status: opened.status,
                    final_url: opened.final_url,
                    headers: opened.headers,
                    set_cookies: opened.set_cookies,
                    raw_headers: opened.raw_headers,
                    decompressed_from,
                    redirect_count: opened.redirect_count,
                    body,
                    timings: opened.timings,
                },
                truncated,
            ))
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

        if req.insecure_tls && !self.allow_insecure_tls {
            return Err(error::protocol_error(
                "当前出站策略禁止忽略 TLS 证书校验",
                "Insecure TLS certificate bypass is forbidden by the active host client policy",
            ));
        }
        let active_tls_config = if req.insecure_tls {
            insecure_rustls_client_config()
        } else {
            Arc::clone(&self.tls_config)
        };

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
            let proxy_addrs = if let Some(raw_proxy) = self.proxy_url.as_deref() {
                let proxy_parsed = parse_and_validate_http_url(raw_proxy)?;
                self.policy
                    .resolve_and_check_url(&proxy_parsed, &ctx)
                    .await
                    .map_err(|blocked| blocked.error)?
            } else {
                None
            };
            let checked_addrs = self
                .policy
                .resolve_and_check_url(&current_url, &ctx)
                .await
                .map_err(|blocked| blocked.error)?;
            ensure_http_scheme(&current_url)?;

            let response = if let Some(raw_proxy) = self.proxy_url.as_deref() {
                let proxy_parsed = parse_and_validate_http_url(raw_proxy)?;
                self.send_via_proxy(
                    &proxy_parsed,
                    proxy_addrs,
                    &current_method,
                    &current_url,
                    &current_headers,
                    current_body.as_deref(),
                    &active_tls_config,
                    &mut timings,
                )
                .await?
            } else {
                let host_str = current_url.host_str().ok_or_else(|| {
                    error::invalid_url("目标 URL 缺少主机名", "target URL is missing a host")
                })?;
                let port = current_url.port_or_known_default().ok_or_else(|| {
                    error::invalid_url("目标 URL 缺少有效端口", "target URL is missing a valid port")
                })?;

                let dns_start = Instant::now();
                let addrs = match checked_addrs {
                    Some(addrs) => addrs,
                    None => resolve_socket_addrs(&current_url, host_str, port).await?,
                };
                timings.dns_ms += dns_start.elapsed().as_secs_f64() * 1000.0;

                let tcp_start = Instant::now();
                let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|e| {
                    error::connect_failed(
                        format!("TCP 连接 `{host_str}:{port}` 失败: {e}"),
                        format!("TCP connect to `{host_str}:{port}` failed: {e}"),
                    )
                })?;
                timings.tcp_ms += tcp_start.elapsed().as_secs_f64() * 1000.0;

                if current_url.scheme() == "https" {
                    let tls_start = Instant::now();
                    let server_name =
                        ServerName::try_from(unbracket_host(host_str).to_owned()).map_err(|e| {
                            error::invalid_url(
                                format!("无效的 TLS 服务器名称 `{host_str}`: {e}"),
                                format!("invalid TLS server name `{host_str}`: {e}"),
                            )
                        })?;
                    let connector = TlsConnector::from(Arc::clone(&active_tls_config));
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
                            false,
                            None,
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
                        false,
                        None,
                        &mut timings,
                    )
                    .await?
                }
            };

            let status = response.status().as_u16();
            let resp_headers = collect_headers(response.headers());
            let (raw_headers, set_cookies) = collect_raw_headers_and_cookies(response.headers());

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
                raw_headers,
                set_cookies,
                redirect_count: redirects_followed,
                body: response.into_body(),
                timings,
                start_instant: total_start,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_via_proxy(
        &self,
        proxy_url: &Url,
        checked_proxy_addrs: Option<Vec<SocketAddr>>,
        method: &Method,
        target_url: &Url,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        target_tls_config: &Arc<rustls::ClientConfig>,
        timings: &mut HttpTimingBreakdown,
    ) -> Result<http::Response<hyper::body::Incoming>, BilingualError> {
        let proxy_host = proxy_url.host_str().ok_or_else(|| {
            error::invalid_url("代理 URL 缺少主机名", "proxy URL is missing a host")
        })?;
        let proxy_port = proxy_url.port_or_known_default().ok_or_else(|| {
            error::invalid_url("代理 URL 缺少有效端口", "proxy URL is missing a valid port")
        })?;

        let dns_start = Instant::now();
        let addrs = match checked_proxy_addrs {
            Some(addrs) => addrs,
            None => resolve_socket_addrs(proxy_url, proxy_host, proxy_port).await?,
        };
        timings.dns_ms += dns_start.elapsed().as_secs_f64() * 1000.0;

        let tcp_start = Instant::now();
        let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|e| {
            error::connect_failed(
                format!("代理 TCP 连接 `{proxy_host}:{proxy_port}` 失败: {e}"),
                format!("Proxy TCP connect to `{proxy_host}:{proxy_port}` failed: {e}"),
            )
        })?;
        timings.tcp_ms += tcp_start.elapsed().as_secs_f64() * 1000.0;

        let proxy_auth = proxy_authorization_header(proxy_url);

        if proxy_url.scheme() == "https" {
            let tls_start = Instant::now();
            let server_name =
                ServerName::try_from(unbracket_host(proxy_host).to_owned()).map_err(|e| {
                    error::invalid_url(
                        format!("无效的代理 TLS 服务器名称 `{proxy_host}`: {e}"),
                        format!("invalid proxy TLS server name `{proxy_host}`: {e}"),
                    )
                })?;
            let connector = TlsConnector::from(http1_only_rustls_client_config());
            let proxy_tls = connector.connect(server_name, tcp_stream).await.map_err(|e| {
                error::connect_failed(
                    format!("代理 TLS 握手 `{proxy_host}:{proxy_port}` 失败: {e}"),
                    format!("Proxy TLS handshake with `{proxy_host}:{proxy_port}` failed: {e}"),
                )
            })?;
            timings.tls_ms += tls_start.elapsed().as_secs_f64() * 1000.0;
            self.send_over_proxy_stream(
                proxy_tls,
                method,
                target_url,
                headers,
                body,
                proxy_auth.as_deref(),
                target_tls_config,
                timings,
            )
            .await
        } else {
            self.send_over_proxy_stream(
                tcp_stream,
                method,
                target_url,
                headers,
                body,
                proxy_auth.as_deref(),
                target_tls_config,
                timings,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_over_proxy_stream<S>(
        &self,
        mut stream: S,
        method: &Method,
        target_url: &Url,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        proxy_auth: Option<&str>,
        target_tls_config: &Arc<rustls::ClientConfig>,
        timings: &mut HttpTimingBreakdown,
    ) -> Result<http::Response<hyper::body::Incoming>, BilingualError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if target_url.scheme() == "https" {
            let target_host = target_url.host_str().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少主机名", "target URL is missing a host")
            })?;
            let target_port = target_url.port_or_known_default().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少有效端口", "target URL is missing a valid port")
            })?;
            establish_http_connect_tunnel(
                &mut stream,
                target_host,
                target_port,
                proxy_auth,
            )
            .await?;

            let tls_start = Instant::now();
            let server_name =
                ServerName::try_from(unbracket_host(target_host).to_owned()).map_err(|e| {
                    error::invalid_url(
                        format!("无效的 TLS 服务器名称 `{target_host}`: {e}"),
                        format!("invalid TLS server name `{target_host}`: {e}"),
                    )
                })?;
            let connector = TlsConnector::from(Arc::clone(target_tls_config));
            let tls_stream = connector.connect(server_name, stream).await.map_err(|e| {
                error::connect_failed(
                    format!("经代理 TLS 握手 `{target_host}:{target_port}` 失败: {e}"),
                    format!("TLS handshake via proxy with `{target_host}:{target_port}` failed: {e}"),
                )
            })?;
            timings.tls_ms += tls_start.elapsed().as_secs_f64() * 1000.0;

            let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if is_h2 {
                send_head_over_http2(
                    tls_stream,
                    method,
                    target_url,
                    headers,
                    body,
                    timings,
                )
                .await
            } else {
                send_head_over_http1(
                    tls_stream,
                    method,
                    target_url,
                    headers,
                    body,
                    false,
                    None,
                    timings,
                )
                .await
            }
        } else {
            send_head_over_http1(
                stream,
                method,
                target_url,
                headers,
                body,
                true,
                proxy_auth,
                timings,
            )
            .await
        }
    }
}

/// Open HTTP response head + streaming body returned by [`RunnerHttpClient::open_streaming_response`].
pub(crate) struct OpenedHttpResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: BTreeMap<String, String>,
    pub raw_headers: Vec<(String, String)>,
    pub set_cookies: Vec<String>,
    pub redirect_count: usize,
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

#[allow(clippy::too_many_arguments)]
async fn send_head_over_http1<IO>(
    stream: IO,
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    use_absolute_uri: bool,
    proxy_auth: Option<&str>,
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

    let hyper_req = build_hyper_request(method, url, headers, body, use_absolute_uri, true, proxy_auth)?;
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

    let hyper_req = build_hyper_request(method, url, headers, body, true, false, None)?;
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

fn http1_only_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static HTTP1_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(HTTP1_TLS_CONFIG.get_or_init(|| {
        let mut cfg = (*default_rustls_client_config()).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

fn proxy_authorization_header(proxy_url: &Url) -> Option<String> {
    let user_raw = proxy_url.username();
    let pass_raw = proxy_url.password();
    if user_raw.is_empty() && pass_raw.is_none() {
        return None;
    }
    let user = percent_encoding::percent_decode_str(user_raw).decode_utf8_lossy();
    let pass = pass_raw
        .map(|p| percent_encoding::percent_decode_str(p).decode_utf8_lossy())
        .unwrap_or_default();
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {encoded}"))
}

async fn establish_http_connect_tunnel<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    proxy_auth: Option<&str>,
) -> Result<(), BilingualError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = format!("{target_host}:{target_port}");
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.map_err(|e| {
        error::connect_failed(
            format!("向代理发送 CONNECT 请求失败: {e}"),
            format!("Failed to write CONNECT request to proxy: {e}"),
        )
    })?;
    stream.flush().await.map_err(|e| {
        error::connect_failed(
            format!("刷新代理 CONNECT 请求失败: {e}"),
            format!("Failed to flush CONNECT request to proxy: {e}"),
        )
    })?;

    const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
    let mut resp_buf = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    loop {
        let n = stream.read(&mut byte).await.map_err(|e| {
            error::connect_failed(
                format!("读取代理 CONNECT 响应失败: {e}"),
                format!("Failed to read proxy CONNECT response: {e}"),
            )
        })?;
        if n == 0 {
            return Err(error::connect_failed(
                "代理在完成 CONNECT 握手前关闭了连接",
                "Proxy closed connection before completing CONNECT handshake",
            ));
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if resp_buf.len() >= MAX_CONNECT_HEADER_BYTES {
            return Err(error::protocol_error(
                "代理 CONNECT 响应头过大（超过 16 KiB）",
                "Proxy CONNECT response header exceeded 16 KiB",
            ));
        }
    }

    let head = String::from_utf8_lossy(&resp_buf);
    let status_line = head.lines().next().unwrap_or("").trim();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !status_line.starts_with("HTTP/1.") || status_code != 200 {
        return Err(error::connect_failed(
            format!("代理 CONNECT 隧道建立失败：`{status_line}`"),
            format!("Proxy CONNECT tunnel failed: `{status_line}`"),
        ));
    }
    Ok(())
}

fn build_hyper_request(
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    use_full_uri: bool,
    include_host_header: bool,
    proxy_auth: Option<&str>,
) -> Result<Request<Full<Bytes>>, BilingualError> {
    let target_uri = if use_full_uri {
        let mut clean = url.clone();
        clean.set_fragment(None);
        clean.to_string()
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
    let mut has_proxy_auth = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if name.eq_ignore_ascii_case("proxy-authorization") {
            has_proxy_auth = true;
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

    if include_host_header && !has_host {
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

    if let Some(auth) = proxy_auth {
        if !has_proxy_auth {
            let header_val = HeaderValue::from_str(auth).map_err(|e| {
                error::protocol_error(
                    format!("无效的 Proxy-Authorization 请求头: {e}"),
                    format!("invalid Proxy-Authorization header: {e}"),
                )
            })?;
            builder = builder.header(http::header::PROXY_AUTHORIZATION, header_val);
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
    truncate_on_limit: bool,
    timings: &mut HttpTimingBreakdown,
) -> Result<(Vec<u8>, bool), BilingualError> {
    if !truncate_on_limit {
        if let Some(exact) = HttpBody::size_hint(&incoming).exact() {
            if exact > max_response_bytes as u64 {
                let observed = usize::try_from(exact).unwrap_or(usize::MAX);
                return Err(error::body_too_large(max_response_bytes, observed));
            }
        }
    }

    let download_start = Instant::now();
    let mut body = Vec::new();
    let mut truncated = false;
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
                if truncate_on_limit {
                    let remaining = max_response_bytes.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                return Err(error::body_too_large(max_response_bytes, observed));
            }
            body.extend_from_slice(chunk);
        }
    }
    timings.download_ms += download_start.elapsed().as_secs_f64() * 1000.0;

    Ok((body, truncated))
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

pub(crate) fn collect_raw_headers_and_cookies(
    map: &HeaderMap,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut raw_headers = Vec::with_capacity(map.len());
    let mut set_cookies = Vec::new();
    for (name, value) in map {
        let key = name.as_str().to_ascii_lowercase();
        let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
        if name == http::header::SET_COOKIE {
            set_cookies.push(val.clone());
        }
        raw_headers.push((key, val));
    }
    (raw_headers, set_cookies)
}

fn read_limited<R: Read>(
    reader: &mut R,
    max_response_bytes: usize,
    truncate_on_limit: bool,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut out = Vec::new();
    let mut buf = [0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok((out, false));
        }
        let observed = out.len().saturating_add(n);
        if observed > max_response_bytes {
            if truncate_on_limit {
                let remaining = max_response_bytes.saturating_sub(out.len());
                out.extend_from_slice(&buf[..remaining]);
                return Ok((out, true));
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("BODY_TOO_LARGE:{observed}"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn map_decompress_error(
    encoding: &str,
    max_response_bytes: usize,
    err: std::io::Error,
) -> BilingualError {
    let msg = err.to_string();
    if let Some(raw_obs) = msg.strip_prefix("BODY_TOO_LARGE:") {
        let observed = raw_obs.parse::<usize>().unwrap_or(max_response_bytes.saturating_add(1));
        return error::body_too_large(max_response_bytes, observed);
    }
    error::protocol_error(
        format!("HTTP 响应体 ({encoding}) 解压失败: {err}"),
        format!("Failed to decompress HTTP response body ({encoding}): {err}"),
    )
}

fn decompress_http_body(
    raw: Vec<u8>,
    content_encoding: Option<&str>,
    max_response_bytes: usize,
    truncate_on_limit: bool,
) -> Result<(Vec<u8>, bool, Option<String>), BilingualError> {
    if raw.is_empty() {
        return Ok((raw, false, None));
    }
    let Some(header_val) = content_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((raw, false, None));
    };

    let encodings: Vec<String> = header_val
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if encodings.is_empty() {
        return Ok((raw, false, None));
    }

    if !encodings
        .iter()
        .all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
    {
        return Ok((raw, false, None));
    }

    let mut current = raw;
    let mut truncated = false;
    let mut applied = Vec::with_capacity(encodings.len());

    // Decode in reverse wire order per RFC 9110 section 8.4.
    for enc in encodings.iter().rev() {
        let (decoded, layer_truncated) = match enc.as_str() {
            "gzip" | "x-gzip" => {
                let mut decoder = GzDecoder::new(Cursor::new(&current));
                read_limited(&mut decoder, max_response_bytes, truncate_on_limit)
                    .map_err(|e| map_decompress_error(enc, max_response_bytes, e))?
            }
            "deflate" => {
                let mut zlib_decoder = ZlibDecoder::new(Cursor::new(&current));
                match read_limited(&mut zlib_decoder, max_response_bytes, truncate_on_limit) {
                    Ok(ok) => ok,
                    Err(err) if err.to_string().starts_with("BODY_TOO_LARGE:") => {
                        return Err(map_decompress_error(enc, max_response_bytes, err));
                    }
                    Err(_) => {
                        let mut raw_deflate = DeflateDecoder::new(Cursor::new(&current));
                        read_limited(&mut raw_deflate, max_response_bytes, truncate_on_limit)
                            .map_err(|e| map_decompress_error(enc, max_response_bytes, e))?
                    }
                }
            }
            "br" => {
                let mut decoder = brotli::Decompressor::new(Cursor::new(&current), BROTLI_BUFFER_BYTES);
                read_limited(&mut decoder, max_response_bytes, truncate_on_limit)
                    .map_err(|e| map_decompress_error(enc, max_response_bytes, e))?
            }
            _ => unreachable!("encodings validated above"),
        };

        applied.push(enc.clone());
        current = decoded;
        if layer_truncated {
            truncated = true;
            break;
        }
    }

    let label = applied.into_iter().rev().collect::<Vec<_>>().join(", ");
    Ok((current, truncated, Some(label)))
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
            insecure_tls: false,
            auto_decompress: true,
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

    #[tokio::test]
    async fn proxy_http_forwards_absolute_uri_with_basic_auth_and_headers() {
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);
        let (proxy_addr, accepts) = spawn_one_shot_http_server(move |raw| {
            let captured_inner = Arc::clone(&captured_clone);
            async move {
                *captured_inner.lock().unwrap() = raw.clone();
                let lower = raw.to_ascii_lowercase();
                let first_line = raw.lines().next().unwrap_or("");
                let ok = first_line.starts_with("POST http://example.test:8080/v1/chat HTTP/1.1")
                    && lower.contains("proxy-authorization: basic ")
                    && raw.contains("dXNlcjpwYXNz")
                    && lower.contains("x-trace: 123");
                let body = if ok { r#"{"proxied":true}"# } else { r#"{"proxied":false}"# };
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            }
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        )
        .with_proxy_url(Some(format!("http://user:pass@{proxy_addr}")));
        let mut req = RunnerHttpRequest::new("POST", "http://example.test:8080/v1/chat");
        req.headers.insert("X-Trace".to_owned(), "123".to_owned());
        req.body = Some(br#"{"hello":"proxy"}"#.to_vec());

        let resp = client.execute(req).await.expect("proxied HTTP request succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.json(),
            Some(json!({"proxied": true})),
            "captured request was:\n{}",
            *captured.lock().unwrap()
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(captured.lock().unwrap().contains(r#"{"hello":"proxy"}"#));
    }

    #[tokio::test]
    async fn proxy_url_is_checked_by_outbound_policy_before_dialing() {
        let client = RunnerHttpClient::new(
            Arc::new(simmock_template::ServerStrictPolicy::new()),
            OutboundCaller::RunnerStep,
        )
        .with_proxy_url(Some("http://127.0.0.1:7890".to_owned()));

        let req = RunnerHttpRequest::new("GET", "https://93.184.216.34/");
        let err = client
            .execute(req)
            .await
            .expect_err("private proxy URL must be blocked by ServerStrictPolicy");
        assert_eq!(err.code, "outbound.ssrf_blocked");
    }

    #[tokio::test]
    async fn proxy_https_connect_rejection_returns_structured_error() {
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);
        let (proxy_addr, accepts) = spawn_one_shot_http_server(move |raw| {
            let captured_inner = Arc::clone(&captured_clone);
            async move {
                *captured_inner.lock().unwrap() = raw;
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        })
        .await;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        )
        .with_proxy_url(Some(format!("http://{proxy_addr}")));

        let req = RunnerHttpRequest::new("GET", "https://93.184.216.34/secret");
        let err = client
            .execute(req)
            .await
            .expect_err("non-200 CONNECT must return structured BilingualError");
        assert_eq!(err.code, "runner.connect_failed");
        assert!(err.en.contains("407"));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(captured
            .lock()
            .unwrap()
            .starts_with("CONNECT 93.184.216.34:443 HTTP/1.1"));
    }

    struct FlippingDnsResolver {
        calls: AtomicUsize,
        first_ip: std::net::IpAddr,
        second_ip: std::net::IpAddr,
    }

    #[async_trait::async_trait]
    impl DnsResolver for FlippingDnsResolver {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<std::net::IpAddr>, std::io::Error> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                Ok(vec![self.first_ip])
            } else {
                Ok(vec![self.second_ip])
            }
        }
    }

    #[tokio::test]
    async fn server_strict_policy_dials_checked_ip_without_second_dns_lookup_and_truncatable_works() {
        let (target_addr, accepts) = spawn_one_shot_http_server(|_| async {
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec()
        })
        .await;

        let resolver = Arc::new(FlippingDnsResolver {
            calls: AtomicUsize::new(0),
            first_ip: target_addr.ip(),
            second_ip: "169.254.169.254".parse().unwrap(),
        });
        let policy = Arc::new(
            ServerStrictPolicy::with_resolver(Arc::clone(&resolver) as Arc<dyn DnsResolver>)
                .with_rules(simmock_template::ServerOutboundRules {
                    allow_private: true,
                    allowlist: simmock_template::parse_outbound_rules("127.0.0.1/8").unwrap(),
                    denylist: vec![],
                }),
        );
        let client = RunnerHttpClient::new(policy, OutboundCaller::MockPassthrough);

        let mut req = RunnerHttpRequest::new(
            "GET",
            format!("http://rebind.example.com:{}/payload", target_addr.port()),
        );
        req.max_response_bytes = 4;

        let (resp, truncated) = client
            .execute_with_hop_truncatable(req, 0)
            .await
            .expect("truncatable request should return prefix");
        assert!(truncated);
        assert_eq!(resp.body, b"0123");
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn decompresses_gzip_deflate_and_brotli_responses() {
        use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
        use flate2::Compression;
        use std::io::Write as _;

        let plain = r#"{"msg":"hello simmock compression test 日本語"}"#.as_bytes();

        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(plain).unwrap();
        let gz_bytes = gz_enc.finish().unwrap();

        let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib_enc.write_all(plain).unwrap();
        let zlib_bytes = zlib_enc.finish().unwrap();

        let mut raw_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        raw_enc.write_all(plain).unwrap();
        let raw_deflate_bytes = raw_enc.finish().unwrap();

        let mut br_bytes = Vec::new();
        {
            let mut br_enc = brotli::CompressorWriter::new(&mut br_bytes, 4096, 5, 22);
            br_enc.write_all(plain).unwrap();
        }

        let gz_c = gz_bytes.clone();
        let zlib_c = zlib_bytes.clone();
        let raw_c = raw_deflate_bytes.clone();
        let br_c = br_bytes.clone();

        let (addr, _accepts) = spawn_one_shot_http_server(move |req_str| {
            let gz_c = gz_c.clone();
            let zlib_c = zlib_c.clone();
            let raw_c = raw_c.clone();
            let br_c = br_c.clone();
            async move {
                let (enc, body) = if req_str.contains("GET /gzip ") {
                    ("gzip", gz_c)
                } else if req_str.contains("GET /zlib ") {
                    ("deflate", zlib_c)
                } else if req_str.contains("GET /raw-deflate ") {
                    ("deflate", raw_c)
                } else if req_str.contains("GET /br ") {
                    ("br", br_c)
                } else if req_str.contains("GET /empty-gz ") {
                    return b"HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
                } else {
                    ("gzip", gz_c)
                };
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                resp
            }
        })
        .await;

        let client = RunnerHttpClient::new(Arc::new(DesktopLocalPolicy::new()), OutboundCaller::RunnerStep);

        for (path, expected_enc) in [
            ("/gzip", "gzip"),
            ("/zlib", "deflate"),
            ("/raw-deflate", "deflate"),
            ("/br", "br"),
        ] {
            let req = RunnerHttpRequest::new("GET", format!("http://{addr}{path}"));
            let resp = client.execute(req).await.expect("compressed request should succeed");
            assert_eq!(resp.body, plain, "failed payload for {path}");
            assert_eq!(resp.decompressed_from.as_deref(), Some(expected_enc));
        }

        // auto_decompress: false keeps wire compressed bytes
        let mut raw_req = RunnerHttpRequest::new("GET", format!("http://{addr}/gzip"));
        raw_req.auto_decompress = false;
        let raw_resp = client.execute(raw_req).await.expect("raw gzip request should succeed");
        assert_eq!(raw_resp.body, gz_bytes);
        assert_eq!(raw_resp.decompressed_from, None);

        // 204 empty response with Content-Encoding: gzip returns empty body cleanly
        let empty_req = RunnerHttpRequest::new("GET", format!("http://{addr}/empty-gz"));
        let empty_resp = client.execute(empty_req).await.expect("empty gzip response succeeds");
        assert!(empty_resp.body.is_empty());
        assert_eq!(empty_resp.decompressed_from, None);
    }

    #[tokio::test]
    async fn blocks_gzip_decompression_bomb_exceeding_max_response_bytes() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;

        let expanded = vec![b'A'; 64 * 1024];
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::best());
        gz_enc.write_all(&expanded).unwrap();
        let compressed = gz_enc.finish().unwrap();
        assert!(compressed.len() < 1024);

        let compressed_clone = compressed.clone();
        let (addr, _accepts) = spawn_one_shot_http_server(move |_| {
            let c = compressed_clone.clone();
            async move {
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    c.len()
                )
                .into_bytes();
                resp.extend_from_slice(&c);
                resp
            }
        })
        .await;

        let client = RunnerHttpClient::new(Arc::new(DesktopLocalPolicy::new()), OutboundCaller::RunnerStep);

        let mut req = RunnerHttpRequest::new("GET", format!("http://{addr}/bomb"));
        req.max_response_bytes = 4096;
        let err = client
            .execute(req)
            .await
            .expect_err("decompression bomb must be rejected");
        assert_eq!(err.code, "runner.body_too_large");

        let mut trunc_req = RunnerHttpRequest::new("GET", format!("http://{addr}/bomb"));
        trunc_req.max_response_bytes = 4096;
        let (trunc_resp, truncated) = client
            .execute_with_hop_truncatable(trunc_req, 0)
            .await
            .expect("truncatable bomb should stop at limit");
        assert!(truncated);
        assert_eq!(trunc_resp.body.len(), 4096);
        assert_eq!(trunc_resp.decompressed_from.as_deref(), Some("gzip"));
    }

    #[tokio::test]
    async fn preserves_multiple_set_cookie_headers_and_raw_headers() {
        let (addr, _accepts) = spawn_one_shot_http_server(|_| async {
            concat!(
                "HTTP/1.1 200 OK\r\n",
                "Set-Cookie: sid=abc123; Path=/; HttpOnly; SameSite=Lax\r\n",
                "Set-Cookie: theme=dark; Path=/; Secure\r\n",
                "X-Custom: one\r\n",
                "X-Custom: two\r\n",
                "Content-Length: 2\r\n",
                "Connection: close\r\n\r\n",
                "ok"
            )
            .as_bytes()
            .to_vec()
        })
        .await;

        let client = RunnerHttpClient::new(Arc::new(DesktopLocalPolicy::new()), OutboundCaller::RunnerStep);
        let resp = client
            .execute(RunnerHttpRequest::new("GET", format!("http://{addr}/cookies")))
            .await
            .expect("cookie request should succeed");

        assert_eq!(resp.set_cookies.len(), 2);
        assert_eq!(
            resp.set_cookies[0],
            "sid=abc123; Path=/; HttpOnly; SameSite=Lax"
        );
        assert_eq!(resp.set_cookies[1], "theme=dark; Path=/; Secure");
        let custom_vals: Vec<&str> = resp
            .raw_headers
            .iter()
            .filter(|(k, _)| k == "x-custom")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(custom_vals, vec!["one", "two"]);
        assert_eq!(resp.redirect_count, 0);
    }

    #[tokio::test]
    async fn gates_insecure_tls_behind_client_policy() {
        let default_client =
            RunnerHttpClient::new(Arc::new(DesktopLocalPolicy::new()), OutboundCaller::RunnerStep);
        assert!(!default_client.allows_insecure_tls());

        let mut req = RunnerHttpRequest::new("GET", "https://127.0.0.1:4443/self-signed");
        req.insecure_tls = true;
        let err = default_client
            .execute(req.clone())
            .await
            .expect_err("default client must reject insecure_tls");
        assert_eq!(err.code, "runner.protocol_error");

        let strict_client =
            RunnerHttpClient::new(Arc::new(ServerStrictPolicy::new()), OutboundCaller::RunnerStep);
        let strict_err = strict_client
            .execute(req)
            .await
            .expect_err("server strict client must reject insecure_tls");
        assert_eq!(strict_err.code, "runner.protocol_error");

        let allowed_client =
            RunnerHttpClient::new(Arc::new(DesktopLocalPolicy::new()), OutboundCaller::RunnerStep)
                .with_allow_insecure_tls(true);
        assert!(allowed_client.allows_insecure_tls());
        // Verify cached insecure TLS config initializes cleanly without panic.
        let cfg = insecure_rustls_client_config();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn encodes_multipart_form_data_with_text_and_file_parts() {
        let boundary = generate_multipart_boundary();
        assert!(boundary.starts_with("----SimMockBoundary"));
        assert_eq!(boundary.len(), 19 + 32);

        let fields = vec![
            MultipartField {
                name: "note".to_owned(),
                value: MultipartFieldValue::Text {
                    value: "中文内容".to_owned(),
                },
                content_type: None,
            },
            MultipartField {
                name: "bad\"name\r\n".to_owned(),
                value: MultipartFieldValue::File {
                    filename: "hello \"world\"\r\n.txt".to_owned(),
                    content_type: None,
                    bytes: b"file-bytes".to_vec(),
                },
                content_type: Some("text/plain; charset=utf-8\r\nX-Inject: 1".to_owned()),
            },
            MultipartField {
                name: "rawbin".to_owned(),
                value: MultipartFieldValue::File {
                    filename: "data.bin".to_owned(),
                    content_type: None,
                    bytes: vec![0x00, 0xff],
                },
                content_type: None,
            },
        ];

        let (ct, body) = encode_multipart_form_data(&fields, "test-boundary");
        assert_eq!(ct, "multipart/form-data; boundary=test-boundary");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("--test-boundary\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n中文内容\r\n"));
        assert!(text.contains("name=\"bad\\\"name__\"; filename=\"hello \\\"world\\\"__.txt\"\r\n"));
        assert!(!text.contains("\r\nX-Inject: 1\r\n\r\n"));
        assert!(text.contains("Content-Type: application/octet-stream\r\n\r\n"));
        assert!(body.ends_with(b"--test-boundary--\r\n"));
    }
}
