//! High-QPS load-testing engine, keep-alive HTTP/1.1 VU pool, HDR histogram aggregation,
//! SLA evaluation, [`LocalLoadWorker`], and [`LoadController`].

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use hdrhistogram::serialization::{
    Deserializer, Serializer, V2DeflateSerializer as DeflateSerializer,
};
use hdrhistogram::Histogram;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Version};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{Map, Value};
use simmock_protocol::{
    ApiSpec, AssetKind, DatasetSharingMode, LatencySummaryMs, LoadPlanSpec, LoadProfileMode,
    LoadProfileSpec, LoadReportEnvelope, LoadReportSource, LoadReportSummary, LoadStageSpec,
    LoadTimeseriesPoint, ProtocolKind, ScenarioSpec, ScenarioStepKind, ScenarioStepSpec,
    SimMockProjectEnvelope, SlaOperator, SlaResultEntry, SlaRuleSpec, LOAD_REPORT_FORMAT,
};
use simmock_template::{
    BilingualError, OutboundCaller, OutboundContext, OutboundPolicy, TemplateEngine,
    VarExpandOptions,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::assertion::{evaluate_assertions, evaluate_extract_rules, StepResponseView};
use crate::dataset::{CsvDataset, DatasetPartition};
use crate::error;
use crate::http_client::{
    collect_headers, default_rustls_client_config, DEFAULT_HTTP_TIMEOUT_MS, DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES,
};
use crate::scenario::{
    detect_main_bank_ops, ScenarioExecutor, ScenarioRunConfig, StepExecutionOutcome,
};
use crate::secrets::SecretProvider;
use crate::sql_connector::{clamp_pool_max_connections, DEFAULT_BANK_POOL_CONNECTIONS};
use crate::worker::{FinalWorkerReport, LoadWorker, MetricsTick, ScenarioPhase, WorkSlice};

/// Minimum latency recorded in HDR histograms (`1 us`).
pub const HISTOGRAM_MIN_US: u64 = 1;

/// Maximum latency recorded in HDR histograms (`1 hour` in microseconds).
pub const HISTOGRAM_MAX_US: u64 = 3_600_000_000;

/// Significant value digits retained by latency histograms.
pub const HISTOGRAM_SIGFIGS: u8 = 3;

const VU_FLUSH_BATCH_REQUESTS: u64 = 256;
const VU_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
const MAX_STORED_SLICE_ERRORS: usize = 32;
const SLA_EQ_EPSILON: f64 = 1e-9;
const MAX_KEEP_ALIVE_POOL_ENTRIES: usize = 64;
const MAX_PENDING_STOPS: usize = 1024;

// ---------------------------------------------------------------------------
// 1. HDR Histogram Helpers
// ---------------------------------------------------------------------------

/// Creates a new microsecond-resolution HDR latency histogram with canonical bounds.
#[must_use]
pub fn new_latency_histogram() -> Histogram<u64> {
    Histogram::<u64>::new_with_bounds(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US, HISTOGRAM_SIGFIGS)
        .expect("static HDR histogram bounds are valid")
}

/// Records `latency_us` into `hist`, clamping to [`HISTOGRAM_MIN_US`]..=[`HISTOGRAM_MAX_US`].
pub fn record_latency_us(hist: &mut Histogram<u64>, latency_us: u64) {
    let clamped = latency_us.clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let _ = hist.record(clamped);
}

/// Serializes `hist` using compressed Deflate format and Base64 (`STANDARD`) encoding.
///
/// # Errors
///
/// Returns `runner.histogram_error` if serialization fails.
pub fn encode_hdr_histogram_b64(hist: &Histogram<u64>) -> Result<String, BilingualError> {
    let mut buf = Vec::new();
    DeflateSerializer::new()
        .serialize(hist, &mut buf)
        .map_err(|err| {
            let detail = err.to_string();
            error::histogram_error(
                format!("序列化延迟直方图失败：{detail}"),
                format!(
                    "failed to serialize latency histogram: {}",
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
    Ok(base64::engine::general_purpose::STANDARD.encode(buf))
}

/// Decodes a Base64-encoded compressed HDR histogram snapshot (empty string yields an empty histogram).
///
/// # Errors
///
/// Returns `runner.histogram_error` on invalid Base64 or corrupted histogram payload.
pub fn decode_hdr_histogram_b64(encoded: &str) -> Result<Histogram<u64>, BilingualError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(new_latency_histogram());
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|err| {
            let detail = err.to_string();
            error::histogram_error(
                format!("直方图 Base64 解码失败：{detail}"),
                format!(
                    "failed to base64-decode histogram snapshot: {}",
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
    let mut cursor = Cursor::new(raw);
    Deserializer::new().deserialize(&mut cursor).map_err(|err| {
        let detail = err.to_string();
        error::histogram_error(
            format!("直方图反序列化失败：{detail}"),
            format!(
                "failed to deserialize histogram snapshot: {}",
                error::sanitize_ascii(&detail)
            ),
        )
    })
}

/// Losslessly merges multiple Base64-encoded HDR histogram snapshots into a single histogram.
///
/// # Errors
///
/// Returns `runner.histogram_error` if any snapshot fails decoding or merging.
pub fn merge_hdr_histograms_b64(snapshots: &[&str]) -> Result<Histogram<u64>, BilingualError> {
    let mut merged = new_latency_histogram();
    merged.auto(true);
    for snap in snapshots {
        if snap.trim().is_empty() {
            continue;
        }
        let decoded = decode_hdr_histogram_b64(snap)?;
        merged.add(&decoded).map_err(|err| {
            let detail = err.to_string();
            error::histogram_error(
                format!("合并延迟直方图失败：{detail}"),
                format!(
                    "failed to merge latency histograms: {}",
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
    }
    Ok(merged)
}

/// Converts a microsecond HDR histogram into a millisecond [`LatencySummaryMs`].
#[must_use]
pub fn histogram_to_latency_summary(hist: &Histogram<u64>) -> LatencySummaryMs {
    if hist.is_empty() {
        return LatencySummaryMs {
            min: 0.0,
            avg: 0.0,
            p50: 0.0,
            p90: 0.0,
            p95: 0.0,
            p99: 0.0,
            p999: 0.0,
            max: 0.0,
        };
    }

    LatencySummaryMs {
        min: sanitize_finite(hist.min() as f64 / 1000.0),
        avg: sanitize_finite(hist.mean() / 1000.0),
        p50: sanitize_finite(hist.value_at_quantile(0.50) as f64 / 1000.0),
        p90: sanitize_finite(hist.value_at_quantile(0.90) as f64 / 1000.0),
        p95: sanitize_finite(hist.value_at_quantile(0.95) as f64 / 1000.0),
        p99: sanitize_finite(hist.value_at_quantile(0.99) as f64 / 1000.0),
        p999: sanitize_finite(hist.value_at_quantile(0.999) as f64 / 1000.0),
        max: sanitize_finite(hist.max() as f64 / 1000.0),
    }
}

pub(crate) fn sanitize_finite(val: f64) -> f64 {
    if val.is_finite() {
        val
    } else {
        0.0
    }
}

// ---------------------------------------------------------------------------
// 2. SLA Evaluation Engine
// ---------------------------------------------------------------------------

/// Point-in-time aggregate metrics evaluated against [`SlaRuleSpec`] thresholds.
#[derive(Debug, Clone, PartialEq)]
pub struct SlaMetricsSnapshot {
    /// Total requests executed.
    pub total_requests: u64,
    /// Total failed requests.
    pub failed_requests: u64,
    /// Ratio of failed requests (`0.0..=1.0`).
    pub error_rate: f64,
    /// Mean sustained requests per second.
    pub avg_rps: f64,
    /// Peak 1-second window requests per second.
    pub peak_rps: f64,
    /// Latency distribution summary in milliseconds.
    pub latency_ms: LatencySummaryMs,
}

fn resolve_sla_metric(metric: &str, snapshot: &SlaMetricsSnapshot) -> Option<f64> {
    match metric.trim().to_ascii_lowercase().as_str() {
        "p50_ms" => Some(snapshot.latency_ms.p50),
        "p90_ms" => Some(snapshot.latency_ms.p90),
        "p95_ms" => Some(snapshot.latency_ms.p95),
        "p99_ms" => Some(snapshot.latency_ms.p99),
        "p999_ms" | "p99_9_ms" => Some(snapshot.latency_ms.p999),
        "avg_latency_ms" => Some(snapshot.latency_ms.avg),
        "max_latency_ms" => Some(snapshot.latency_ms.max),
        "min_latency_ms" => Some(snapshot.latency_ms.min),
        "error_rate" => Some(snapshot.error_rate),
        "avg_rps" => Some(snapshot.avg_rps),
        "peak_rps" => Some(snapshot.peak_rps),
        "failed_requests" => Some(snapshot.failed_requests as f64),
        "total_requests" => Some(snapshot.total_requests as f64),
        _ => None,
    }
}

fn is_supported_sla_metric(metric: &str) -> bool {
    matches!(
        metric.trim().to_ascii_lowercase().as_str(),
        "p50_ms"
            | "p90_ms"
            | "p95_ms"
            | "p99_ms"
            | "p999_ms"
            | "p99_9_ms"
            | "avg_latency_ms"
            | "max_latency_ms"
            | "min_latency_ms"
            | "error_rate"
            | "avg_rps"
            | "peak_rps"
            | "failed_requests"
            | "total_requests"
    )
}

/// Validates SLA rule metric names and threshold finiteness.
///
/// # Errors
///
/// Returns `runner.load_config_invalid` on unknown metrics or `NaN`/`Inf` thresholds.
pub fn validate_sla_rules(rules: &[SlaRuleSpec]) -> Result<(), BilingualError> {
    for rule in rules {
        if !is_supported_sla_metric(&rule.metric) {
            return Err(error::load_config_invalid(
                format!("不支持的 SLA 指标 `{}`", rule.metric),
                format!(
                    "unsupported SLA metric `{}`",
                    error::sanitize_ascii(&rule.metric)
                ),
            ));
        }
        if !rule.threshold.is_finite() {
            return Err(error::load_config_invalid(
                format!("SLA 指标 `{}` 的阈值必须是有限数值", rule.metric),
                format!(
                    "SLA threshold for metric `{}` must be finite",
                    error::sanitize_ascii(&rule.metric)
                ),
            ));
        }
    }
    Ok(())
}

/// Evaluates all `rules` against `snapshot`.
///
/// # Errors
///
/// Returns `runner.load_config_invalid` if any rule has an unsupported metric or invalid threshold.
pub fn evaluate_sla_rules(
    rules: &[SlaRuleSpec],
    snapshot: &SlaMetricsSnapshot,
) -> Result<Vec<SlaResultEntry>, BilingualError> {
    validate_sla_rules(rules)?;
    let mut results = Vec::with_capacity(rules.len());
    for rule in rules {
        let actual = sanitize_finite(resolve_sla_metric(&rule.metric, snapshot).unwrap_or(0.0));
        let passed = match rule.operator {
            SlaOperator::Lt => actual < rule.threshold,
            SlaOperator::Lte => actual <= rule.threshold,
            SlaOperator::Gt => actual > rule.threshold,
            SlaOperator::Gte => actual >= rule.threshold,
            SlaOperator::Eq => (actual - rule.threshold).abs() <= SLA_EQ_EPSILON,
        };
        results.push(SlaResultEntry {
            metric: rule.metric.clone(),
            operator: rule.operator,
            threshold: rule.threshold,
            actual,
            passed,
        });
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// 3. Per-VU Keep-Alive HTTP/1.1 Fast Path
// ---------------------------------------------------------------------------

fn http1_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static HTTP1_TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(HTTP1_TLS.get_or_init(|| {
        let mut cfg = (*default_rustls_client_config()).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

/// Response returned by [`KeepAliveHttpClient::execute`].
#[derive(Debug, Clone)]
pub struct KeepAliveHttpResponse {
    /// Protocol-normalized view for extractors and assertions.
    pub view: StepResponseView,
    /// Approximate outbound bytes sent.
    pub bytes_sent: u64,
    /// Approximate inbound bytes received.
    pub bytes_received: u64,
    /// End-to-end request latency in microseconds.
    pub latency_us: u64,
}

/// Per-VU persistent HTTP/1.1 Keep-Alive client enforcing [`OutboundPolicy`] before every dial.
pub struct KeepAliveHttpClient {
    outbound_policy: Arc<dyn OutboundPolicy>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    max_response_bytes: usize,
    tls_config: Arc<rustls::ClientConfig>,
    connections: HashMap<(String, String, u16), SendRequest<Full<Bytes>>>,
}

impl fmt::Debug for KeepAliveHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeepAliveHttpClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("open_connections", &self.connections.len())
            .finish_non_exhaustive()
    }
}

impl KeepAliveHttpClient {
    /// Creates a new keep-alive HTTP/1.1 client for a single virtual user.
    #[must_use]
    pub fn new(
        outbound_policy: Arc<dyn OutboundPolicy>,
        caller: OutboundCaller,
        local_mock_port: Option<u16>,
    ) -> Self {
        Self {
            outbound_policy,
            caller,
            local_mock_port,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            tls_config: http1_rustls_client_config(),
            connections: HashMap::new(),
        }
    }

    /// Executes an HTTP/1.1 request reusing a persistent connection when available.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `OutboundPolicy` blocks the target, dialing fails, timeout
    /// expires, or response reading fails.
    pub async fn execute(
        &mut self,
        method: &str,
        url_str: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        timeout_ms: u64,
    ) -> Result<KeepAliveHttpResponse, BilingualError> {
        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        tokio::time::timeout(
            Duration::from_millis(effective_timeout_ms),
            self.execute_inner(method, url_str, headers, body, true),
        )
        .await
        .map_err(|_| {
            error::timeout(
                format!("HTTP 压测请求超时（{effective_timeout_ms} ms）"),
                format!("HTTP load request timed out after {effective_timeout_ms} ms"),
            )
        })?
    }

    /// Ultra-fast execution path that skips allocating `headers` and UTF-8 body decoding when no
    /// extractors or assertions inspect response headers or body text.
    async fn execute_fast_telemetry(
        &mut self,
        method: &str,
        url_str: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        timeout_ms: u64,
        collect_view_payload: bool,
    ) -> Result<KeepAliveHttpResponse, BilingualError> {
        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        tokio::time::timeout(
            Duration::from_millis(effective_timeout_ms),
            self.execute_inner(method, url_str, headers, body, collect_view_payload),
        )
        .await
        .map_err(|_| {
            error::timeout(
                format!("HTTP 压测请求超时（{effective_timeout_ms} ms）"),
                format!("HTTP load request timed out after {effective_timeout_ms} ms"),
            )
        })?
    }

    async fn execute_inner(
        &mut self,
        method: &str,
        url_str: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        collect_view_payload: bool,
    ) -> Result<KeepAliveHttpResponse, BilingualError> {
        let started = Instant::now();
        let parsed_url = Url::parse(url_str).map_err(|err| {
            let detail = err.to_string();
            error::invalid_url(
                format!("无法解析目标 URL `{url_str}`：{detail}"),
                format!(
                    "failed to parse URL `{}`: {}",
                    error::sanitize_ascii(url_str),
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;

        let method_upper = method.trim().to_ascii_uppercase();
        let mut current_method = Method::from_bytes(method_upper.as_bytes()).map_err(|err| {
            let detail = err.to_string();
            error::protocol_error(
                format!("无效的 HTTP 方法 `{method}`：{detail}"),
                format!(
                    "invalid HTTP method `{}`: {}",
                    error::sanitize_ascii(method),
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
        let mut current_url = parsed_url;
        let mut current_headers: Cow<'_, BTreeMap<String, String>> = Cow::Borrowed(headers);
        let mut current_body: Option<Cow<'_, [u8]>> = body.map(Cow::Borrowed);
        let mut redirects_followed: usize = 0;
        let mut total_bytes_sent: u64 = 0;
        let mut total_bytes_received: u64 = 0;

        loop {
            let cur_scheme = current_url.scheme();
            if !matches!(cur_scheme, "http" | "https") {
                return Err(error::invalid_url(
                    format!("Keep-Alive 压测仅支持 http/https，收到 `{cur_scheme}`"),
                    format!(
                        "keep-alive client only supports http/https schemes, got `{}`",
                        error::sanitize_ascii(cur_scheme)
                    ),
                ));
            }
            let cur_host = current_url.host_str().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少主机名", "target URL is missing a host")
            })?;
            let cur_port = current_url.port_or_known_default().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少有效端口", "target URL is missing a valid port")
            })?;

            // Re-check OutboundPolicy on every redirect hop BEFORE reusing or dialing a socket.
            if redirects_followed > 0 {
                let hop_ctx = OutboundContext {
                    caller: Some(self.caller),
                    local_mock_port: self.local_mock_port,
                    hop_count: redirects_followed as u32,
                };
                self.outbound_policy
                    .resolve_and_check_url(&current_url, &hop_ctx)
                    .await
                    .map_err(|blocked| blocked.error)?;
            }

            let conn_key = (
                cur_scheme.to_owned(),
                cur_host.to_ascii_lowercase(),
                cur_port,
            );
            let req_requests_close = request_headers_request_close(current_headers.as_ref());

            // Try reusing an existing connection at most once; if it was reset/closed by peer, reconnect cleanly.
            let mut attempt = 0u8;
            let (sender, response, hop_bytes_sent) = loop {
                let (mut sender, reused) = match self.connections.remove(&conn_key) {
                    Some(mut existing) if !existing.is_closed() => {
                        if existing.ready().await.is_ok() {
                            (existing, true)
                        } else {
                            let fresh = self
                                .dial_http1(&current_url, cur_host, cur_port, redirects_followed as u32)
                                .await?;
                            (fresh, false)
                        }
                    }
                    _ => {
                        let fresh = self
                            .dial_http1(&current_url, cur_host, cur_port, redirects_followed as u32)
                            .await?;
                        (fresh, false)
                    }
                };

                let (hyper_req, approx_sent) = build_keep_alive_request(
                    &current_method,
                    &current_url,
                    current_headers.as_ref(),
                    current_body.as_deref(),
                )?;

                match sender.send_request(hyper_req).await {
                    Ok(resp) => break (sender, resp, approx_sent),
                    Err(_err) if reused && attempt == 0 => {
                        attempt = 1;
                        continue;
                    }
                    Err(err) => {
                        let detail = err.to_string();
                        return Err(error::protocol_error(
                            format!("HTTP/1.1 Keep-Alive 请求发送失败：{detail}"),
                            format!(
                                "HTTP/1.1 keep-alive request failed: {}",
                                error::sanitize_ascii(&detail)
                            ),
                        ));
                    }
                }
            };
            total_bytes_sent = total_bytes_sent.saturating_add(hop_bytes_sent);

            let status = response.status().as_u16();
            let resp_version = response.version();
            let resp_requests_close =
                header_map_has_connection_token(response.headers(), "close");
            let resp_requests_keep_alive =
                header_map_has_connection_token(response.headers(), "keep-alive");
            let version_allows_reuse =
                resp_version != Version::HTTP_10 || resp_requests_keep_alive;

            let redirect_location = if is_redirect_status(status) {
                response
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            } else {
                None
            };

            let retain_body = redirect_location.is_none() && collect_view_payload;
            let resp_headers = if redirect_location.is_none() && collect_view_payload {
                collect_headers(response.headers())
            } else {
                BTreeMap::new()
            };

            let (body_bytes, hop_bytes_received) =
                read_bounded_body(response.into_body(), self.max_response_bytes, retain_body)
                    .await?;
            total_bytes_received = total_bytes_received.saturating_add(hop_bytes_received);

            let can_reuse =
                !req_requests_close && !resp_requests_close && version_allows_reuse && !sender.is_closed();
            if can_reuse {
                self.insert_pooled_connection(conn_key, sender);
            }

            if let Some(location) = redirect_location {
                if redirects_followed >= DEFAULT_MAX_REDIRECTS {
                    return Err(error::protocol_error(
                        format!("HTTP 重定向次数超出上限 ({DEFAULT_MAX_REDIRECTS})"),
                        format!("HTTP redirect limit ({DEFAULT_MAX_REDIRECTS}) exceeded"),
                    ));
                }
                let next_url = current_url.join(location.trim()).map_err(|err| {
                    let detail = err.to_string();
                    error::invalid_url(
                        format!("无法解析重定向 Location `{location}`：{detail}"),
                        format!(
                            "failed to resolve redirect Location `{}`: {}",
                            error::sanitize_ascii(&location),
                            error::sanitize_ascii(&detail)
                        ),
                    )
                })?;

                if !same_origin(&current_url, &next_url) {
                    strip_sensitive_headers_on_origin_change(current_headers.to_mut());
                }
                if matches!(status, 301..=303)
                    && current_method != Method::GET
                    && current_method != Method::HEAD
                {
                    current_method = Method::GET;
                    current_body = None;
                    strip_body_headers(current_headers.to_mut());
                }

                current_url = next_url;
                redirects_followed += 1;
                continue;
            }

            let latency_us = started
                .elapsed()
                .as_micros()
                .min(u128::from(u64::MAX)) as u64;

            let body_text = if collect_view_payload {
                String::from_utf8_lossy(&body_bytes).into_owned()
            } else {
                String::new()
            };

            return Ok(KeepAliveHttpResponse {
                view: StepResponseView {
                    status_code: Some(status),
                    grpc_status: None,
                    latency_ms: latency_us as f64 / 1000.0,
                    headers: resp_headers,
                    body_text,
                    body_json: None,
                },
                bytes_sent: total_bytes_sent,
                bytes_received: total_bytes_received,
                latency_us,
            });
        }
    }

    fn insert_pooled_connection(
        &mut self,
        conn_key: (String, String, u16),
        sender: SendRequest<Full<Bytes>>,
    ) {
        if !self.connections.contains_key(&conn_key)
            && self.connections.len() >= MAX_KEEP_ALIVE_POOL_ENTRIES
        {
            let evict_key = self
                .connections
                .iter()
                .find(|(_, s)| s.is_closed())
                .map(|(k, _)| k.clone())
                .or_else(|| self.connections.keys().next().cloned());
            if let Some(key) = evict_key {
                self.connections.remove(&key);
            }
        }
        self.connections.insert(conn_key, sender);
    }

    async fn dial_http1(
        &self,
        url: &Url,
        host_str: &str,
        port: u16,
        hop_count: u32,
    ) -> Result<SendRequest<Full<Bytes>>, BilingualError> {
        let ctx = OutboundContext {
            caller: Some(self.caller),
            local_mock_port: self.local_mock_port,
            hop_count,
        };
        let checked_addrs = self
            .outbound_policy
            .resolve_and_check_url(url, &ctx)
            .await
            .map_err(|blocked| blocked.error)?;

        let addrs = match checked_addrs {
            Some(addrs) => addrs,
            None => resolve_socket_addrs(url, host_str, port).await?,
        };
        let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|err| {
            let detail = err.to_string();
            error::connect_failed(
                format!("TCP 连接 `{host_str}:{port}` 失败：{detail}"),
                format!(
                    "TCP connect to `{}:{port}` failed: {}",
                    error::sanitize_ascii(host_str),
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
        let _ = tcp_stream.set_nodelay(true);

        if url.scheme() == "https" {
            let unbracketed = unbracket_host(host_str);
            let server_name = ServerName::try_from(unbracketed.to_owned()).map_err(|err| {
                let detail = err.to_string();
                error::invalid_url(
                    format!("无效的 TLS 服务器名称 `{host_str}`：{detail}"),
                    format!(
                        "invalid TLS server name `{}`: {}",
                        error::sanitize_ascii(host_str),
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = connector
                .connect(server_name, tcp_stream)
                .await
                .map_err(|err| {
                    let detail = err.to_string();
                    error::connect_failed(
                        format!("TLS 握手 `{host_str}:{port}` 失败：{detail}"),
                        format!(
                            "TLS handshake with `{}:{port}` failed: {}",
                            error::sanitize_ascii(host_str),
                            error::sanitize_ascii(&detail)
                        ),
                    )
                })?;
            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|err| {
                        let detail = err.to_string();
                        error::connect_failed(
                            format!("HTTPS/1.1 握手失败：{detail}"),
                            format!(
                                "HTTPS/1.1 handshake failed: {}",
                                error::sanitize_ascii(&detail)
                            ),
                        )
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.ready().await.map_err(|err| {
                let detail = err.to_string();
                error::connect_failed(
                    format!("HTTPS/1.1 连接未就绪：{detail}"),
                    format!(
                        "HTTPS/1.1 connection not ready: {}",
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
            Ok(sender)
        } else {
            let io = TokioIo::new(tcp_stream);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|err| {
                        let detail = err.to_string();
                        error::connect_failed(
                            format!("HTTP/1.1 握手失败：{detail}"),
                            format!(
                                "HTTP/1.1 handshake failed: {}",
                                error::sanitize_ascii(&detail)
                            ),
                        )
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.ready().await.map_err(|err| {
                let detail = err.to_string();
                error::connect_failed(
                    format!("HTTP/1.1 连接未就绪：{detail}"),
                    format!(
                        "HTTP/1.1 connection not ready: {}",
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
            Ok(sender)
        }
    }
}

fn header_map_has_connection_token(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn request_headers_request_close(headers: &BTreeMap<String, String>) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case("close"))
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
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
        !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("content-type")
            && !k.eq_ignore_ascii_case("transfer-encoding")
    });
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
                .map_err(|err| {
                    let detail = err.to_string();
                    error::connect_failed(
                        format!("DNS 解析 `{domain}` 失败：{detail}"),
                        format!(
                            "DNS lookup for `{}` failed: {}",
                            error::sanitize_ascii(domain),
                            error::sanitize_ascii(&detail)
                        ),
                    )
                })?
                .collect();
            if addrs.is_empty() {
                return Err(error::connect_failed(
                    format!("DNS 解析 `{domain}` 未返回任何地址"),
                    format!(
                        "DNS lookup for `{}` returned no addresses",
                        error::sanitize_ascii(domain)
                    ),
                ));
            }
            Ok(addrs)
        }
        None => Err(error::invalid_url(
            format!("目标 URL `{host_str}` 缺少主机名"),
            format!(
                "target URL `{}` is missing a host",
                error::sanitize_ascii(host_str)
            ),
        )),
    }
}

fn build_keep_alive_request(
    method: &Method,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<(Request<Full<Bytes>>, u64), BilingualError> {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let target_uri = match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };

    let mut approx_bytes = (method.as_str().len() + target_uri.len() + 12) as u64;
    let mut builder = Request::builder().method(method.clone()).uri(&target_uri);

    let mut has_host = false;
    let mut has_connection = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        let header_name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|err| {
            let detail = err.to_string();
            error::protocol_error(
                format!("无效的请求头名称 `{name}`：{detail}"),
                format!(
                    "invalid request header name `{}`: {}",
                    error::sanitize_ascii(name),
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
        let header_val = HeaderValue::from_bytes(value.as_bytes()).map_err(|err| {
            let detail = err.to_string();
            error::protocol_error(
                format!("无效的请求头值 `{name}`：{detail}"),
                format!(
                    "invalid request header value `{}`: {}",
                    error::sanitize_ascii(name),
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
        approx_bytes = approx_bytes.saturating_add((name.len() + value.len() + 4) as u64);
        builder = builder.header(header_name, header_val);
    }

    if !has_host {
        if let Some(host_str) = url.host_str() {
            let host_header = match url.port() {
                Some(port) => format!("{host_str}:{port}"),
                None => host_str.to_owned(),
            };
            let header_val = HeaderValue::from_str(&host_header).map_err(|err| {
                let detail = err.to_string();
                error::invalid_url(
                    format!("无效的 Host 请求头 `{host_header}`：{detail}"),
                    format!(
                        "invalid Host header `{}`: {}",
                        error::sanitize_ascii(&host_header),
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
            approx_bytes = approx_bytes.saturating_add((host_header.len() + 8) as u64);
            builder = builder.header(http::header::HOST, header_val);
        }
    }

    if !has_connection {
        builder = builder.header(http::header::CONNECTION, "keep-alive");
        approx_bytes = approx_bytes.saturating_add(24);
    }

    let payload = body.map(Bytes::copy_from_slice).unwrap_or_default();
    approx_bytes = approx_bytes.saturating_add(payload.len() as u64);

    let req = builder.body(Full::new(payload)).map_err(|err| {
        let detail = err.to_string();
        error::protocol_error(
            format!("构造 HTTP 请求失败：{detail}"),
            format!(
                "failed to build HTTP request: {}",
                error::sanitize_ascii(&detail)
            ),
        )
    })?;
    Ok((req, approx_bytes))
}

async fn read_bounded_body(
    mut incoming: hyper::body::Incoming,
    max_response_bytes: usize,
    retain_bytes: bool,
) -> Result<(Vec<u8>, u64), BilingualError> {
    if let Some(exact) = HttpBody::size_hint(&incoming).exact() {
        if exact > max_response_bytes as u64 {
            let observed = usize::try_from(exact).unwrap_or(usize::MAX);
            return Err(error::body_too_large(max_response_bytes, observed));
        }
    }

    let mut body = Vec::new();
    let mut total_bytes: usize = 0;
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|err| {
            let detail = err.to_string();
            error::protocol_error(
                format!("读取 HTTP 响应体失败：{detail}"),
                format!(
                    "failed to read HTTP response body: {}",
                    error::sanitize_ascii(&detail)
                ),
            )
        })?;
        if let Some(chunk) = frame.data_ref() {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > max_response_bytes {
                return Err(error::body_too_large(max_response_bytes, total_bytes));
            }
            if retain_bytes {
                body.extend_from_slice(chunk);
            }
        }
    }
    Ok((body, total_bytes as u64))
}

// ---------------------------------------------------------------------------
// 4. LocalLoadWorker & 4 Load Profiles
// ---------------------------------------------------------------------------

/// Configuration for [`LocalLoadWorker`].
#[derive(Clone)]
pub struct LocalLoadWorkerConfig {
    /// Project contract envelope containing plans, scenarios, APIs, environments, and bank specs.
    pub project: SimMockProjectEnvelope,
    /// Host-injected outbound network security policy.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// Host-injected runtime secret provider.
    pub secret_provider: Arc<dyn SecretProvider>,
    /// Optional local mock listening port for desktop loop prevention.
    pub local_mock_port: Option<u16>,
    /// In-memory `.proto` sources for gRPC scenarios.
    pub proto_sources: BTreeMap<String, String>,
    /// Inline CSV dataset payloads keyed by `asset_key` (or binding `name`).
    pub inline_csvs: BTreeMap<String, Vec<u8>>,
    /// Optional workspace root confining CSV asset file loading.
    pub asset_root: Option<PathBuf>,
    /// Optional workspace root confining SQLite database paths.
    pub sqlite_root: Option<PathBuf>,
    /// Initial variables (for example produced by `setup_steps`) visible to every VU.
    pub initial_vars: BTreeMap<String, Value>,
    /// Live SLA rules monitored every second for `abort_on_breach`.
    pub sla_rules: Vec<SlaRuleSpec>,
    /// Per-request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Maximum SQL pool connections per datasource (clamped `<= 32`).
    pub max_bank_connections: u32,
}

impl fmt::Debug for LocalLoadWorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalLoadWorkerConfig")
            .field("project_code", &self.project.project.code)
            .field("local_mock_port", &self.local_mock_port)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .field("max_bank_connections", &self.max_bank_connections)
            .finish_non_exhaustive()
    }
}

impl LocalLoadWorkerConfig {
    /// Creates a [`LocalLoadWorkerConfig`] with required project, outbound policy, and secret provider.
    #[must_use]
    pub fn new(
        project: SimMockProjectEnvelope,
        outbound_policy: Arc<dyn OutboundPolicy>,
        secret_provider: Arc<dyn SecretProvider>,
    ) -> Self {
        Self {
            project,
            outbound_policy,
            secret_provider,
            local_mock_port: None,
            proto_sources: BTreeMap::new(),
            inline_csvs: BTreeMap::new(),
            asset_root: None,
            sqlite_root: None,
            initial_vars: BTreeMap::new(),
            sla_rules: Vec::new(),
            request_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            max_bank_connections: DEFAULT_BANK_POOL_CONNECTIONS,
        }
    }

    /// Sets the local mock listening port.
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Sets inline `.proto` sources.
    #[must_use]
    pub fn with_proto_sources(mut self, proto_sources: BTreeMap<String, String>) -> Self {
        self.proto_sources = proto_sources;
        self
    }

    /// Sets inline CSV dataset byte buffers.
    #[must_use]
    pub fn with_inline_csvs(mut self, inline_csvs: BTreeMap<String, Vec<u8>>) -> Self {
        self.inline_csvs = inline_csvs;
        self
    }

    /// Sets the workspace asset root directory for CSV dataset resolution.
    #[must_use]
    pub fn with_asset_root(mut self, asset_root: impl Into<Option<PathBuf>>) -> Self {
        self.asset_root = asset_root.into();
        self
    }

    /// Sets the workspace SQLite root directory.
    #[must_use]
    pub fn with_sqlite_root(mut self, sqlite_root: impl Into<Option<PathBuf>>) -> Self {
        self.sqlite_root = sqlite_root.into();
        self
    }

    /// Sets initial variables seeded into each VU.
    #[must_use]
    pub fn with_initial_vars(mut self, initial_vars: BTreeMap<String, Value>) -> Self {
        self.initial_vars = initial_vars;
        self
    }

    /// Sets live SLA rules evaluated for `abort_on_breach`.
    #[must_use]
    pub fn with_sla_rules(mut self, sla_rules: Vec<SlaRuleSpec>) -> Self {
        self.sla_rules = sla_rules;
        self
    }

    /// Sets per-request timeout in milliseconds.
    #[must_use]
    pub const fn with_request_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.request_timeout_ms = if timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self
    }

    /// Sets max DB pool connections per datasource (clamped `1..=32`).
    #[must_use]
    pub const fn with_max_bank_connections(mut self, max_connections: u32) -> Self {
        self.max_bank_connections = clamp_pool_max_connections(max_connections);
        self
    }
}

#[derive(Default)]
struct SliceRegistry {
    active: HashMap<String, watch::Sender<bool>>,
    pending_stops: HashSet<String>,
}

/// In-process [`LoadWorker`] executing [`WorkSlice`] assignments with Keep-Alive VUs and HDR metrics.
pub struct LocalLoadWorker {
    config: LocalLoadWorkerConfig,
    slice_registry: Arc<Mutex<SliceRegistry>>,
    slice_error_breakdowns: Arc<Mutex<HashMap<String, BTreeMap<String, u64>>>>,
    slice_sla_aborted: Arc<Mutex<HashSet<String>>>,
}

impl fmt::Debug for LocalLoadWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalLoadWorker")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl LocalLoadWorker {
    /// Creates a new [`LocalLoadWorker`].
    #[must_use]
    pub fn new(config: LocalLoadWorkerConfig) -> Self {
        Self {
            config,
            slice_registry: Arc::new(Mutex::new(SliceRegistry::default())),
            slice_error_breakdowns: Arc::new(Mutex::new(HashMap::new())),
            slice_sla_aborted: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Retrieves and clears the error category breakdown captured for a completed `slice_id`.
    #[must_use]
    pub fn take_slice_error_breakdown(&self, slice_id: &str) -> BTreeMap<String, u64> {
        self.slice_error_breakdowns
            .lock()
            .ok()
            .and_then(|mut map| map.remove(slice_id))
            .unwrap_or_default()
    }

    /// Returns `true` and clears the marker if `slice_id` was aborted by a live SLA `abort_on_breach` trigger.
    #[must_use]
    pub fn take_slice_sla_aborted(&self, slice_id: &str) -> bool {
        self.slice_sla_aborted
            .lock()
            .ok()
            .is_some_and(|mut set| set.remove(slice_id))
    }
}

struct MergedHistState {
    total_hist: Histogram<u64>,
    window_hist: Histogram<u64>,
    error_breakdown: BTreeMap<String, u64>,
    sample_errors: Vec<BilingualError>,
}

const MERGED_SHARDS: usize = 16;

struct SliceMetrics {
    window_requests: AtomicU64,
    window_failed: AtomicU64,
    total_requests: AtomicU64,
    total_failed: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    merged_shards: [Mutex<MergedHistState>; MERGED_SHARDS],
}

impl SliceMetrics {
    fn new() -> Self {
        Self {
            window_requests: AtomicU64::new(0),
            window_failed: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_failed: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            merged_shards: std::array::from_fn(|_| {
                Mutex::new(MergedHistState {
                    total_hist: new_latency_histogram(),
                    window_hist: new_latency_histogram(),
                    error_breakdown: BTreeMap::new(),
                    sample_errors: Vec::new(),
                })
            }),
        }
    }
}

struct VuLocalMetrics {
    hist: Histogram<u64>,
    pending_requests: u64,
    pending_failed: u64,
    pending_bytes_sent: u64,
    pending_bytes_received: u64,
    pending_errors: BTreeMap<String, u64>,
    pending_bilingual: Vec<BilingualError>,
    last_flush: Instant,
}

impl VuLocalMetrics {
    fn new() -> Self {
        Self {
            hist: new_latency_histogram(),
            pending_requests: 0,
            pending_failed: 0,
            pending_bytes_sent: 0,
            pending_bytes_received: 0,
            pending_errors: BTreeMap::new(),
            pending_bilingual: Vec::new(),
            last_flush: Instant::now(),
        }
    }

    fn record_request(
        &mut self,
        latency_us: u64,
        bytes_sent: u64,
        bytes_received: u64,
        failure_category: Option<&str>,
        bilingual_err: Option<BilingualError>,
    ) {
        record_latency_us(&mut self.hist, latency_us);
        self.pending_requests += 1;
        self.pending_bytes_sent = self.pending_bytes_sent.saturating_add(bytes_sent);
        self.pending_bytes_received = self.pending_bytes_received.saturating_add(bytes_received);
        if let Some(cat) = failure_category {
            self.pending_failed += 1;
            *self.pending_errors.entry(cat.to_owned()).or_insert(0) += 1;
        }
        if let Some(err) = bilingual_err {
            if self.pending_bilingual.len() < 4 {
                self.pending_bilingual.push(err);
            }
        }
    }

    fn maybe_flush(&mut self, shared: &SliceMetrics, shard_idx: usize) {
        if self.pending_requests >= VU_FLUSH_BATCH_REQUESTS
            || (self.pending_requests > 0 && self.last_flush.elapsed() >= VU_FLUSH_INTERVAL)
        {
            self.flush(shared, shard_idx);
        }
    }

    fn flush(&mut self, shared: &SliceMetrics, shard_idx: usize) {
        if self.pending_requests == 0 && self.pending_bilingual.is_empty() {
            return;
        }

        shared
            .window_requests
            .fetch_add(self.pending_requests, Ordering::Relaxed);
        shared
            .window_failed
            .fetch_add(self.pending_failed, Ordering::Relaxed);
        shared
            .total_requests
            .fetch_add(self.pending_requests, Ordering::Relaxed);
        shared
            .total_failed
            .fetch_add(self.pending_failed, Ordering::Relaxed);
        shared
            .bytes_sent
            .fetch_add(self.pending_bytes_sent, Ordering::Relaxed);
        shared
            .bytes_received
            .fetch_add(self.pending_bytes_received, Ordering::Relaxed);

        if let Ok(mut guard) = shared.merged_shards[shard_idx % MERGED_SHARDS].lock() {
            if !self.hist.is_empty() {
                let _ = guard.total_hist.add(&self.hist);
                let _ = guard.window_hist.add(&self.hist);
            }
            for (cat, count) in std::mem::take(&mut self.pending_errors) {
                *guard.error_breakdown.entry(cat).or_insert(0) += count;
            }
            for err in self.pending_bilingual.drain(..) {
                if guard.sample_errors.len() < MAX_STORED_SLICE_ERRORS {
                    guard.sample_errors.push(err);
                }
            }
        }

        self.hist.reset();
        self.pending_requests = 0;
        self.pending_failed = 0;
        self.pending_bytes_sent = 0;
        self.pending_bytes_received = 0;
        self.last_flush = Instant::now();
    }
}

#[derive(Clone)]
enum CompiledMainStep {
    FastHttpStatic {
        method: String,
        url: String,
        headers: BTreeMap<String, String>,
        body: Option<Vec<u8>>,
        extract: Vec<simmock_protocol::ExtractRuleSpec>,
        assertions: Vec<simmock_protocol::AssertionSpec>,
        has_status_assertion: bool,
    },
    FastHttpTemplated {
        method: String,
        raw_path: String,
        base_path: String,
        global_headers: BTreeMap<String, String>,
        override_body: Option<String>,
        extract: Vec<simmock_protocol::ExtractRuleSpec>,
        assertions: Vec<simmock_protocol::AssertionSpec>,
        has_status_assertion: bool,
    },
    Fallback {
        step: ScenarioStepSpec,
        records_request: bool,
        has_status_assertion: bool,
    },
}

struct ActiveSliceGuard {
    slice_registry: Arc<Mutex<SliceRegistry>>,
    slice_id: String,
}

impl Drop for ActiveSliceGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.slice_registry.lock() {
            reg.active.remove(&self.slice_id);
        }
    }
}

#[async_trait::async_trait]
impl LoadWorker for LocalLoadWorker {
    async fn execute_slice(
        &self,
        slice: WorkSlice,
        on_tick: mpsc::Sender<MetricsTick>,
    ) -> Result<FinalWorkerReport, BilingualError> {
        // 1. Resolve plan, scenario, profile, and SLA rules.
        let plan = self
            .config
            .project
            .load_plans
            .iter()
            .find(|p| p.id == slice.plan_id)
            .ok_or_else(|| {
                error::load_config_invalid(
                    format!("未找到标识为 `{}` 的压测计划", slice.plan_id),
                    format!(
                        "load plan `{}` not found",
                        error::sanitize_ascii(&slice.plan_id)
                    ),
                )
            })?
            .clone();

        let scenario = self
            .config
            .project
            .scenarios
            .iter()
            .find(|s| s.id == slice.scenario_id)
            .ok_or_else(|| {
                error::load_config_invalid(
                    format!("未找到标识为 `{}` 的场景", slice.scenario_id),
                    format!(
                        "scenario `{}` not found",
                        error::sanitize_ascii(&slice.scenario_id)
                    ),
                )
            })?
            .clone();

        if scenario.main_steps.is_empty() {
            return Err(error::load_config_invalid(
                format!("场景 `{}` 的 main_steps 不能为空", scenario.id),
                format!(
                    "scenario `{}` main_steps must not be empty",
                    error::sanitize_ascii(&scenario.id)
                ),
            ));
        }

        let effective_sla_rules = if self.config.sla_rules.is_empty() {
            plan.sla_rules.clone()
        } else {
            self.config.sla_rules.clone()
        };
        validate_sla_rules(&effective_sla_rules)?;

        let profile_duration = validate_load_profile(&plan.profile)?;
        let duration_sec = if slice.duration_sec > 0 {
            slice.duration_sec
        } else {
            profile_duration
        };
        if duration_sec == 0 {
            return Err(error::load_config_invalid(
                "压测持续时间必须大于 0 秒",
                "load test duration_sec must be greater than 0",
            ));
        }

        let max_vus = if slice.max_vus > 0 {
            slice.max_vus
        } else {
            plan.profile.max_vus
        };
        if max_vus == 0 {
            return Err(error::load_config_invalid(
                "压测并发数 max_vus 必须大于 0",
                "load test max_vus must be greater than 0",
            ));
        }

        let worker_divisor = f64::from(slice.total_workers.max(1));
        let constant_rps = if plan.profile.mode == LoadProfileMode::ConstantRps {
            let rps = slice
                .target_rps
                .or_else(|| plan.profile.target_rps.map(|v| (v as f64) / worker_divisor))
                .unwrap_or(0.0);
            if !rps.is_finite() || rps <= 0.0 {
                return Err(error::load_config_invalid(
                    "ConstantRps 模式的 target_rps 必须是大于 0 的有限数值",
                    "ConstantRps target_rps must be a finite positive number",
                ));
            }
            Some(rps)
        } else {
            None
        };

        // 2. Load partitioned CSV datasets.
        let partition = DatasetPartition::new(slice.csv_offset, slice.csv_stride);
        let datasets = Arc::new(load_plan_datasets(
            &self.config.project,
            &plan,
            &self.config.inline_csvs,
            self.config.asset_root.as_deref(),
            partition,
        )?);

        // 3. Register cancellation channel (reject duplicate active slice, honor pre-registered stop_slice).
        let (cancel_tx, cancel_rx, pre_stopped) = {
            let mut reg = self.slice_registry.lock().map_err(|_| {
                error::load_aborted("内部切片注册锁异常", "internal slice registry lock poisoned")
            })?;
            if reg.active.contains_key(&slice.slice_id) {
                return Err(error::load_config_invalid(
                    format!("压测分片 `{}` 已在运行中，禁止重复启动", slice.slice_id),
                    format!(
                        "load slice `{}` is already active",
                        error::sanitize_ascii(&slice.slice_id)
                    ),
                ));
            }
            let pre_stopped = reg.pending_stops.remove(&slice.slice_id);
            let (tx, rx) = watch::channel(pre_stopped);
            reg.active.insert(slice.slice_id.clone(), tx.clone());
            (tx, rx, pre_stopped)
        };
        let _active_guard = ActiveSliceGuard {
            slice_registry: Arc::clone(&self.slice_registry),
            slice_id: slice.slice_id.clone(),
        };

        if pre_stopped {
            let empty_hist = new_latency_histogram();
            let hist_b64 = encode_hdr_histogram_b64(&empty_hist)?;
            if let Ok(mut map) = self.slice_error_breakdowns.lock() {
                if map.len() >= 64 {
                    map.clear();
                }
                map.insert(slice.slice_id.clone(), BTreeMap::new());
            }
            return Ok(FinalWorkerReport {
                slice_id: slice.slice_id,
                worker_index: slice.worker_index,
                duration_ms: 0,
                requests_total: 0,
                requests_failed: 0,
                error_rate: 0.0,
                p50_ms: 0.0,
                p90_ms: 0.0,
                p95_ms: 0.0,
                p99_ms: 0.0,
                p99_9_ms: 0.0,
                histogram_snapshot_b64: hist_b64,
                errors: vec![error::load_aborted(
                    "压测分片在启动前已被取消",
                    "load slice stopped before execution started",
                )],
            });
        }

        // 4. Build shared ScenarioExecutor (enforcing max_bank_connections <= 32) and initialize vars.
        let clamped_conns = clamp_pool_max_connections(self.config.max_bank_connections);
        let mut exec_cfg = ScenarioRunConfig::new(
            self.config.project.clone(),
            Arc::clone(&self.config.outbound_policy),
            Arc::clone(&self.config.secret_provider),
        )
        .with_caller(OutboundCaller::LoadWorker)
        .with_local_mock_port(self.config.local_mock_port)
        .with_proto_sources(self.config.proto_sources.clone())
        .with_max_bank_connections(clamped_conns)
        .with_default_timeout_ms(self.config.request_timeout_ms)
        .with_allow_persistent_writeback(false)
        .with_cancel_rx(cancel_rx.clone());
        if !slice.target_env_slug.trim().is_empty() {
            exec_cfg = exec_cfg.with_env_slug(slice.target_env_slug.clone());
        }
        if let Some(root) = &self.config.sqlite_root {
            exec_cfg = exec_cfg.with_sqlite_root(root.clone());
        }

        let executor = Arc::new(ScenarioExecutor::build(exec_cfg).await?);
        let (base_env_map, env_secret_keys) = executor.init_env().await?;
        let (mut base_vars, var_secret_keys) = executor.init_variables(&scenario).await?;
        for (k, v) in &self.config.initial_vars {
            base_vars.insert(k.clone(), v.clone());
        }
        let mut secret_keys = var_secret_keys;
        secret_keys.extend(env_secret_keys);
        let mut secret_values_vec = collect_secret_values(&base_vars, &secret_keys);
        secret_values_vec.extend(collect_secret_values(&base_env_map, &secret_keys));
        secret_values_vec.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secret_values_vec.dedup();
        let secret_values = Arc::new(secret_values_vec);
        let base_env = Arc::new(
            base_env_map
                .into_iter()
                .collect::<Map<String, Value>>(),
        );
        let base_vars = Arc::new(base_vars);

        // 5. Compile main_steps into FastHttp vs Fallback execution plans.
        let compiled_steps = Arc::new(compile_main_steps(
            &self.config.project,
            &scenario,
            &base_env,
            &base_vars,
            self.config.local_mock_port,
        ));
        let faker_locale = {
            let loc = self.config.project.project.faker_locale.trim();
            if loc.is_empty() {
                None
            } else {
                Some(loc.to_owned())
            }
        };

        // 6. Prepare scheduling primitives.
        let metrics = Arc::new(SliceMetrics::new());
        let slice_started = Instant::now();
        let deadline = slice_started + Duration::from_secs(duration_sec);
        let uses_rate_pacer = matches!(plan.profile.mode, LoadProfileMode::ConstantRps)
            || (matches!(
                plan.profile.mode,
                LoadProfileMode::Ramping | LoadProfileMode::Spike
            ) && plan.profile.stages.iter().any(|s| s.target_rps.is_some()));

        let initial_vu_limit = match plan.profile.mode {
            LoadProfileMode::FixedVu | LoadProfileMode::ConstantRps => max_vus,
            LoadProfileMode::Ramping => {
                if uses_rate_pacer {
                    max_vus
                } else {
                    let first_target = plan
                        .profile
                        .stages
                        .first()
                        .and_then(|s| s.target_vus)
                        .unwrap_or(max_vus)
                        .min(max_vus);
                    if first_target > 0 {
                        1.min(first_target)
                    } else {
                        0
                    }
                }
            }
            LoadProfileMode::Spike => plan
                .profile
                .stages
                .first()
                .and_then(|s| s.target_vus)
                .unwrap_or(max_vus)
                .min(max_vus),
        };

        let active_vu_limit = Arc::new(AtomicU32::new(initial_vu_limit));
        let (vu_limit_tx, vu_limit_rx) = watch::channel(initial_vu_limit);
        let initial_rate_limited = matches!(plan.profile.mode, LoadProfileMode::ConstantRps)
            || (matches!(
                plan.profile.mode,
                LoadProfileMode::Ramping | LoadProfileMode::Spike
            ) && plan
                .profile
                .stages
                .first()
                .is_some_and(|s| s.target_rps.is_some()));
        let rate_limited = Arc::new(AtomicBool::new(initial_rate_limited));
        let (rate_limited_tx, rate_limited_rx) = watch::channel(initial_rate_limited);
        let arrival_sem = if uses_rate_pacer {
            Some(Arc::new(Semaphore::new(0)))
        } else {
            None
        };

        let sla_aborted = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = watch::channel(false);
        let (exhausted_tx, exhausted_rx) = watch::channel(false);

        // 7. Spawn schedule / pacer task.
        let pacer_handle = spawn_profile_scheduler(
            plan.profile.mode,
            plan.profile.stages.clone(),
            constant_rps,
            worker_divisor,
            max_vus,
            duration_sec,
            slice_started,
            deadline,
            cancel_rx.clone(),
            done_rx.clone(),
            Arc::clone(&active_vu_limit),
            vu_limit_tx,
            Arc::clone(&rate_limited),
            rate_limited_tx,
            arrival_sem.clone(),
        );

        // 8. Spawn 1-second metrics reporter & live SLA breach monitor task.
        let reporter_handle = spawn_metrics_reporter(
            slice.slice_id.clone(),
            slice_started,
            Arc::clone(&metrics),
            Arc::clone(&active_vu_limit),
            effective_sla_rules.clone(),
            cancel_tx.clone(),
            cancel_rx.clone(),
            done_rx,
            Arc::clone(&sla_aborted),
            on_tick.clone(),
        );

        // 9. Spawn `max_vus` virtual user worker tasks.
        let mut vu_handles = Vec::with_capacity(max_vus as usize);
        for vu_idx in 0..max_vus {
            let vu_ctx = VuTaskContext {
                vu_idx,
                compiled_steps: Arc::clone(&compiled_steps),
                datasets: Arc::clone(&datasets),
                base_env: Arc::clone(&base_env),
                base_vars: Arc::clone(&base_vars),
                secret_values: Arc::clone(&secret_values),
                outbound_policy: Arc::clone(&self.config.outbound_policy),
                local_mock_port: self.config.local_mock_port,
                request_timeout_ms: self.config.request_timeout_ms,
                faker_locale: faker_locale.clone(),
                executor: Arc::clone(&executor),
                metrics: Arc::clone(&metrics),
                deadline,
                cancel_rx: cancel_rx.clone(),
                exhausted_tx: exhausted_tx.clone(),
                exhausted_rx: exhausted_rx.clone(),
                vu_limit_rx: vu_limit_rx.clone(),
                rate_limited: Arc::clone(&rate_limited),
                rate_limited_rx: rate_limited_rx.clone(),
                arrival_sem: arrival_sem.clone(),
            };
            vu_handles.push(tokio::spawn(run_vu_loop(vu_ctx)));
        }

        // Wait for all VUs to finish (either deadline, cancel_rx, or UniqueOnce exhaustion).
        for handle in vu_handles {
            let _ = handle.await;
        }

        // Wake and stop pacer & reporter immediately now that all VUs have flushed.
        let _ = done_tx.send(true);
        let _ = pacer_handle.await;
        let ticks_emitted = reporter_handle.await.unwrap_or(0);

        // Close any pooled DB/Redis connections opened by the worker's executor.
        executor.close().await;

        let duration_ms = slice_started
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let requests_total = metrics.total_requests.load(Ordering::Acquire);
        let requests_failed = metrics.total_failed.load(Ordering::Acquire);
        let bytes_sent = metrics.bytes_sent.load(Ordering::Acquire);
        let bytes_received = metrics.bytes_received.load(Ordering::Acquire);

        let (hist_b64, latency_summary, error_breakdown, mut errors) = {
            let mut total_hist = new_latency_histogram();
            let mut error_breakdown: BTreeMap<String, u64> = BTreeMap::new();
            let mut sample_errors: Vec<BilingualError> = Vec::new();
            for shard in &metrics.merged_shards {
                let guard = shard.lock().map_err(|_| {
                    error::histogram_error("聚合直方图锁异常", "merged histogram mutex poisoned")
                })?;
                if !guard.total_hist.is_empty() {
                    let _ = total_hist.add(&guard.total_hist);
                }
                for (cat, count) in &guard.error_breakdown {
                    *error_breakdown.entry(cat.clone()).or_insert(0) += count;
                }
                for err in &guard.sample_errors {
                    if sample_errors.len() < MAX_STORED_SLICE_ERRORS {
                        sample_errors.push(err.clone());
                    }
                }
            }
            let encoded = encode_hdr_histogram_b64(&total_hist)?;
            let summary = histogram_to_latency_summary(&total_hist);
            (encoded, summary, error_breakdown, sample_errors)
        };

        // Ensure short (<1s) or early-cancelled slices still emit at least one telemetry tick.
        if ticks_emitted == 0 {
            let dur_secs = (duration_ms.max(1) as f64) / 1000.0;
            let _ = on_tick.try_send(MetricsTick {
                slice_id: slice.slice_id.clone(),
                elapsed_ms: duration_ms,
                active_vus: active_vu_limit.load(Ordering::Relaxed),
                requests_total,
                requests_failed,
                rps: sanitize_finite(requests_total as f64 / dur_secs),
                p50_ms: latency_summary.p50,
                p90_ms: latency_summary.p90,
                p95_ms: latency_summary.p95,
                p99_ms: latency_summary.p99,
                bytes_sent,
                bytes_received,
            });
        }

        let was_sla_aborted = sla_aborted.load(Ordering::Acquire);
        if was_sla_aborted {
            if let Ok(mut set) = self.slice_sla_aborted.lock() {
                if set.len() >= 64 {
                    set.clear();
                }
                set.insert(slice.slice_id.clone());
            }
            errors.push(error::load_aborted(
                "实时 SLA 阈值触发 abort_on_breach，压测已中止",
                "real-time SLA abort_on_breach triggered; load slice aborted",
            ));
        } else if *cancel_rx.borrow() {
            errors.push(error::load_aborted(
                "压测分片已被主动停止",
                "load slice stopped by cancellation signal",
            ));
        }

        // Scrub any secrets from recorded sample errors.
        for err in &mut errors {
            *err = scrub_error_with_secrets(err.clone(), &secret_values);
        }

        if let Ok(mut map) = self.slice_error_breakdowns.lock() {
            if map.len() >= 64 {
                map.clear();
            }
            map.insert(slice.slice_id.clone(), error_breakdown);
        }

        let error_rate = if requests_total > 0 {
            sanitize_finite(requests_failed as f64 / requests_total as f64)
        } else {
            0.0
        };

        Ok(FinalWorkerReport {
            slice_id: slice.slice_id,
            worker_index: slice.worker_index,
            duration_ms,
            requests_total,
            requests_failed,
            error_rate,
            p50_ms: latency_summary.p50,
            p90_ms: latency_summary.p90,
            p95_ms: latency_summary.p95,
            p99_ms: latency_summary.p99,
            p99_9_ms: latency_summary.p999,
            histogram_snapshot_b64: hist_b64,
            errors,
        })
    }

    async fn stop_slice(&self, slice_id: &str) -> Result<(), BilingualError> {
        if let Ok(mut reg) = self.slice_registry.lock() {
            if let Some(cancel_tx) = reg.active.get(slice_id) {
                let _ = cancel_tx.send(true);
            } else {
                if reg.pending_stops.len() >= MAX_PENDING_STOPS {
                    reg.pending_stops.clear();
                }
                reg.pending_stops.insert(slice_id.to_owned());
            }
        }
        Ok(())
    }
}

struct VuTaskContext {
    vu_idx: u32,
    compiled_steps: Arc<Vec<CompiledMainStep>>,
    datasets: Arc<Vec<CsvDataset>>,
    base_env: Arc<Map<String, Value>>,
    base_vars: Arc<BTreeMap<String, Value>>,
    secret_values: Arc<Vec<String>>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    local_mock_port: Option<u16>,
    request_timeout_ms: u64,
    faker_locale: Option<String>,
    executor: Arc<ScenarioExecutor>,
    metrics: Arc<SliceMetrics>,
    deadline: Instant,
    cancel_rx: watch::Receiver<bool>,
    exhausted_tx: watch::Sender<bool>,
    exhausted_rx: watch::Receiver<bool>,
    vu_limit_rx: watch::Receiver<u32>,
    rate_limited: Arc<AtomicBool>,
    rate_limited_rx: watch::Receiver<bool>,
    arrival_sem: Option<Arc<Semaphore>>,
}

async fn run_vu_loop(mut ctx: VuTaskContext) {
    let mut http_client = KeepAliveHttpClient::new(
        Arc::clone(&ctx.outbound_policy),
        OutboundCaller::LoadWorker,
        ctx.local_mock_port,
    );
    let mut template_engine = TemplateEngine::new().with_locale(ctx.faker_locale.as_deref());
    let mut local_metrics = VuLocalMetrics::new();
    let mutates_vars = ctx.compiled_steps.iter().any(|s| match s {
        CompiledMainStep::FastHttpStatic { extract, .. }
        | CompiledMainStep::FastHttpTemplated { extract, .. } => !extract.is_empty(),
        CompiledMainStep::Fallback { .. } => true,
    });
    let needs_vu_vars = mutates_vars
        || ctx
            .compiled_steps
            .iter()
            .any(|s| !matches!(s, CompiledMainStep::FastHttpStatic { .. }));
    let mut vu_vars = if needs_vu_vars {
        (*ctx.base_vars).clone()
    } else {
        BTreeMap::new()
    };
    let mut extra_namespaces: BTreeMap<String, Value> = BTreeMap::new();
    extra_namespaces.insert("env".to_owned(), Value::Object((*ctx.base_env).clone()));

    loop {
        if *ctx.cancel_rx.borrow() || *ctx.exhausted_rx.borrow() || Instant::now() >= ctx.deadline {
            break;
        }

        // Wait while VU index is above the active VU limit (Ramping / Spike VU scheduling).
        if !wait_until_vu_active(
            ctx.vu_idx,
            &mut ctx.vu_limit_rx,
            &mut ctx.cancel_rx,
            &mut ctx.exhausted_rx,
            ctx.deadline,
        )
        .await
        {
            break;
        }

        // Open-loop arrival pacing (ConstantRps / rate-driven Ramping & Spike).
        // Bypass semaphore cleanly when current stage has `target_rps: None` (unthrottled VU stage).
        if let Some(sem) = &ctx.arrival_sem {
            if ctx.rate_limited.load(Ordering::Acquire)
                && !acquire_arrival_permit(
                    sem,
                    &mut ctx.cancel_rx,
                    &mut ctx.exhausted_rx,
                    &mut ctx.rate_limited_rx,
                    ctx.deadline,
                )
                .await
            {
                break;
            }
        }

        if *ctx.cancel_rx.borrow() || *ctx.exhausted_rx.borrow() || Instant::now() >= ctx.deadline {
            break;
        }

        // Sample next row from every bound CSV dataset.
        if !ctx.datasets.is_empty() {
            extra_namespaces.clear();
            extra_namespaces.insert("env".to_owned(), Value::Object((*ctx.base_env).clone()));
            let mut exhausted = false;
            for ds in ctx.datasets.iter() {
                if let Some(row_val) = ds.next_row_value() {
                    extra_namespaces.insert(ds.name().to_owned(), row_val);
                } else if ds.sharing_mode() == DatasetSharingMode::UniqueOnce
                    || ds.partition_row_count() == 0
                {
                    exhausted = true;
                    break;
                }
            }
            if exhausted {
                let _ = ctx.exhausted_tx.send(true);
                break;
            }
        }

        // Reset VU-local variables from base_vars between iterations only when steps may mutate them.
        if mutates_vars {
            vu_vars = (*ctx.base_vars).clone();
        }

        for step in ctx.compiled_steps.iter() {
            if *ctx.cancel_rx.borrow() || Instant::now() >= ctx.deadline {
                break;
            }

            match step {
                CompiledMainStep::FastHttpStatic {
                    method,
                    url,
                    headers,
                    body,
                    extract,
                    assertions,
                    has_status_assertion,
                } => {
                    let needs_payload = !extract.is_empty() || !assertions.is_empty();
                    let req_started = Instant::now();
                    let req_fut = http_client.execute_fast_telemetry(
                        method,
                        url,
                        headers,
                        body.as_deref(),
                        ctx.request_timeout_ms,
                        needs_payload,
                    );
                    let res = race_cancel_or_deadline(req_fut, &mut ctx.cancel_rx, ctx.deadline).await;
                    let Some(http_res) = res else {
                        break;
                    };
                    let elapsed_us = req_started
                        .elapsed()
                        .as_micros()
                        .min(u128::from(u64::MAX)) as u64;
                    if !handle_fast_http_result(
                        http_res,
                        elapsed_us,
                        extract,
                        assertions,
                        *has_status_assertion,
                        &mut vu_vars,
                        &extra_namespaces,
                        &mut template_engine,
                        &ctx.secret_values,
                        &mut local_metrics,
                    ) {
                        break;
                    }
                }
                CompiledMainStep::FastHttpTemplated {
                    method,
                    raw_path,
                    base_path,
                    global_headers,
                    override_body,
                    extract,
                    assertions,
                    has_status_assertion,
                } => {
                    let step_started = Instant::now();
                    let rendered_url_and_payload = if fast_http_needs_template(
                        raw_path,
                        global_headers,
                        override_body.as_deref(),
                    ) {
                        let tmpl_ctx = build_template_context(&vu_vars, &extra_namespaces);
                        render_fast_http_request(
                            raw_path,
                            base_path,
                            global_headers,
                            override_body.as_deref(),
                            Some(ctx.base_env.as_ref()),
                            &vu_vars,
                            ctx.local_mock_port,
                            &tmpl_ctx,
                            &mut template_engine,
                        )
                    } else {
                        render_fast_http_request_static(
                            raw_path,
                            base_path,
                            global_headers,
                            override_body.as_deref(),
                            Some(ctx.base_env.as_ref()),
                            &vu_vars,
                            ctx.local_mock_port,
                        )
                    };
                    match rendered_url_and_payload {
                        Ok(rendered) => {
                            let needs_payload = !extract.is_empty() || !assertions.is_empty();
                            let req_started = Instant::now();
                            let req_fut = http_client.execute_fast_telemetry(
                                method,
                                &rendered.url,
                                &rendered.headers,
                                rendered.body.as_deref(),
                                ctx.request_timeout_ms,
                                needs_payload,
                            );
                            let res =
                                race_cancel_or_deadline(req_fut, &mut ctx.cancel_rx, ctx.deadline)
                                    .await;
                            let Some(http_res) = res else {
                                break;
                            };
                            let elapsed_us = req_started
                                .elapsed()
                                .as_micros()
                                .min(u128::from(u64::MAX)) as u64;
                            if !handle_fast_http_result(
                                http_res,
                                elapsed_us,
                                extract,
                                assertions,
                                *has_status_assertion,
                                &mut vu_vars,
                                &extra_namespaces,
                                &mut template_engine,
                                &ctx.secret_values,
                                &mut local_metrics,
                            ) {
                                break;
                            }
                        }
                        Err(err) => {
                            let elapsed_us = step_started
                                .elapsed()
                                .as_micros()
                                .min(u128::from(u64::MAX)) as u64;
                            let scrubbed = scrub_error_with_secrets(err, &ctx.secret_values);
                            let cat = classify_error_code(&scrubbed.code);
                            local_metrics.record_request(
                                elapsed_us,
                                0,
                                0,
                                Some(&cat),
                                Some(scrubbed),
                            );
                            break;
                        }
                    }
                }
                CompiledMainStep::Fallback {
                    step: spec,
                    records_request,
                    has_status_assertion,
                } => {
                    let phase_fut = ctx.executor.run_phase(
                        ScenarioPhase::Main,
                        std::slice::from_ref(spec),
                        &mut vu_vars,
                        &extra_namespaces,
                        true,
                    );
                    let Some(outcomes) =
                        race_cancel_or_deadline(phase_fut, &mut ctx.cancel_rx, ctx.deadline).await
                    else {
                        break;
                    };
                    if let Some(outcome) = outcomes.into_iter().next() {
                        if *records_request {
                            if outcome
                                .error
                                .as_ref()
                                .is_some_and(|e| e.code == "runner.load_aborted")
                            {
                                break;
                            }
                            let latency_us = (outcome.duration_ms.max(0.0) * 1000.0) as u64;
                            let failure_cat = classify_step_outcome_failure(
                                &outcome,
                                *has_status_assertion,
                            );
                            local_metrics.record_request(
                                latency_us,
                                outcome.bytes_sent,
                                outcome.bytes_received,
                                failure_cat.as_deref(),
                                outcome.error.clone(),
                            );
                            if failure_cat.is_some() {
                                break;
                            }
                        } else if !outcome.passed {
                            if let Some(err) = outcome.error {
                                if err.code == "runner.load_aborted" {
                                    break;
                                }
                                let latency_us = (outcome.duration_ms.max(0.0) * 1000.0) as u64;
                                let cat = classify_error_code(&err.code);
                                local_metrics.record_request(
                                    latency_us,
                                    0,
                                    0,
                                    Some(&cat),
                                    Some(err),
                                );
                            }
                            break;
                        }
                    }
                }
            }
        }

        local_metrics.maybe_flush(&ctx.metrics, ctx.vu_idx as usize % MERGED_SHARDS);
    }

    local_metrics.flush(&ctx.metrics, ctx.vu_idx as usize % MERGED_SHARDS);
}

#[allow(clippy::too_many_arguments)]
fn handle_fast_http_result(
    http_res: Result<KeepAliveHttpResponse, BilingualError>,
    elapsed_us: u64,
    extract: &[simmock_protocol::ExtractRuleSpec],
    assertions: &[simmock_protocol::AssertionSpec],
    has_status_assertion: bool,
    vu_vars: &mut BTreeMap<String, Value>,
    extra_namespaces: &BTreeMap<String, Value>,
    template_engine: &mut TemplateEngine,
    secret_values: &[String],
    local_metrics: &mut VuLocalMetrics,
) -> bool {
    match http_res {
        Ok(resp) => {
            if !extract.is_empty() {
                for rule in extract {
                    match evaluate_extract_rules(std::slice::from_ref(rule), &resp.view) {
                        Ok(extracted) => {
                            for (k, v) in extracted {
                                crate::scenario::apply_var_mutation(
                                    vu_vars,
                                    rule.target_set_slug.as_deref(),
                                    &k,
                                    v,
                                );
                            }
                        }
                        Err(err) => {
                            let scrubbed = scrub_error_with_secrets(err, secret_values);
                            let cat = classify_error_code(&scrubbed.code);
                            local_metrics.record_request(
                                resp.latency_us,
                                resp.bytes_sent,
                                resp.bytes_received,
                                Some(&cat),
                                Some(scrubbed),
                            );
                            return false;
                        }
                    }
                }
            }

            if !assertions.is_empty() {
                let assert_ctx = build_template_context(vu_vars, extra_namespaces);
                match evaluate_assertions(assertions, &resp.view, template_engine, &assert_ctx) {
                    Ok(outcomes) => {
                        if outcomes.iter().any(|o| !o.passed) {
                            let cat = match resp.view.status_code {
                                Some(c) if c >= 500 => "http_5xx",
                                Some(c) if c >= 400 => "http_4xx",
                                _ => "assertion_failed",
                            };
                            local_metrics.record_request(
                                resp.latency_us,
                                resp.bytes_sent,
                                resp.bytes_received,
                                Some(cat),
                                None,
                            );
                            return false;
                        }
                    }
                    Err(err) => {
                        let scrubbed = scrub_error_with_secrets(err, secret_values);
                        let cat = classify_error_code(&scrubbed.code);
                        local_metrics.record_request(
                            resp.latency_us,
                            resp.bytes_sent,
                            resp.bytes_received,
                            Some(&cat),
                            Some(scrubbed),
                        );
                        return false;
                    }
                }
            }

            let status_failure = match resp.view.status_code {
                Some(code) if code >= 500 && !has_status_assertion => Some("http_5xx"),
                Some(code) if code >= 400 && !has_status_assertion => Some("http_4xx"),
                _ => None,
            };

            local_metrics.record_request(
                resp.latency_us,
                resp.bytes_sent,
                resp.bytes_received,
                status_failure,
                None,
            );
            status_failure.is_none()
        }
        Err(err) => {
            let scrubbed = scrub_error_with_secrets(err, secret_values);
            let cat = classify_error_code(&scrubbed.code);
            local_metrics.record_request(elapsed_us, 0, 0, Some(&cat), Some(scrubbed));
            false
        }
    }
}

async fn wait_until_vu_active(
    vu_idx: u32,
    vu_limit_rx: &mut watch::Receiver<u32>,
    cancel_rx: &mut watch::Receiver<bool>,
    exhausted_rx: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> bool {
    loop {
        if *cancel_rx.borrow() || *exhausted_rx.borrow() || Instant::now() >= deadline {
            return false;
        }
        if vu_idx < *vu_limit_rx.borrow() {
            return true;
        }
        let sleep_dur = deadline.saturating_duration_since(Instant::now());
        if sleep_dur.is_zero() {
            return false;
        }
        tokio::select! {
            biased;
            () = wait_flag_true(cancel_rx) => return false,
            () = wait_flag_true(exhausted_rx) => return false,
            () = tokio::time::sleep(sleep_dur) => return false,
            res = vu_limit_rx.changed() => {
                if res.is_err() {
                    return false;
                }
            }
        }
    }
}

async fn acquire_arrival_permit(
    sem: &Semaphore,
    cancel_rx: &mut watch::Receiver<bool>,
    exhausted_rx: &mut watch::Receiver<bool>,
    rate_limited_rx: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> bool {
    let sleep_dur = deadline.saturating_duration_since(Instant::now());
    if sleep_dur.is_zero() || *cancel_rx.borrow() || *exhausted_rx.borrow() {
        return false;
    }
    if !*rate_limited_rx.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        () = wait_flag_true(cancel_rx) => false,
        () = wait_flag_true(exhausted_rx) => false,
        () = tokio::time::sleep(sleep_dur) => false,
        () = wait_flag_false(rate_limited_rx) => true,
        permit = sem.acquire() => {
            match permit {
                Ok(p) => {
                    p.forget();
                    true
                }
                Err(_) => false,
            }
        }
    }
}

async fn wait_flag_false(rx: &mut watch::Receiver<bool>) {
    if !*rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if !*rx.borrow() {
            return;
        }
    }
}

async fn wait_flag_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn race_cancel_or_deadline<T, F>(
    fut: F,
    cancel_rx: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    let sleep_dur = deadline.saturating_duration_since(Instant::now());
    if sleep_dur.is_zero() || *cancel_rx.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        () = wait_flag_true(cancel_rx) => None,
        () = tokio::time::sleep(sleep_dur) => None,
        val = fut => Some(val),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_profile_scheduler(
    mode: LoadProfileMode,
    stages: Vec<LoadStageSpec>,
    constant_rps: Option<f64>,
    worker_divisor: f64,
    max_vus: u32,
    duration_sec: u64,
    started: Instant,
    deadline: Instant,
    mut cancel_rx: watch::Receiver<bool>,
    mut done_rx: watch::Receiver<bool>,
    active_vu_limit: Arc<AtomicU32>,
    vu_limit_tx: watch::Sender<u32>,
    rate_limited: Arc<AtomicBool>,
    rate_limited_tx: watch::Sender<bool>,
    arrival_sem: Option<Arc<Semaphore>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let permit_cap = (max_vus as usize).saturating_mul(4).max(256);

        match mode {
            LoadProfileMode::FixedVu => {
                active_vu_limit.store(max_vus, Ordering::Relaxed);
                let _ = vu_limit_tx.send(max_vus);
                let sleep_dur = deadline.saturating_duration_since(Instant::now());
                tokio::select! {
                    biased;
                    () = wait_flag_true(&mut cancel_rx) => {}
                    () = wait_flag_true(&mut done_rx) => {}
                    () = tokio::time::sleep(sleep_dur) => {}
                }
            }
            LoadProfileMode::ConstantRps => {
                let target_rps = constant_rps.unwrap_or(1.0);
                let Some(sem) = arrival_sem else { return };
                active_vu_limit.store(max_vus, Ordering::Relaxed);
                let _ = vu_limit_tx.send(max_vus);

                let max_expected = ((duration_sec as f64) * target_rps).ceil() as u64;
                let mut emitted: u64 = 0;

                // Seed first arrival immediately so low-RPS short runs don't race the deadline.
                if max_expected > 0 {
                    sem.add_permits(1);
                    emitted = 1;
                }

                let mut interval = tokio::time::interval(Duration::from_millis(1));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        () = wait_flag_true(&mut cancel_rx) => break,
                        () = wait_flag_true(&mut done_rx) => break,
                        _ = interval.tick() => {
                            let now = Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let elapsed = now.duration_since(started).as_secs_f64();
                            let expected = ((elapsed * target_rps).floor() as u64)
                                .saturating_add(1)
                                .min(max_expected);
                            if expected > emitted {
                                let delta = (expected - emitted) as usize;
                                let available = sem.available_permits();
                                let grant = delta.min(permit_cap.saturating_sub(available));
                                if grant > 0 {
                                    sem.add_permits(grant);
                                }
                                emitted = expected;
                            }
                        }
                    }
                }
            }
            LoadProfileMode::Ramping | LoadProfileMode::Spike => {
                let is_ramping = mode == LoadProfileMode::Ramping;
                let mut interval = tokio::time::interval(Duration::from_millis(if arrival_sem.is_some() {
                    1
                } else {
                    20
                }));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                let mut last_tick = started;
                let mut last_rps = 0.0_f64;
                let mut arrival_acc = 0.0_f64;
                let mut prev_stage_rate_limited = rate_limited.load(Ordering::Acquire);
                let mut seeded_stage = false;

                loop {
                    tokio::select! {
                        biased;
                        () = wait_flag_true(&mut cancel_rx) => break,
                        () = wait_flag_true(&mut done_rx) => break,
                        _ = interval.tick() => {
                            let now = Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let elapsed = now.duration_since(started).as_secs_f64();
                            let dt = now.duration_since(last_tick).as_secs_f64().max(0.0);
                            last_tick = now;

                            let (stage_vus, stage_rps) = evaluate_stage_targets(
                                &stages,
                                elapsed,
                                max_vus,
                                worker_divisor,
                                is_ramping,
                            );

                            if active_vu_limit.load(Ordering::Relaxed) != stage_vus {
                                active_vu_limit.store(stage_vus, Ordering::Relaxed);
                                let _ = vu_limit_tx.send(stage_vus);
                            }

                            if let Some(sem) = &arrival_sem {
                                match stage_rps {
                                    Some(current_rps) => {
                                        if !prev_stage_rate_limited {
                                            // Drain any stale permits left over before enabling rate limiting.
                                            let stale = sem.available_permits();
                                            if stale > 0 {
                                                let drain = u32::try_from(stale).unwrap_or(u32::MAX);
                                                if let Ok(p) = sem.try_acquire_many(drain) {
                                                    p.forget();
                                                }
                                            }
                                            arrival_acc = 0.0;
                                            last_rps = current_rps;
                                            seeded_stage = false;
                                            prev_stage_rate_limited = true;
                                            rate_limited.store(true, Ordering::Release);
                                            let _ = rate_limited_tx.send(true);
                                        }
                                        if !seeded_stage && current_rps > 0.0 {
                                            sem.add_permits(1);
                                            seeded_stage = true;
                                        }
                                        let avg_rps = if is_ramping {
                                            0.5 * (last_rps + current_rps)
                                        } else {
                                            current_rps
                                        };
                                        arrival_acc += avg_rps * dt;
                                        let whole = arrival_acc.floor() as usize;
                                        if whole > 0 {
                                            arrival_acc -= whole as f64;
                                            let available = sem.available_permits();
                                            let grant = whole.min(permit_cap.saturating_sub(available));
                                            if grant > 0 {
                                                sem.add_permits(grant);
                                            }
                                        }
                                        last_rps = current_rps;
                                    }
                                    None => {
                                        // Stage without target_rps runs unthrottled by bypassing the semaphore.
                                        if prev_stage_rate_limited {
                                            prev_stage_rate_limited = false;
                                            rate_limited.store(false, Ordering::Release);
                                            let _ = rate_limited_tx.send(false);
                                        }
                                        arrival_acc = 0.0;
                                        last_rps = 0.0;
                                        seeded_stage = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn evaluate_stage_targets(
    stages: &[LoadStageSpec],
    elapsed_secs: f64,
    max_vus: u32,
    worker_divisor: f64,
    linear_ramp: bool,
) -> (u32, Option<f64>) {
    if stages.is_empty() {
        return (max_vus, None);
    }

    let divisor = if worker_divisor.is_finite() && worker_divisor >= 1.0 {
        worker_divisor
    } else {
        1.0
    };

    let mut stage_start = 0.0_f64;
    let mut prev_vus: f64 = stages
        .first()
        .and_then(|s| s.target_vus)
        .map_or(max_vus as f64, |first| if first > 0 { 1.0 } else { 0.0 });
    let mut prev_rps: f64 = 0.0;

    for stage in stages {
        let dur = stage.duration_sec.max(1) as f64;
        let stage_end = stage_start + dur;
        if elapsed_secs < stage_end {
            let frac = ((elapsed_secs - stage_start) / dur).clamp(0.0, 1.0);
            let cur_vus = match stage.target_vus {
                Some(target) => {
                    let target_f = target.min(max_vus) as f64;
                    let interpolated = if linear_ramp {
                        prev_vus + (target_f - prev_vus) * frac
                    } else {
                        target_f
                    };
                    (interpolated.round() as u32).min(max_vus)
                }
                None => max_vus,
            };
            let cur_rps = stage.target_rps.map(|target| {
                let target_f = (target as f64) / divisor;
                if linear_ramp {
                    (prev_rps + (target_f - prev_rps) * frac).max(0.0)
                } else {
                    target_f
                }
            });
            return (cur_vus, cur_rps);
        }

        prev_vus = stage
            .target_vus
            .map_or(max_vus as f64, |v| v.min(max_vus) as f64);
        prev_rps = stage
            .target_rps
            .map_or(0.0, |r| (r as f64) / divisor);
        stage_start = stage_end;
    }

    let last = stages.last().expect("non-empty stages");
    (
        last.target_vus.unwrap_or(max_vus).min(max_vus),
        last.target_rps.map(|r| (r as f64) / divisor),
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_metrics_reporter(
    slice_id: String,
    started: Instant,
    metrics: Arc<SliceMetrics>,
    active_vu_limit: Arc<AtomicU32>,
    sla_rules: Vec<SlaRuleSpec>,
    cancel_tx: watch::Sender<bool>,
    mut cancel_rx: watch::Receiver<bool>,
    mut done_rx: watch::Receiver<bool>,
    sla_aborted: Arc<AtomicBool>,
    on_tick: mpsc::Sender<MetricsTick>,
) -> tokio::task::JoinHandle<usize> {
    let abort_rules: Vec<SlaRuleSpec> = sla_rules
        .into_iter()
        .filter(|r| r.abort_on_breach)
        .collect();

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate t=0 tick so ticks align to ~1s, 2s, ...
        interval.tick().await;

        let mut last_tick_at = started;
        let mut peak_rps: f64 = 0.0;
        let mut ticks_emitted: usize = 0;
        let mut reporter_total_hist = new_latency_histogram();

        loop {
            if *done_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = wait_flag_true(&mut cancel_rx) => break,
                () = wait_flag_true(&mut done_rx) => break,
                _ = interval.tick() => {
                    if *done_rx.borrow() {
                        break;
                    }
                    let now = Instant::now();
                    let dt = now.duration_since(last_tick_at).as_secs_f64().max(0.001);
                    last_tick_at = now;
                    let elapsed_ms = now
                        .duration_since(started)
                        .as_millis()
                        .min(u128::from(u64::MAX)) as u64;

                    let win_reqs = metrics.window_requests.swap(0, Ordering::AcqRel);
                    let _win_failed = metrics.window_failed.swap(0, Ordering::AcqRel);
                    let total_reqs = metrics.total_requests.load(Ordering::Acquire);
                    let total_failed = metrics.total_failed.load(Ordering::Acquire);
                    let bytes_sent = metrics.bytes_sent.load(Ordering::Acquire);
                    let bytes_received = metrics.bytes_received.load(Ordering::Acquire);
                    let rps = sanitize_finite(win_reqs as f64 / dt);
                    peak_rps = peak_rps.max(rps);

                    let mut window_hist = new_latency_histogram();
                    for shard in &metrics.merged_shards {
                        if let Ok(mut guard) = shard.try_lock() {
                            if !guard.window_hist.is_empty() {
                                let _ = window_hist.add(&guard.window_hist);
                                let _ = reporter_total_hist.add(&guard.window_hist);
                                guard.window_hist.reset();
                            }
                        }
                    }
                    let win_summary = histogram_to_latency_summary(&window_hist);
                    let cum_summary = histogram_to_latency_summary(&reporter_total_hist);

                    let tick = MetricsTick {
                        slice_id: slice_id.clone(),
                        elapsed_ms,
                        active_vus: active_vu_limit.load(Ordering::Relaxed),
                        requests_total: total_reqs,
                        requests_failed: total_failed,
                        rps,
                        p50_ms: win_summary.p50,
                        p90_ms: win_summary.p90,
                        p95_ms: win_summary.p95,
                        p99_ms: win_summary.p99,
                        bytes_sent,
                        bytes_received,
                    };
                    let _ = on_tick.try_send(tick);
                    ticks_emitted += 1;

                    if !abort_rules.is_empty() && total_reqs > 0 {
                        let elapsed_secs = (elapsed_ms.max(1) as f64) / 1000.0;
                        let snap = SlaMetricsSnapshot {
                            total_requests: total_reqs,
                            failed_requests: total_failed,
                            error_rate: sanitize_finite(total_failed as f64 / total_reqs as f64),
                            avg_rps: sanitize_finite(total_reqs as f64 / elapsed_secs),
                            peak_rps,
                            latency_ms: cum_summary,
                        };
                        if let Ok(results) = evaluate_sla_rules(&abort_rules, &snap) {
                            if results.iter().any(|r| !r.passed) {
                                sla_aborted.store(true, Ordering::Release);
                                let _ = cancel_tx.send(true);
                                break;
                            }
                        }
                    }
                }
            }
        }

        ticks_emitted
    })
}

// ---------------------------------------------------------------------------
// 5. LoadController (End-to-End Orchestrator)
// ---------------------------------------------------------------------------

/// Configuration for end-to-end orchestrated execution via [`run_load_plan`].
#[derive(Clone)]
pub struct LoadControllerConfig {
    /// Target project contract envelope.
    pub project: SimMockProjectEnvelope,
    /// Load plan identifier to execute.
    pub plan_id: String,
    /// Origin label recorded in [`LoadReportEnvelope::source`].
    pub source: LoadReportSource,
    /// Host-injected outbound network security policy.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// Host-injected runtime secret provider.
    pub secret_provider: Arc<dyn SecretProvider>,
    /// Optional local mock listening port.
    pub local_mock_port: Option<u16>,
    /// Inline `.proto` sources for gRPC scenarios.
    pub proto_sources: BTreeMap<String, String>,
    /// Inline CSV dataset byte buffers.
    pub inline_csvs: BTreeMap<String, Vec<u8>>,
    /// Optional workspace asset root directory.
    pub asset_root: Option<PathBuf>,
    /// Optional workspace SQLite root directory.
    pub sqlite_root: Option<PathBuf>,
    /// Per-request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Maximum DB pool connections per datasource (clamped `<= 32`).
    pub max_bank_connections: u32,
    /// Optional channel forwarding live 1-second [`MetricsTick`] updates.
    pub on_tick: Option<mpsc::Sender<MetricsTick>>,
    /// Optional external cancellation signal.
    pub cancel_rx: Option<watch::Receiver<bool>>,
}

impl fmt::Debug for LoadControllerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadControllerConfig")
            .field("plan_id", &self.plan_id)
            .field("source", &self.source)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .field("max_bank_connections", &self.max_bank_connections)
            .finish_non_exhaustive()
    }
}

impl LoadControllerConfig {
    /// Creates a [`LoadControllerConfig`] with required project, plan, source, policy, and secrets.
    #[must_use]
    pub fn new(
        project: SimMockProjectEnvelope,
        plan_id: impl Into<String>,
        source: LoadReportSource,
        outbound_policy: Arc<dyn OutboundPolicy>,
        secret_provider: Arc<dyn SecretProvider>,
    ) -> Self {
        Self {
            project,
            plan_id: plan_id.into(),
            source,
            outbound_policy,
            secret_provider,
            local_mock_port: None,
            proto_sources: BTreeMap::new(),
            inline_csvs: BTreeMap::new(),
            asset_root: None,
            sqlite_root: None,
            request_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            max_bank_connections: DEFAULT_BANK_POOL_CONNECTIONS,
            on_tick: None,
            cancel_rx: None,
        }
    }

    /// Sets the local mock listening port.
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Sets inline `.proto` sources.
    #[must_use]
    pub fn with_proto_sources(mut self, proto_sources: BTreeMap<String, String>) -> Self {
        self.proto_sources = proto_sources;
        self
    }

    /// Sets inline CSV dataset byte buffers.
    #[must_use]
    pub fn with_inline_csvs(mut self, inline_csvs: BTreeMap<String, Vec<u8>>) -> Self {
        self.inline_csvs = inline_csvs;
        self
    }

    /// Sets workspace asset root directory.
    #[must_use]
    pub fn with_asset_root(mut self, asset_root: impl Into<Option<PathBuf>>) -> Self {
        self.asset_root = asset_root.into();
        self
    }

    /// Sets workspace SQLite root directory.
    #[must_use]
    pub fn with_sqlite_root(mut self, sqlite_root: impl Into<Option<PathBuf>>) -> Self {
        self.sqlite_root = sqlite_root.into();
        self
    }

    /// Sets per-request timeout in milliseconds.
    #[must_use]
    pub const fn with_request_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.request_timeout_ms = if timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self
    }

    /// Sets max DB pool connections per datasource (clamped `1..=32`).
    #[must_use]
    pub const fn with_max_bank_connections(mut self, max_connections: u32) -> Self {
        self.max_bank_connections = clamp_pool_max_connections(max_connections);
        self
    }

    /// Attaches a live 1-second tick forwarder channel.
    #[must_use]
    pub fn with_on_tick(mut self, tx: mpsc::Sender<MetricsTick>) -> Self {
        self.on_tick = Some(tx);
        self
    }

    /// Attaches an external cancellation signal.
    #[must_use]
    pub fn with_cancel_rx(mut self, rx: watch::Receiver<bool>) -> Self {
        self.cancel_rx = Some(rx);
        self
    }
}

/// Output of an end-to-end load run executed by [`run_load_plan`].
#[derive(Debug, Clone)]
pub struct LoadRunOutput {
    /// Canonical load test archive report (`format = "simmock-load-report"`).
    pub report: LoadReportEnvelope,
    /// Deduplicated DB/Redis operation keys detected inside `main_steps`.
    pub main_bank_ops: Vec<String>,
    /// Execution outcomes of one-time `setup_steps`.
    pub setup_results: Vec<StepExecutionOutcome>,
    /// Execution outcomes of guaranteed `teardown_steps`.
    pub teardown_results: Vec<StepExecutionOutcome>,
}

/// Orchestrates `setup_steps` -> [`LocalLoadWorker`] execution -> guaranteed `teardown_steps`
/// and produces a canonical [`LoadReportEnvelope`].
///
/// # Errors
///
/// Returns [`BilingualError`] if plan/profile/SLA validation fails, `setup_steps` fails, or worker
/// execution encounters a fatal configuration/runtime error.
pub async fn run_load_plan(config: LoadControllerConfig) -> Result<LoadRunOutput, BilingualError> {
    // 1. Validate plan, scenario, profile, and SLA rules up front.
    let plan = config
        .project
        .load_plans
        .iter()
        .find(|p| p.id == config.plan_id)
        .ok_or_else(|| {
            error::load_config_invalid(
                format!("未找到标识为 `{}` 的压测计划", config.plan_id),
                format!(
                    "load plan `{}` not found",
                    error::sanitize_ascii(&config.plan_id)
                ),
            )
        })?
        .clone();

    let scenario = config
        .project
        .scenarios
        .iter()
        .find(|s| s.id == plan.scenario_id)
        .ok_or_else(|| {
            error::load_config_invalid(
                format!("未找到压测计划引用的场景 `{}`", plan.scenario_id),
                format!(
                    "scenario `{}` referenced by load plan not found",
                    error::sanitize_ascii(&plan.scenario_id)
                ),
            )
        })?
        .clone();

    if scenario.main_steps.is_empty() {
        return Err(error::load_config_invalid(
            format!("场景 `{}` 的 main_steps 不能为空", scenario.id),
            format!(
                "scenario `{}` main_steps must not be empty",
                error::sanitize_ascii(&scenario.id)
            ),
        ));
    }

    let duration_sec = validate_load_profile(&plan.profile)?;
    validate_sla_rules(&plan.sla_rules)?;

    // 2. Detect DB/Redis ops in main_steps and enforce pool hard ceiling <= 32.
    let main_bank_ops = detect_main_bank_ops(&scenario, &config.project);
    let clamped_bank_conns = clamp_pool_max_connections(config.max_bank_connections);

    // 3. Build controller ScenarioExecutor for setup_steps & guaranteed teardown_steps.
    let mut exec_cfg = ScenarioRunConfig::new(
        config.project.clone(),
        Arc::clone(&config.outbound_policy),
        Arc::clone(&config.secret_provider),
    )
    .with_caller(OutboundCaller::LoadWorker)
    .with_local_mock_port(config.local_mock_port)
    .with_proto_sources(config.proto_sources.clone())
    .with_max_bank_connections(clamped_bank_conns)
    .with_default_timeout_ms(config.request_timeout_ms)
    .with_allow_persistent_writeback(false);
    if !plan.target_env_slug.trim().is_empty() {
        exec_cfg = exec_cfg.with_env_slug(plan.target_env_slug.clone());
    }
    if let Some(root) = &config.sqlite_root {
        exec_cfg = exec_cfg.with_sqlite_root(root.clone());
    }
    if let Some(cancel_rx) = &config.cancel_rx {
        exec_cfg = exec_cfg.with_cancel_rx(cancel_rx.clone());
    }

    let executor = ScenarioExecutor::build(exec_cfg).await?;
    let (base_env_map, _) = executor.init_env().await?;
    let (mut vars, secret_keys) = executor.init_variables(&scenario).await?;
    let mut env_extra = BTreeMap::new();
    env_extra.insert(
        "env".to_owned(),
        Value::Object(base_env_map.into_iter().collect()),
    );

    let started_at = chrono::Utc::now().to_rfc3339();

    // 4. Execute setup_steps once. If setup fails, ALWAYS run teardown_steps before returning error!
    let setup_results = executor
        .run_phase(
            ScenarioPhase::Setup,
            &scenario.setup_steps,
            &mut vars,
            &env_extra,
            true,
        )
        .await;

    if let Some(failed_setup) = setup_results.iter().find(|r| !r.passed) {
        let _teardown = executor
            .run_phase(
                ScenarioPhase::Teardown,
                &scenario.teardown_steps,
                &mut vars,
                &env_extra,
                false,
            )
            .await;
        executor.close().await;
        return Err(failed_setup.error.clone().unwrap_or_else(|| {
            error::scenario_failed(
                format!("压测前置步骤 `{}` 执行失败", failed_setup.step_id),
                format!(
                    "load setup step `{}` failed",
                    error::sanitize_ascii(&failed_setup.step_id)
                ),
            )
        }));
    }

    // 5. Execute WorkSlice via LocalLoadWorker.
    // Strip secret_keys before copying initial_vars — LocalLoadWorker resolves secrets directly via secret_provider.
    let mut worker_initial_vars = vars.clone();
    for secret_key in &secret_keys {
        worker_initial_vars.remove(secret_key);
    }
    let worker_cfg = LocalLoadWorkerConfig::new(
        config.project.clone(),
        Arc::clone(&config.outbound_policy),
        Arc::clone(&config.secret_provider),
    )
    .with_local_mock_port(config.local_mock_port)
    .with_proto_sources(config.proto_sources.clone())
    .with_inline_csvs(config.inline_csvs.clone())
    .with_asset_root(config.asset_root.clone())
    .with_sqlite_root(config.sqlite_root.clone())
    .with_initial_vars(worker_initial_vars)
    .with_sla_rules(plan.sla_rules.clone())
    .with_request_timeout_ms(config.request_timeout_ms)
    .with_max_bank_connections(clamped_bank_conns);

    let worker = Arc::new(LocalLoadWorker::new(worker_cfg));
    let slice_id = format!("{}-slice-0", plan.id);
    // Honor already-asserted cancellation synchronously before starting execute_slice (zero race).
    if config.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        let _ = worker.stop_slice(&slice_id).await;
    }
    let slice = WorkSlice {
        slice_id: slice_id.clone(),
        plan_id: plan.id.clone(),
        scenario_id: scenario.id.clone(),
        target_env_slug: plan.target_env_slug.clone(),
        worker_index: 0,
        total_workers: 1,
        max_vus: plan.profile.max_vus.max(1),
        target_rps: plan.profile.target_rps.map(|r| r as f64),
        duration_sec,
        csv_offset: 0,
        csv_stride: 1,
    };

    let (tick_tx, mut tick_rx) = mpsc::channel::<MetricsTick>(128);
    let user_tick_tx = config.on_tick.clone();
    let collector_handle = tokio::spawn(async move {
        let mut points: Vec<LoadTimeseriesPoint> = Vec::new();
        let mut peak_rps: f64 = 0.0;
        let mut prev_failed: u64 = 0;

        while let Some(tick) = tick_rx.recv().await {
            peak_rps = peak_rps.max(tick.rps);
            let window_errors = tick.requests_failed.saturating_sub(prev_failed);
            prev_failed = tick.requests_failed;
            let second = ((tick.elapsed_ms.saturating_add(500)) / 1000).max(1);
            points.push(LoadTimeseriesPoint {
                second,
                rps: tick.rps,
                active_vus: tick.active_vus,
                errors: window_errors,
                p99_ms: tick.p99_ms,
            });
            if let Some(tx) = &user_tick_tx {
                let _ = tx.try_send(tick);
            }
        }
        (points, peak_rps)
    });

    // Forward external cancel_rx into worker.stop_slice().
    let cancel_forwarder = config.cancel_rx.map(|mut rx| {
        let worker_ref = Arc::clone(&worker);
        let sid = slice_id.clone();
        tokio::spawn(async move {
            if *rx.borrow() {
                let _ = worker_ref.stop_slice(&sid).await;
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    let _ = worker_ref.stop_slice(&sid).await;
                    break;
                }
            }
        })
    });

    let worker_res = worker.execute_slice(slice, tick_tx).await;
    if let Some(handle) = cancel_forwarder {
        handle.abort();
    }
    let (timeseries_1s, collected_peak_rps) = collector_handle
        .await
        .unwrap_or_else(|_| (Vec::new(), 0.0));

    // 6. ALWAYS execute teardown_steps and close pools, regardless of worker outcome.
    let teardown_results = executor
        .run_phase(
            ScenarioPhase::Teardown,
            &scenario.teardown_steps,
            &mut vars,
            &env_extra,
            false,
        )
        .await;
    executor.close().await;

    let worker_report = worker_res?;
    let ended_at = chrono::Utc::now().to_rfc3339();

    let decoded_hist = decode_hdr_histogram_b64(&worker_report.histogram_snapshot_b64)?;
    let latency_ms = histogram_to_latency_summary(&decoded_hist);

    let avg_rps = if worker_report.requests_total > 0 {
        let dur_secs = (worker_report.duration_ms.max(1) as f64) / 1000.0;
        sanitize_finite(worker_report.requests_total as f64 / dur_secs)
    } else {
        0.0
    };
    let peak_rps = sanitize_finite(collected_peak_rps.max(avg_rps));

    let was_sla_aborted = worker.take_slice_sla_aborted(&worker_report.slice_id);
    let sla_snapshot = SlaMetricsSnapshot {
        total_requests: worker_report.requests_total,
        failed_requests: worker_report.requests_failed,
        error_rate: worker_report.error_rate,
        avg_rps,
        peak_rps,
        latency_ms: latency_ms.clone(),
    };
    let sla_results = evaluate_sla_rules(&plan.sla_rules, &sla_snapshot)?;
    let sla_passed = compute_final_sla_passed(was_sla_aborted, &sla_results);

    let error_breakdown = worker.take_slice_error_breakdown(&worker_report.slice_id);
    let report = LoadReportEnvelope {
        format: LOAD_REPORT_FORMAT.to_owned(),
        report_id: format!(
            "rpt-{}-{}",
            plan.id,
            chrono::Utc::now().timestamp_millis()
        ),
        project_code: config.project.project.code.clone(),
        plan_id: plan.id,
        scenario_id: scenario.id,
        source: config.source,
        started_at,
        ended_at,
        summary: LoadReportSummary {
            total_requests: worker_report.requests_total,
            success_requests: worker_report
                .requests_total
                .saturating_sub(worker_report.requests_failed),
            failed_requests: worker_report.requests_failed,
            avg_rps,
            peak_rps,
            latency_ms,
            error_breakdown,
        },
        sla_passed,
        sla_results,
        timeseries_1s,
        hdr_histogram_b64: Some(worker_report.histogram_snapshot_b64),
    };

    Ok(LoadRunOutput {
        report,
        main_bank_ops,
        setup_results,
        teardown_results,
    })
}

// ---------------------------------------------------------------------------
// Internal Validation, Dataset, and Step Compilation Helpers
// ---------------------------------------------------------------------------

pub(crate) fn compute_final_sla_passed(was_sla_aborted: bool, sla_results: &[SlaResultEntry]) -> bool {
    !was_sla_aborted && sla_results.iter().all(|r| r.passed)
}

pub(crate) fn validate_load_profile(profile: &LoadProfileSpec) -> Result<u64, BilingualError> {
    if profile.max_vus == 0 {
        return Err(error::load_config_invalid(
            "压测配置 max_vus 必须大于 0",
            "load profile max_vus must be greater than 0",
        ));
    }
    match profile.mode {
        LoadProfileMode::FixedVu => {
            let dur = profile.duration_sec.unwrap_or(0);
            if dur == 0 {
                return Err(error::load_config_invalid(
                    "FixedVu 模式必须配置大于 0 的 duration_sec",
                    "FixedVu profile requires duration_sec > 0",
                ));
            }
            Ok(dur)
        }
        LoadProfileMode::ConstantRps => {
            let dur = profile.duration_sec.unwrap_or(0);
            if dur == 0 {
                return Err(error::load_config_invalid(
                    "ConstantRps 模式必须配置大于 0 的 duration_sec",
                    "ConstantRps profile requires duration_sec > 0",
                ));
            }
            if profile.target_rps.unwrap_or(0) == 0 {
                return Err(error::load_config_invalid(
                    "ConstantRps 模式必须配置大于 0 的 target_rps",
                    "ConstantRps profile requires target_rps > 0",
                ));
            }
            Ok(dur)
        }
        LoadProfileMode::Ramping | LoadProfileMode::Spike => {
            if profile.stages.is_empty() {
                return Err(error::load_config_invalid(
                    "Ramping/Spike 模式至少需要配置一个 stage",
                    "Ramping/Spike profile requires at least one stage",
                ));
            }
            let mut total: u64 = 0;
            for (idx, stage) in profile.stages.iter().enumerate() {
                if stage.duration_sec == 0 {
                    return Err(error::load_config_invalid(
                        format!("第 {} 个 stage 的 duration_sec 必须大于 0", idx + 1),
                        format!("stage {} duration_sec must be greater than 0", idx + 1),
                    ));
                }
                if stage.target_rps.is_none() && stage.target_vus.is_none() {
                    return Err(error::load_config_invalid(
                        format!("第 {} 个 stage 必须指定 target_rps 或 target_vus", idx + 1),
                        format!(
                            "stage {} must specify either target_rps or target_vus",
                            idx + 1
                        ),
                    ));
                }
                total = total.saturating_add(stage.duration_sec);
            }
            Ok(total)
        }
    }
}

fn load_plan_datasets(
    project: &SimMockProjectEnvelope,
    plan: &LoadPlanSpec,
    inline_csvs: &BTreeMap<String, Vec<u8>>,
    asset_root: Option<&Path>,
    partition: DatasetPartition,
) -> Result<Vec<CsvDataset>, BilingualError> {
    let mut loaded = Vec::with_capacity(plan.datasets.len());
    for binding in &plan.datasets {
        if let Some(bytes) = inline_csvs
            .get(&binding.asset_key)
            .or_else(|| inline_csvs.get(&binding.name))
        {
            loaded.push(CsvDataset::from_bytes(
                &binding.name,
                bytes,
                binding.has_header,
                binding.sharing_mode,
                partition,
            )?);
            continue;
        }

        if let Some(asset) = project
            .assets_manifest
            .iter()
            .find(|a| a.asset_key == binding.asset_key && a.kind == AssetKind::DatasetCsv)
        {
            loaded.push(CsvDataset::from_file(
                &binding.name,
                Path::new(&asset.relative_path),
                asset_root,
                binding.has_header,
                binding.sharing_mode,
                partition,
            )?);
            continue;
        }

        return Err(error::dataset_error(
            format!(
                "未找到数据集 `{}` 对应的资源 `{}`",
                binding.name, binding.asset_key
            ),
            format!(
                "dataset `{}` asset `{}` was not found in inline_csvs or assets_manifest",
                error::sanitize_ascii(&binding.name),
                error::sanitize_ascii(&binding.asset_key)
            ),
        ));
    }
    Ok(loaded)
}

fn compile_main_steps(
    project: &SimMockProjectEnvelope,
    scenario: &ScenarioSpec,
    base_env: &Map<String, Value>,
    base_vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
) -> Vec<CompiledMainStep> {
    let global_headers = &project.project.global_headers;
    let headers_have_http_fn = global_headers.values().any(|v| v.contains("http_"));
    let headers_have_template = global_headers.values().any(|v| v.contains("${"));
    let mutates_base_url = scenario.main_steps.iter().any(|s| {
        s.var_name
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("base_url"))
            || s.extract
                .iter()
                .any(|e| e.var.eq_ignore_ascii_case("base_url"))
    });

    scenario
        .main_steps
        .iter()
        .map(|step| {
            if step.kind == ScenarioStepKind::ApiCall {
                if let Some(api_key) = step.api_key.as_deref() {
                    if let Some(api) = resolve_api(project, api_key) {
                        let mut combined_assertions =
                            Vec::with_capacity(api.assertions.len() + step.assertions.len());
                        combined_assertions.extend(api.assertions.iter().cloned());
                        combined_assertions.extend(step.assertions.iter().cloned());
                        let has_status_assertion = combined_assertions.iter().any(|a| {
                            matches!(
                                a.target.trim().to_ascii_lowercase().as_str(),
                                "status" | "status_code"
                            )
                        });

                        let body_has_http_fn = step
                            .override_body
                            .as_deref()
                            .is_some_and(|b| b.contains("http_"));
                        let can_fast_http = api.protocol == ProtocolKind::Http
                            && api.pre_steps.is_empty()
                            && api.post_steps.is_empty()
                            && !api.path.contains("http_")
                            && !headers_have_http_fn
                            && !body_has_http_fn;

                        if can_fast_http {
                            let method = if api.method.trim().is_empty() {
                                "GET".to_owned()
                            } else {
                                api.method.trim().to_ascii_uppercase()
                            };
                            let path_has_template = api.path.contains("${");
                            let body_has_template = step
                                .override_body
                                .as_deref()
                                .is_some_and(body_needs_template_render);

                            if !mutates_base_url
                                && !path_has_template
                                && !headers_have_template
                                && !body_has_template
                            {
                                if let Ok(url) = resolve_target_url(
                                    &api.path,
                                    &project.project.base_path,
                                    Some(base_env),
                                    base_vars,
                                    local_mock_port,
                                ) {
                                    let mut headers = global_headers.clone();
                                    if let Some(body_str) = &step.override_body {
                                        let trimmed = body_str.trim();
                                        if (trimmed.starts_with('{') || trimmed.starts_with('['))
                                            && !headers
                                                .keys()
                                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                                        {
                                            headers.insert(
                                                "Content-Type".to_owned(),
                                                "application/json".to_owned(),
                                            );
                                        }
                                    }
                                    return CompiledMainStep::FastHttpStatic {
                                        method,
                                        url,
                                        headers,
                                        body: step
                                            .override_body
                                            .as_ref()
                                            .map(|s| s.as_bytes().to_vec()),
                                        extract: step.extract.clone(),
                                        assertions: combined_assertions,
                                        has_status_assertion,
                                    };
                                }
                            }

                            return CompiledMainStep::FastHttpTemplated {
                                method,
                                raw_path: api.path.clone(),
                                base_path: project.project.base_path.clone(),
                                global_headers: global_headers.clone(),
                                override_body: step.override_body.clone(),
                                extract: step.extract.clone(),
                                assertions: combined_assertions,
                                has_status_assertion,
                            };
                        }

                        return CompiledMainStep::Fallback {
                            step: step.clone(),
                            records_request: true,
                            has_status_assertion,
                        };
                    }
                }
            }

            let has_status_assertion = step.assertions.iter().any(|a| {
                matches!(
                    a.target.trim().to_ascii_lowercase().as_str(),
                    "status" | "status_code"
                )
            });
            CompiledMainStep::Fallback {
                step: step.clone(),
                records_request: matches!(
                    step.kind,
                    ScenarioStepKind::ApiCall | ScenarioStepKind::BankOp
                ),
                has_status_assertion,
            }
        })
        .collect()
}

#[derive(Debug)]
struct RenderedFastHttp {
    url: String,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
}

fn fast_http_needs_template(
    raw_path: &str,
    global_headers: &BTreeMap<String, String>,
    override_body: Option<&str>,
) -> bool {
    if raw_path.contains("${") {
        return true;
    }
    if global_headers
        .iter()
        .any(|(k, v)| k.contains("${") || v.contains("${"))
    {
        return true;
    }
    if let Some(body) = override_body {
        if body.contains("${")
            || body.contains("$$")
            || body.contains("http_")
            || body.contains("\"$")
            || body.contains("repeat(")
        {
            return true;
        }
    }
    false
}

fn render_fast_http_request_static(
    raw_path: &str,
    base_path: &str,
    global_headers: &BTreeMap<String, String>,
    override_body: Option<&str>,
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
) -> Result<RenderedFastHttp, BilingualError> {
    let url = resolve_target_url(raw_path, base_path, env, vars, local_mock_port)?;
    let mut headers = BTreeMap::new();
    for (k, v) in global_headers {
        if k.trim().is_empty() {
            continue;
        }
        headers.insert(k.clone(), v.clone());
    }
    let body = override_body.map(|raw| {
        let trimmed = raw.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && !headers.keys().any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        }
        raw.as_bytes().to_vec()
    });
    Ok(RenderedFastHttp { url, headers, body })
}

#[allow(clippy::too_many_arguments)]
fn render_fast_http_request(
    raw_path: &str,
    base_path: &str,
    global_headers: &BTreeMap<String, String>,
    override_body: Option<&str>,
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
    tmpl_ctx: &Value,
    engine: &mut TemplateEngine,
) -> Result<RenderedFastHttp, BilingualError> {
    let expanded_ctx = engine.expand_context_vars(tmpl_ctx, VarExpandOptions::default())?;
    let tmpl_ctx = &expanded_ctx;
    let rendered_path = if raw_path.contains("${") {
        engine.render_text(raw_path, tmpl_ctx)?
    } else {
        raw_path.to_owned()
    };
    let url = resolve_target_url(&rendered_path, base_path, env, vars, local_mock_port)?;

    let mut headers = BTreeMap::new();
    for (k, v) in global_headers {
        let rendered_key = if k.contains("${") {
            engine.render_text(k, tmpl_ctx)?
        } else {
            k.clone()
        };
        if rendered_key.trim().is_empty() {
            continue;
        }
        let rendered_val = if v.contains("${") {
            engine.render_text(v, tmpl_ctx)?
        } else {
            v.clone()
        };
        headers.insert(rendered_key, rendered_val);
    }

    let rendered_body = match override_body {
        Some(raw) => {
            let rendered = if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                if json_needs_template_render(&parsed) {
                    let out = engine.render_json(&parsed, tmpl_ctx)?;
                    serde_json::to_string(&out).map_err(|err| {
                        let detail = err.to_string();
                        error::protocol_error(
                            format!("序列化请求体失败：{detail}"),
                            format!(
                                "failed to serialize rendered body: {}",
                                error::sanitize_ascii(&detail)
                            ),
                        )
                    })?
                } else {
                    raw.to_owned()
                }
            } else if raw.contains("${") {
                engine.render_text(raw, tmpl_ctx)?
            } else {
                raw.to_owned()
            };
            let trimmed = rendered.trim();
            if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && !headers.keys().any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            }
            Some(rendered.into_bytes())
        }
        None => None,
    };

    Ok(RenderedFastHttp {
        url,
        headers,
        body: rendered_body,
    })
}

fn build_template_context(
    vars: &BTreeMap<String, Value>,
    extra_namespaces: &BTreeMap<String, Value>,
) -> Value {
    let mut root = Map::with_capacity(extra_namespaces.len() + 1);
    for (k, v) in extra_namespaces {
        root.insert(k.clone(), v.clone());
    }
    let vars_map: Map<String, Value> = vars
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    root.insert("vars".to_owned(), Value::Object(vars_map));
    Value::Object(root)
}

fn canonical_api_key(api: &ApiSpec) -> String {
    if api.protocol == ProtocolKind::Grpc {
        let trimmed = api.path.trim().trim_start_matches('/');
        if !trimmed.is_empty() {
            return format!("/{trimmed}");
        }
        if let Some(grpc) = &api.grpc {
            return format!(
                "/{}/{}",
                grpc.service.trim().trim_start_matches('/'),
                grpc.method_name.trim().trim_start_matches('/')
            );
        }
        return "/".to_owned();
    }
    let method = api.method.trim().to_ascii_uppercase();
    if method.is_empty() {
        api.path.clone()
    } else {
        format!("{method}:{}", api.path)
    }
}

fn resolve_api<'a>(project: &'a SimMockProjectEnvelope, raw_key: &str) -> Option<&'a ApiSpec> {
    let key = raw_key.trim();
    if key.is_empty() {
        return None;
    }
    if let Some(found) = project.apis.iter().find(|api| canonical_api_key(api) == key) {
        return Some(found);
    }
    if let Some((req_method, req_path)) = key.split_once(':') {
        let req_method_upper = req_method.trim().to_ascii_uppercase();
        let req_path_trimmed = req_path.trim();
        if let Some(found) = project.apis.iter().find(|api| {
            api.method.trim().eq_ignore_ascii_case(&req_method_upper)
                && api.path.trim() == req_path_trimmed
        }) {
            return Some(found);
        }
    }
    project
        .apis
        .iter()
        .find(|api| !api.name.is_empty() && api.name == key)
}

fn resolve_target_url(
    rendered_path: &str,
    project_base_path: &str,
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
) -> Result<String, BilingualError> {
    let path_trimmed = rendered_path.trim();
    let lower = path_trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(path_trimmed.to_owned());
    }

    let env_base = env.and_then(|e| {
        e.get("BASE_URL").or_else(|| {
            e.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("base_url"))
                .map(|(_, v)| v)
        })
    });
    let base_url = if let Some(val) = env_base.or_else(|| {
        vars.get("BASE_URL").or_else(|| {
            vars.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("base_url"))
                .map(|(_, v)| v)
        })
    }) {
        let s = match val {
            Value::String(s) => s.trim().to_owned(),
            other => other.to_string(),
        };
        if !s.is_empty() {
            s
        } else if let Some(port) = local_mock_port {
            format!("http://127.0.0.1:{port}")
        } else {
            return Err(error::invalid_url(
                "环境中未配置 BASE_URL 且 API 路径不是完整 URL",
                "BASE_URL is not configured in environment and API path is not a full URL",
            ));
        }
    } else if let Some(port) = local_mock_port {
        format!("http://127.0.0.1:{port}")
    } else {
        return Err(error::invalid_url(
            "环境中未配置 BASE_URL 且 API 路径不是完整 URL",
            "BASE_URL is not configured in environment and API path is not a full URL",
        ));
    };

    let base_trimmed = base_url.trim_end_matches('/');
    let norm_base_path = {
        let trimmed = project_base_path.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            String::new()
        } else if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        }
    };
    let norm_path = if path_trimmed.is_empty()
        || path_trimmed.starts_with('/')
        || path_trimmed.starts_with('?')
    {
        path_trimmed.to_owned()
    } else {
        format!("/{path_trimmed}")
    };
    let base_path_part = if norm_base_path.is_empty()
        || base_trimmed.ends_with(&norm_base_path)
        || norm_path == norm_base_path
        || norm_path.starts_with(&format!("{norm_base_path}/"))
    {
        ""
    } else {
        norm_base_path.as_str()
    };

    Ok(format!("{base_trimmed}{base_path_part}{norm_path}"))
}

fn classify_error_code(code: &str) -> String {
    match code {
        "runner.timeout" => "timeout".to_owned(),
        "runner.connect_failed" => "connect_failed".to_owned(),
        "runner.body_too_large" => "body_too_large".to_owned(),
        "runner.protocol_error" => "protocol_error".to_owned(),
        "runner.assertion_failed" => "assertion_failed".to_owned(),
        other if other.contains("outbound") => "outbound_blocked".to_owned(),
        other => other.to_owned(),
    }
}

fn classify_step_outcome_failure(
    outcome: &StepExecutionOutcome,
    has_status_assertion: bool,
) -> Option<String> {
    if !outcome.passed {
        if let Some(err) = &outcome.error {
            return Some(classify_error_code(&err.code));
        }
        return match outcome.status_code {
            Some(c) if c >= 500 => Some("http_5xx".to_owned()),
            Some(c) if c >= 400 => Some("http_4xx".to_owned()),
            _ => Some("assertion_failed".to_owned()),
        };
    }
    if !has_status_assertion {
        if let Some(code) = outcome.status_code {
            if code >= 500 {
                return Some("http_5xx".to_owned());
            }
            if code >= 400 {
                return Some("http_4xx".to_owned());
            }
        }
    }
    None
}

fn json_needs_template_render(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${"),
        Value::Array(items) => {
            let has_repeat_head = items
                .first()
                .and_then(Value::as_str)
                .is_some_and(|head| {
                    let trimmed = head.trim();
                    trimmed.starts_with("repeat(") || trimmed.starts_with("${")
                });
            has_repeat_head || items.iter().any(json_needs_template_render)
        }
        Value::Object(map) => map.iter().any(|(k, v)| {
            k.starts_with('$') || k.contains("${") || json_needs_template_render(v)
        }),
        _ => false,
    }
}

fn body_needs_template_render(raw: &str) -> bool {
    if raw.contains("${") {
        return true;
    }
    serde_json::from_str::<Value>(raw)
        .ok()
        .is_some_and(|parsed| json_needs_template_render(&parsed))
}

fn collect_secret_values(
    vars: &BTreeMap<String, Value>,
    secret_keys: &HashSet<String>,
) -> Vec<String> {
    fn collect_strings_recursive(val: &Value, out: &mut Vec<String>) {
        match val {
            Value::String(s) if !s.is_empty() => out.push(s.clone()),
            Value::Array(items) => {
                for item in items {
                    collect_strings_recursive(item, out);
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    collect_strings_recursive(v, out);
                }
            }
            _ => {}
        }
    }

    let mut vals = Vec::new();
    for key in secret_keys {
        if let Some(val) = vars.get(key) {
            collect_strings_recursive(val, &mut vals);
        }
        for top_val in vars.values() {
            if let Value::Object(set_map) = top_val {
                if let Some(nested_val) = set_map.get(key) {
                    collect_strings_recursive(nested_val, &mut vals);
                }
            }
        }
    }
    vals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    vals.dedup();
    vals
}

fn scrub_error_with_secrets(mut err: BilingualError, secrets: &[String]) -> BilingualError {
    for secret in secrets {
        err.zh = error::scrub_secret(&err.zh, Some(secret));
        err.en = error::sanitize_ascii(&error::scrub_secret(&err.en, Some(secret)));
    }
    err
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http::{Response, StatusCode};
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use simmock_matcher::MatchType;
    use simmock_protocol::{
        validate_load_report, ApiSpec, BankOperationSpec, BankOperationType, BankSpec,
        BankVariableSetSpec, DataSourceSpec, DataSourceType, DatasetBindingSpec,
        DatasetSharingMode, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, LoadPlanSpec,
        LoadProfileMode, LoadProfileSpec, LoadStageSpec, ProjectMeta, ProtocolKind, ScenarioSpec,
        ScenarioStepKind, ScenarioStepSpec, SlaOperator, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
    };
    use simmock_template::{DesktopLocalPolicy, ServerStrictPolicy};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Default)]
    struct EmptySecrets;

    #[async_trait::async_trait]
    impl SecretProvider for EmptySecrets {
        async fn get_secret(&self, _secret_ref: &str) -> Result<Option<String>, BilingualError> {
            Ok(None)
        }
    }

    async fn spawn_fast_http_server(
        status: StatusCode,
        body: &'static str,
    ) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback server");
        let port = listener.local_addr().expect("local addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let accepts_bg = Arc::clone(&accepts);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        accepts_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nodelay(true);
                        let hits_conn = Arc::clone(&hits_bg);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |_req| {
                                hits_conn.fetch_add(1, Ordering::Relaxed);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                                            .expect("valid response"),
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        (port, hits, accepts, stop_tx)
    }

    fn build_http_load_project(
        base_url: String,
        plan: LoadPlanSpec,
        setup_steps: Vec<ScenarioStepSpec>,
        main_steps: Vec<ScenarioStepSpec>,
        teardown_steps: Vec<ScenarioStepSpec>,
    ) -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-05T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "load-demo".to_owned(),
                name: "Load Demo".to_owned(),
                description: String::new(),
                base_path: String::new(),
                faker_locale: "en_US".to_owned(),
                default_port: 8080,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "local".to_owned(),
                name: "Local".to_owned(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "BASE_URL".to_owned(),
                    default_value: Some(base_url),
                    is_secret: false,
                    description: String::new(),
                }],
            }],
            apis: vec![
                ApiSpec {
                    protocol: ProtocolKind::Http,
                    directory_path: String::new(),
                    method: "GET".to_owned(),
                    path: "/ping".to_owned(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "Ping".to_owned(),
                    description: String::new(),
                    sort_order: 0,
                    grpc: None,
                    examples: Vec::new(),
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    assertions: Vec::new(),
                },
                ApiSpec {
                    protocol: ProtocolKind::Http,
                    directory_path: String::new(),
                    method: "POST".to_owned(),
                    path: "/teardown".to_owned(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "Teardown".to_owned(),
                    description: String::new(),
                    sort_order: 1,
                    grpc: None,
                    examples: Vec::new(),
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    assertions: Vec::new(),
                },
            ],
            bank: BankSpec::default(),
            scenarios: vec![ScenarioSpec {
                id: "scn-ping".to_owned(),
                name: "Ping Scenario".to_owned(),
                description: String::new(),
                variables: BTreeMap::new(),
                setup_steps,
                main_steps,
                teardown_steps,
            }],
            load_plans: vec![plan],
            assets_manifest: Vec::new(),
        }
    }

    fn ping_step(id: &str) -> ScenarioStepSpec {
        ScenarioStepSpec {
            id: id.to_owned(),
            kind: ScenarioStepKind::ApiCall,
            api_key: Some("GET:/ping".to_owned()),
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: None,
            value: None,
            target_set_slug: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        }
    }

    #[test]
    fn hdr_histogram_encode_decode_merge_and_empty_safety() {
        let empty = new_latency_histogram();
        let empty_summary = histogram_to_latency_summary(&empty);
        assert_eq!(empty_summary.min, 0.0);
        assert_eq!(empty_summary.avg, 0.0);
        assert_eq!(empty_summary.p50, 0.0);
        assert_eq!(empty_summary.p99, 0.0);
        assert_eq!(empty_summary.p999, 0.0);
        assert_eq!(empty_summary.max, 0.0);
        assert!(!empty_summary.avg.is_nan() && !empty_summary.avg.is_infinite());

        let mut h1 = new_latency_histogram();
        let mut h2 = new_latency_histogram();
        for us in [0_u64, 500, 1_000, 2_000, 5_000] {
            record_latency_us(&mut h1, us);
        }
        for us in [10_000_u64, 20_000, 50_000, 100_000, HISTOGRAM_MAX_US + 999] {
            record_latency_us(&mut h2, us);
        }

        let b1 = encode_hdr_histogram_b64(&h1).expect("encode h1");
        let b2 = encode_hdr_histogram_b64(&h2).expect("encode h2");
        assert!(!b1.is_empty());
        assert!(!b2.is_empty());

        let merged = merge_hdr_histograms_b64(&[b1.as_str(), b2.as_str()]).expect("merge");
        let mut direct = new_latency_histogram();
        direct.add(&h1).expect("add h1");
        direct.add(&h2).expect("add h2");

        assert_eq!(merged.len(), 10);
        assert_eq!(merged.len(), direct.len());
        assert_eq!(merged.value_at_quantile(0.50), direct.value_at_quantile(0.50));
        assert_eq!(merged.value_at_quantile(0.95), direct.value_at_quantile(0.95));
        assert_eq!(merged.value_at_quantile(0.99), direct.value_at_quantile(0.99));

        let decoded_empty = decode_hdr_histogram_b64("").expect("empty decodes to empty");
        assert!(decoded_empty.is_empty());

        let bad_err = decode_hdr_histogram_b64("!!!not-base64!!!").expect_err("corrupt base64");
        assert_eq!(bad_err.code, "runner.histogram_error");
        assert!(bad_err.en.is_ascii());
    }

    #[test]
    fn evaluate_sla_rules_covers_all_operators_metrics_and_invalid_rejections() {
        let snapshot = SlaMetricsSnapshot {
            total_requests: 1_000,
            failed_requests: 5,
            error_rate: 0.005,
            avg_rps: 250.0,
            peak_rps: 400.0,
            latency_ms: LatencySummaryMs {
                min: 0.5,
                avg: 4.2,
                p50: 3.0,
                p90: 7.5,
                p95: 9.0,
                p99: 15.0,
                p999: 28.0,
                max: 42.0,
            },
        };

        let rules = vec![
            SlaRuleSpec {
                metric: "p99_ms".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 20.0,
                abort_on_breach: false,
            },
            SlaRuleSpec {
                metric: "error_rate".to_owned(),
                operator: SlaOperator::Lte,
                threshold: 0.005,
                abort_on_breach: true,
            },
            SlaRuleSpec {
                metric: "avg_rps".to_owned(),
                operator: SlaOperator::Gt,
                threshold: 200.0,
                abort_on_breach: false,
            },
            SlaRuleSpec {
                metric: "peak_rps".to_owned(),
                operator: SlaOperator::Gte,
                threshold: 400.0,
                abort_on_breach: false,
            },
            SlaRuleSpec {
                metric: "failed_requests".to_owned(),
                operator: SlaOperator::Eq,
                threshold: 5.0,
                abort_on_breach: false,
            },
            SlaRuleSpec {
                metric: "p99_9_ms".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 10.0, // intentional failure
                abort_on_breach: false,
            },
        ];

        let results = evaluate_sla_rules(&rules, &snapshot).expect("evaluate sla rules");
        assert_eq!(results.len(), 6);
        assert!(results[0].passed);
        assert!(results[1].passed);
        assert!(results[2].passed);
        assert!(results[3].passed);
        assert!(results[4].passed);
        assert!(!results[5].passed);

        let unknown_err = evaluate_sla_rules(
            &[SlaRuleSpec {
                metric: "cpu_pct".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 80.0,
                abort_on_breach: false,
            }],
            &snapshot,
        )
        .expect_err("unknown metric rejected");
        assert_eq!(unknown_err.code, "runner.load_config_invalid");
        assert!(unknown_err.en.is_ascii());

        let nan_err = validate_sla_rules(&[SlaRuleSpec {
            metric: "p99_ms".to_owned(),
            operator: SlaOperator::Lt,
            threshold: f64::NAN,
            abort_on_breach: false,
        }])
        .expect_err("NaN threshold rejected");
        assert_eq!(nan_err.code, "runner.load_config_invalid");
    }

    #[tokio::test]
    async fn keep_alive_client_enforces_outbound_policy_before_tcp_dial() {
        let sentinel = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sentinel");
        let port = sentinel.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    res = sentinel.accept() => {
                        if res.is_ok() {
                            accepts_bg.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
        });

        let mut client = KeepAliveHttpClient::new(
            Arc::new(ServerStrictPolicy::default()),
            OutboundCaller::LoadWorker,
            None,
        );
        let err = client
            .execute(
                "GET",
                &format!("http://127.0.0.1:{port}/secret"),
                &BTreeMap::new(),
                None,
                2_000,
            )
            .await
            .expect_err("ServerStrictPolicy must block loopback");
        assert!(err.en.is_ascii());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "TCP listener must observe zero accepts when blocked by OutboundPolicy"
        );
        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn keep_alive_client_reuses_single_tcp_connection_across_requests() {
        let (port, hits, accepts, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"pong":1}"#).await;

        let mut client = KeepAliveHttpClient::new(
            Arc::new(DesktopLocalPolicy::default()),
            OutboundCaller::LoadWorker,
            None,
        );
        let url = format!("http://127.0.0.1:{port}/ping");
        for _ in 0..25 {
            let resp = client
                .execute("GET", &url, &BTreeMap::new(), None, 2_000)
                .await
                .expect("keep-alive request succeeds");
            assert_eq!(resp.view.status_code, Some(200));
            assert_eq!(resp.view.body_text, r#"{"pong":1}"#);
        }
        assert_eq!(hits.load(Ordering::Relaxed), 25);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "all 25 requests should reuse a single HTTP/1.1 keep-alive TCP connection"
        );
        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn four_load_profiles_stream_ticks_build_valid_report_and_support_stop_slice() {
        let (port, hits, _accepts, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;
        let base_url = format!("http://127.0.0.1:{port}");

        let profiles = [
            (
                "fixed",
                LoadProfileSpec {
                    mode: LoadProfileMode::FixedVu,
                    max_vus: 4,
                    target_rps: None,
                    duration_sec: Some(1),
                    stages: Vec::new(),
                },
            ),
            (
                "constant_rps",
                LoadProfileSpec {
                    mode: LoadProfileMode::ConstantRps,
                    max_vus: 4,
                    target_rps: Some(60),
                    duration_sec: Some(1),
                    stages: Vec::new(),
                },
            ),
            (
                "ramping",
                LoadProfileSpec {
                    mode: LoadProfileMode::Ramping,
                    max_vus: 4,
                    target_rps: None,
                    duration_sec: None,
                    stages: vec![LoadStageSpec {
                        duration_sec: 1,
                        target_rps: None,
                        target_vus: Some(4),
                    }],
                },
            ),
            (
                "spike",
                LoadProfileSpec {
                    mode: LoadProfileMode::Spike,
                    max_vus: 4,
                    target_rps: None,
                    duration_sec: None,
                    stages: vec![LoadStageSpec {
                        duration_sec: 1,
                        target_rps: Some(80),
                        target_vus: None,
                    }],
                },
            ),
        ];

        for (label, profile) in profiles {
            let plan = LoadPlanSpec {
                id: format!("plan-{label}"),
                name: format!("Plan {label}"),
                scenario_id: "scn-ping".to_owned(),
                target_env_slug: "local".to_owned(),
                profile,
                datasets: vec![DatasetBindingSpec {
                    name: "csv".to_owned(),
                    asset_key: "users_csv".to_owned(),
                    sharing_mode: DatasetSharingMode::Sequential,
                    has_header: true,
                }],
                sla_rules: vec![SlaRuleSpec {
                    metric: "error_rate".to_owned(),
                    operator: SlaOperator::Lt,
                    threshold: 0.05,
                    abort_on_breach: false,
                }],
                push_report_to_server: false,
            };
            let project = build_http_load_project(
                base_url.clone(),
                plan.clone(),
                Vec::new(),
                vec![ping_step("s1")],
                Vec::new(),
            );
            let mut inline_csvs = BTreeMap::new();
            inline_csvs.insert("users_csv".to_owned(), b"id\nu1\nu2\n".to_vec());

            let (tick_tx, mut tick_rx) = mpsc::channel(32);
            let cfg = LoadControllerConfig::new(
                project,
                plan.id,
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_inline_csvs(inline_csvs)
            .with_on_tick(tick_tx);

            let out = run_load_plan(cfg)
                .await
                .unwrap_or_else(|e| panic!("profile {label} failed: {}", e.en));
            validate_load_report(&out.report).expect("valid load report envelope");
            assert_eq!(out.report.format, LOAD_REPORT_FORMAT);
            assert!(
                out.report.summary.total_requests > 0,
                "profile {label} must execute requests"
            );
            assert!(out.report.sla_passed, "profile {label} SLA must pass");
            assert!(
                !out.report.timeseries_1s.is_empty(),
                "profile {label} must emit timeseries points"
            );
            let hist_b64 = out
                .report
                .hdr_histogram_b64
                .as_deref()
                .expect("histogram b64 present");
            let decoded = decode_hdr_histogram_b64(hist_b64).expect("decode report histogram");
            assert_eq!(decoded.len(), out.report.summary.total_requests);

            let mut received_ticks = 0usize;
            while tick_rx.try_recv().is_ok() {
                received_ticks += 1;
            }
            assert!(received_ticks >= 1, "profile {label} must stream ticks");
        }

        // Verify stop_slice cancels a 10-second run promptly.
        let long_plan = LoadPlanSpec {
            id: "plan-cancel".to_owned(),
            name: "Cancel Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(10),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let project = build_http_load_project(
            base_url,
            long_plan,
            Vec::new(),
            vec![ping_step("s1")],
            Vec::new(),
        );
        let worker = Arc::new(LocalLoadWorker::new(LocalLoadWorkerConfig::new(
            project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        )));
        let worker_bg = Arc::clone(&worker);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = worker_bg.stop_slice("slice-stop-test").await;
        });

        let (tx, _rx) = mpsc::channel(16);
        let started = Instant::now();
        let report = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "slice-stop-test".to_owned(),
                    plan_id: "plan-cancel".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 1,
                    max_vus: 2,
                    target_rps: None,
                    duration_sec: 10,
                    csv_offset: 0,
                    csv_stride: 1,
                },
                tx,
            )
            .await
            .expect("cancelled slice returns final report");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "stop_slice should abort 10s slice promptly"
        );
        assert!(report.requests_total > 0);
        assert!(hits.load(Ordering::Relaxed) > 0);

        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn sla_abort_on_breach_stops_long_run_and_executes_teardown() {
        let (err_port, _err_hits, _err_acc, stop_err_srv) =
            spawn_fast_http_server(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"boom"}"#).await;
        let (td_port, td_hits, _td_acc, stop_td_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"cleaned":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-sla-abort".to_owned(),
            name: "SLA Abort Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(10),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: vec![SlaRuleSpec {
                metric: "error_rate".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 0.01,
                abort_on_breach: true,
            }],
            push_report_to_server: false,
        };

        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{err_port}"),
            plan,
            Vec::new(),
            vec![ping_step("main-ping")],
            vec![ScenarioStepSpec {
                id: "td-cleanup".to_owned(),
                kind: ScenarioStepKind::ApiCall,
                api_key: Some("Teardown".to_owned()),
                operation_key: None,
                operation_set_slug: None,
                override_body: Some(r#"{"cleanup":true}"#.to_owned()),
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
        );
        project.apis[1].path = format!("http://127.0.0.1:{td_port}/teardown");

        let started = Instant::now();
        let out = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-sla-abort",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("SLA abort still produces LoadRunOutput");

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(4),
            "10s run must abort promptly on SLA breach, took {elapsed:?}"
        );
        assert!(!out.report.sla_passed);
        assert!(out.report.summary.failed_requests > 0);
        assert!(out.report.summary.error_breakdown.contains_key("http_5xx"));
        assert_eq!(out.teardown_results.len(), 1);
        assert!(out.teardown_results[0].passed);
        assert_eq!(td_hits.load(Ordering::Relaxed), 1);

        let _ = stop_err_srv.send(true);
        let _ = stop_td_srv.send(true);
    }

    #[tokio::test]
    async fn unique_once_csv_sharding_merges_two_worker_slices_losslessly() {
        let (port, hits, _accepts, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-sharded".to_owned(),
            name: "Sharded Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(5),
                stages: Vec::new(),
            },
            datasets: vec![DatasetBindingSpec {
                name: "csv".to_owned(),
                asset_key: "ids_csv".to_owned(),
                sharing_mode: DatasetSharingMode::UniqueOnce,
                has_header: true,
            }],
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ScenarioStepSpec {
                api_key: Some("Ping".to_owned()),
                ..ping_step("s1")
            }],
            Vec::new(),
        );
        project.apis[0].path = "/ping?id=${csv.id}".to_owned();

        let mut csv_buf = String::from("id\n");
        for i in 0..20 {
            csv_buf.push_str(&format!("u-{i}\n"));
        }
        let mut inline_csvs = BTreeMap::new();
        inline_csvs.insert("ids_csv".to_owned(), csv_buf.into_bytes());

        let worker = LocalLoadWorker::new(
            LocalLoadWorkerConfig::new(
                project,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_inline_csvs(inline_csvs),
        );

        let (tx0, _rx0) = mpsc::channel(16);
        let (tx1, _rx1) = mpsc::channel(16);
        let r0 = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "s-0".to_owned(),
                    plan_id: "plan-sharded".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 2,
                    max_vus: 2,
                    target_rps: None,
                    duration_sec: 5,
                    csv_offset: 0,
                    csv_stride: 2,
                },
                tx0,
            )
            .await
            .expect("worker 0 succeeds");
        let r1 = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "s-1".to_owned(),
                    plan_id: "plan-sharded".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 1,
                    total_workers: 2,
                    max_vus: 2,
                    target_rps: None,
                    duration_sec: 5,
                    csv_offset: 1,
                    csv_stride: 2,
                },
                tx1,
            )
            .await
            .expect("worker 1 succeeds");

        assert_eq!(r0.requests_total, 10);
        assert_eq!(r0.requests_failed, 0);
        assert_eq!(r1.requests_total, 10);
        assert_eq!(r1.requests_failed, 0);
        assert_eq!(hits.load(Ordering::Relaxed), 20);

        let merged = merge_hdr_histograms_b64(&[
            r0.histogram_snapshot_b64.as_str(),
            r1.histogram_snapshot_b64.as_str(),
        ])
        .expect("merge worker histograms");
        assert_eq!(merged.len(), 20);

        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn main_bank_ops_detected_clamped_and_setup_failure_still_runs_teardown() {
        let (td_port, td_hits, _td_acc, stop_td_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"cleaned":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-bank".to_owned(),
            name: "Bank Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 1,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };

        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{td_port}"),
            plan,
            vec![ScenarioStepSpec {
                id: "bad-setup".to_owned(),
                kind: ScenarioStepKind::ApiCall,
                api_key: Some("GET:/does-not-exist".to_owned()),
                operation_key: None,
                operation_set_slug: None,
                override_body: None,
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
            vec![ScenarioStepSpec {
                id: "bank-read".to_owned(),
                kind: ScenarioStepKind::BankOp,
                api_key: None,
                operation_key: Some("sqlite_ping".to_owned()),
                operation_set_slug: None,
                override_body: None,
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
            vec![ScenarioStepSpec {
                id: "td-1".to_owned(),
                kind: ScenarioStepKind::ApiCall,
                api_key: Some("POST:/teardown".to_owned()),
                operation_key: None,
                operation_set_slug: None,
                override_body: None,
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
        );
        project.bank.datasources.push(DataSourceSpec {
            key: "mem_db".to_owned(),
            name: "Mem SQLite".to_owned(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Sqlite,
            host: String::new(),
            port: None,
            database_name: ":memory:".to_owned(),
            username: String::new(),
            secret_ref: None,
            is_enabled: true,
        });
        project.bank.sets.push(BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![BankOperationSpec {
                key: "sqlite_ping".to_owned(),
                name: "Ping SQLite".to_owned(),
                datasource_key: "mem_db".to_owned(),
                op_type: BankOperationType::DbQuery,
                sql_text: Some("SELECT 1 AS ok".to_owned()),
                redis_command: None,
                redis_args: None,
                http_config: None,
                capture_rules: Vec::new(),
                max_rows: Some(10),
                timeout_ms: 1_000,
                is_write: false,
            }],
        });

        let cfg = LoadControllerConfig::new(
            project.clone(),
            "plan-bank",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        )
        .with_max_bank_connections(999);
        // Verify hard clamp <= 32
        assert_eq!(cfg.max_bank_connections, crate::MAX_BANK_POOL_CONNECTIONS);

        // Setup fails, yet teardown MUST still execute!
        let err = run_load_plan(cfg).await.expect_err("setup failure propagates");
        assert_eq!(err.code, "runner.scenario_failed");
        assert_eq!(td_hits.load(Ordering::Relaxed), 1);

        // Now remove the failing setup step and verify BankOp in main_steps runs cleanly.
        project.scenarios[0].setup_steps.clear();
        let out = run_load_plan(
            LoadControllerConfig::new(
                project,
                "plan-bank",
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_max_bank_connections(999),
        )
        .await
        .expect("bank op main_steps run succeeds");
        assert_eq!(out.main_bank_ops, vec!["sqlite_ping".to_owned()]);
        assert!(out.report.summary.total_requests > 0);
        assert_eq!(out.report.summary.failed_requests, 0);
        assert_eq!(td_hits.load(Ordering::Relaxed), 2);

        let _ = stop_td_srv.send(true);
    }

    #[tokio::test]
    async fn load_config_validation_rejects_invalid_profiles_and_missing_entities() {
        let bad_profile = LoadProfileSpec {
            mode: LoadProfileMode::ConstantRps,
            max_vus: 0,
            target_rps: Some(100),
            duration_sec: Some(1),
            stages: Vec::new(),
        };
        let plan = LoadPlanSpec {
            id: "plan-bad".to_owned(),
            name: "Bad Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: bad_profile,
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            "http://127.0.0.1:9".to_owned(),
            plan,
            Vec::new(),
            vec![ping_step("s1")],
            Vec::new(),
        );

        let err = run_load_plan(LoadControllerConfig::new(
            project.clone(),
            "plan-bad",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect_err("max_vus == 0 must fail");
        assert_eq!(err.code, "runner.load_config_invalid");
        assert!(err.en.is_ascii());

        // Missing plan id
        let missing_plan = run_load_plan(LoadControllerConfig::new(
            project.clone(),
            "plan-nonexistent",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect_err("missing plan must fail");
        assert_eq!(missing_plan.code, "runner.load_config_invalid");

        // Ramping with empty stages
        project.load_plans[0].profile = LoadProfileSpec {
            mode: LoadProfileMode::Ramping,
            max_vus: 2,
            target_rps: None,
            duration_sec: None,
            stages: Vec::new(),
        };
        let empty_stages = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-bad",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect_err("ramping without stages must fail");
        assert_eq!(empty_stages.code, "runner.load_config_invalid");
    }

    #[tokio::test]
    async fn fast_http_timeout_records_real_elapsed_latency_not_min_us() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind slow server");
        let port = listener.local_addr().expect("addr").port();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(|_req| async {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"slow")))
                                        .expect("resp"),
                                )
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        let plan = LoadPlanSpec {
            id: "plan-timeout".to_owned(),
            name: "Timeout Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 1,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ping_step("s1")],
            Vec::new(),
        );

        let out = run_load_plan(
            LoadControllerConfig::new(
                project,
                "plan-timeout",
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_request_timeout_ms(80),
        )
        .await
        .expect("timeout run completes");

        assert!(out.report.summary.failed_requests > 0);
        assert!(out.report.summary.error_breakdown.contains_key("timeout"));
        assert!(
            out.report.summary.latency_ms.min >= 40.0,
            "timeout latency must record real elapsed ms, got min={} ms",
            out.report.summary.latency_ms.min
        );

        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn stop_slice_before_execute_slice_cancels_immediately_and_honors_pre_cancel() {
        let (port, hits, _accepts, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-pre-stop".to_owned(),
            name: "Pre Stop".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(10),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ping_step("s1")],
            vec![ScenarioStepSpec {
                id: "td".to_owned(),
                kind: ScenarioStepKind::ApiCall,
                api_key: Some("POST:/teardown".to_owned()),
                operation_key: None,
                operation_set_slug: None,
                override_body: None,
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
        );

        // Case 1: stop_slice called BEFORE execute_slice starts.
        let worker = LocalLoadWorker::new(LocalLoadWorkerConfig::new(
            project.clone(),
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ));
        worker
            .stop_slice("pre-stopped-id")
            .await
            .expect("stop_slice before start");
        let (tx, _rx) = mpsc::channel(8);
        let started = Instant::now();
        let report = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "pre-stopped-id".to_owned(),
                    plan_id: "plan-pre-stop".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 1,
                    max_vus: 2,
                    target_rps: None,
                    duration_sec: 10,
                    csv_offset: 0,
                    csv_stride: 1,
                },
                tx,
            )
            .await
            .expect("pre-stopped slice returns report");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(report.requests_total, 0);
        assert!(report.errors.iter().any(|e| e.code == "runner.load_aborted"));
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // Case 2: run_load_plan with pre-asserted cancel_rx exits promptly and runs teardown.
        let (_cancel_tx, cancel_rx) = watch::channel(true);
        let started2 = Instant::now();
        let out = run_load_plan(
            LoadControllerConfig::new(
                project,
                "plan-pre-stop",
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_cancel_rx(cancel_rx),
        )
        .await
        .expect("pre-cancelled run_load_plan returns report");
        assert!(started2.elapsed() < Duration::from_secs(1));
        assert_eq!(out.report.summary.total_requests, 0);
        assert_eq!(out.teardown_results.len(), 1);
        assert!(out.teardown_results[0].passed);

        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn fallback_delay_respects_deadline_and_does_not_miscount_load_aborted_as_failure() {
        let (port, _hits, _accepts, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-fallback-deadline".to_owned(),
            name: "Fallback Deadline".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![
                ping_step("s-fallback"),
                ScenarioStepSpec {
                    id: "long-delay".to_owned(),
                    kind: ScenarioStepKind::Delay,
                    api_key: None,
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: None,
                    value: None,
                    target_set_slug: None,
                    delay_ms: Some(10_000),
                    extract: Vec::new(),
                    assertions: Vec::new(),
                },
            ],
            Vec::new(),
        );
        // Add a short pre_step on Ping so it exercises the Fallback path as well as Delay.
        project.apis[0].pre_steps.push(ScenarioStepSpec {
            id: "pre-var".to_owned(),
            kind: ScenarioStepKind::SetVar,
            api_key: None,
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: Some("pre_flag".to_owned()),
            value: Some(Value::String("1".to_owned())),
            target_set_slug: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        });

        let started = Instant::now();
        let out = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-fallback-deadline",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("fallback deadline run completes");

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "10s Delay fallback must terminate at 1s deadline, took {elapsed:?}"
        );
        assert!(out.report.summary.total_requests >= 1);
        assert_eq!(out.report.summary.failed_requests, 0);
        assert!(
            !out.report
                .summary
                .error_breakdown
                .contains_key("runner.load_aborted")
        );

        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn multi_step_fast_http_stops_iteration_when_step_one_fails() {
        let (fail_port, fail_hits, _a1, stop_fail) =
            spawn_fast_http_server(StatusCode::INTERNAL_SERVER_ERROR, r#"{"err":1}"#).await;
        let (ok_port, ok_hits, _a2, stop_ok) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":1}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-failfast".to_owned(),
            name: "Fail Fast".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 2,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{fail_port}"),
            plan,
            Vec::new(),
            vec![
                ping_step("step-1-fail"),
                ScenarioStepSpec {
                    id: "step-2-should-skip".to_owned(),
                    kind: ScenarioStepKind::ApiCall,
                    api_key: Some("Teardown".to_owned()),
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: None,
                    value: None,
                    target_set_slug: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                },
            ],
            Vec::new(),
        );
        project.apis[1].path = format!("http://127.0.0.1:{ok_port}/step2");

        let out = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-failfast",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("fail-fast run completes");

        assert!(fail_hits.load(Ordering::Relaxed) > 0);
        assert!(out.report.summary.failed_requests > 0);
        assert_eq!(
            ok_hits.load(Ordering::Relaxed),
            0,
            "step 2 must NOT execute after step 1 fails"
        );

        let _ = stop_fail.send(true);
        let _ = stop_ok.send(true);
    }

    #[tokio::test]
    async fn keep_alive_client_handles_redirects_connection_close_and_cross_origin_auth() {
        // Server B: target of 302 redirect; echoes method + whether Authorization header arrived.
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind B");
        let port_b = listener_b.local_addr().expect("addr B").port();
        let accepts_b = Arc::new(AtomicUsize::new(0));
        let accepts_b_bg = Arc::clone(&accepts_b);
        let (stop_b, mut stop_b_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_b_rx.changed() => break,
                    accepted = listener_b.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        accepts_b_bg.fetch_add(1, Ordering::SeqCst);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                                let method = req.method().as_str().to_owned();
                                let has_auth = req.headers().contains_key(http::header::AUTHORIZATION);
                                let body = format!(r#"{{"method":"{method}","has_auth":{has_auth}}}"#);
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("connection", "foo, Close")
                                        .body(Full::new(Bytes::from(body)))
                                        .expect("resp B"),
                                )
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        // Server A: returns 302 redirect to Server B.
        let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
        let port_a = listener_a.local_addr().expect("addr A").port();
        let (stop_a, mut stop_a_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_a_rx.changed() => break,
                    accepted = listener_a.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let target = format!("http://127.0.0.1:{port_b}/final");
                            let svc = service_fn(move |_req| {
                                let loc = target.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::FOUND)
                                            .header(http::header::LOCATION, loc)
                                            .body(Full::new(Bytes::new()))
                                            .expect("resp A"),
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        let mut client = KeepAliveHttpClient::new(
            Arc::new(DesktopLocalPolicy::default()),
            OutboundCaller::LoadWorker,
            None,
        );
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), "Bearer top-secret".to_owned());

        // 1. Cross-origin 302 rewrites POST -> GET and strips Authorization.
        let resp = client
            .execute(
                "POST",
                &format!("http://127.0.0.1:{port_a}/start"),
                &headers,
                Some(br#"{"a":1}"#),
                2_000,
            )
            .await
            .expect("redirect succeeds");
        assert_eq!(resp.view.status_code, Some(200));
        assert_eq!(resp.view.body_text, r#"{"method":"GET","has_auth":false}"#);
        assert_eq!(accepts_b.load(Ordering::SeqCst), 1);

        // 2. Server B sent `Connection: foo, Close`, so a second request opens a fresh socket (accepts == 2).
        let _ = client
            .execute(
                "GET",
                &format!("http://127.0.0.1:{port_b}/final"),
                &BTreeMap::new(),
                None,
                2_000,
            )
            .await
            .expect("second request succeeds");
        assert_eq!(accepts_b.load(Ordering::SeqCst), 2);

        // 3. Request header `Connection: close` prevents pooling even against a keep-alive server.
        let (ka_port, _ka_hits, ka_accepts, stop_ka) =
            spawn_fast_http_server(StatusCode::OK, "ok").await;
        let mut close_hdrs = BTreeMap::new();
        close_hdrs.insert("Connection".to_owned(), "close".to_owned());
        for _ in 0..2 {
            let _ = client
                .execute(
                    "GET",
                    &format!("http://127.0.0.1:{ka_port}/ping"),
                    &close_hdrs,
                    None,
                    2_000,
                )
                .await
                .expect("close request succeeds");
        }
        assert_eq!(ka_accepts.load(Ordering::Relaxed), 2);

        let _ = stop_a.send(true);
        let _ = stop_b.send(true);
        let _ = stop_ka.send(true);
    }

    #[tokio::test]
    async fn fast_http_renders_json_ast_directives_without_dollar_brace() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let captured_body = Arc::new(Mutex::new(String::new()));
        let captured_bg = Arc::clone(&captured_body);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let cap = Arc::clone(&captured_bg);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let cap_inner = Arc::clone(&cap);
                                async move {
                                    let collected = req.into_body().collect().await.expect("body");
                                    let text = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
                                    if let Ok(mut guard) = cap_inner.lock() {
                                        if guard.is_empty() {
                                            *guard = text;
                                        }
                                    }
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from_static(b"ok")))
                                            .expect("resp"),
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        let plan = LoadPlanSpec {
            id: "plan-ast".to_owned(),
            name: "AST Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 1,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ScenarioStepSpec {
                id: "ast-step".to_owned(),
                kind: ScenarioStepKind::ApiCall,
                api_key: Some("POST:/teardown".to_owned()),
                operation_key: None,
                operation_set_slug: None,
                override_body: Some(
                    r#"{"$if": true, "$then": {"mode": "ast"}, "$else": {"mode": "raw"}}"#
                        .to_owned(),
                ),
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: None,
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
            Vec::new(),
        );
        project.apis[1].path = "/teardown".to_owned();

        let out = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-ast",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("AST body load run succeeds");
        assert!(out.report.summary.total_requests > 0);
        assert_eq!(out.report.summary.failed_requests, 0);

        let body_seen = captured_body.lock().expect("lock").clone();
        let parsed: Value = serde_json::from_str(&body_seen).expect("valid json body");
        assert_eq!(parsed, serde_json::json!({ "mode": "ast" }));

        let _ = stop_tx.send(true);
    }

    #[test]
    fn collect_secret_values_recurses_into_nested_objects_and_arrays() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "bundle".to_owned(),
            serde_json::json!({
                "token": "top-secret-1",
                "nested": ["top-secret-2", { "pw": "top-secret-3" }]
            }),
        );
        vars.insert("public".to_owned(), serde_json::json!("visible"));
        let mut secret_keys = HashSet::new();
        secret_keys.insert("bundle".to_owned());

        let collected = collect_secret_values(&vars, &secret_keys);
        assert!(collected.contains(&"top-secret-1".to_owned()));
        assert!(collected.contains(&"top-secret-2".to_owned()));
        assert!(collected.contains(&"top-secret-3".to_owned()));
        assert!(!collected.contains(&"visible".to_owned()));
    }

    #[tokio::test]
    async fn stage_targets_scale_by_total_workers_and_mixed_rps_none_stages_bypass_semaphore() {
        let stages = vec![
            LoadStageSpec {
                duration_sec: 1,
                target_rps: Some(400),
                target_vus: Some(4),
            },
            LoadStageSpec {
                duration_sec: 1,
                target_rps: None,
                target_vus: Some(2),
            },
            LoadStageSpec {
                duration_sec: 1,
                target_rps: Some(200),
                target_vus: Some(4),
            },
        ];

        // Multi-worker divisor = 4 scales stage RPS by 1/4.
        let (vus0, rps0) = evaluate_stage_targets(&stages, 0.5, 8, 4.0, false);
        assert_eq!(vus0, 4);
        assert_eq!(rps0, Some(100.0));

        // Stage 1 has target_rps: None (unthrottled).
        let (vus1, rps1) = evaluate_stage_targets(&stages, 1.5, 8, 4.0, false);
        assert_eq!(vus1, 2);
        assert_eq!(rps1, None);

        // Stage 2 ramps cleanly from 0 -> 50 RPS per worker when linear_ramp = true.
        let (_vus2, rps2) = evaluate_stage_targets(&stages, 2.5, 8, 4.0, true);
        assert!((rps2.expect("rps2") - 25.0).abs() < 1e-6);

        // End-to-end mixed Spike profile: Stage 0 capped at 20 RPS, Stage 1 unthrottled (None).
        let (port, _hits, _acc, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;
        let plan = LoadPlanSpec {
            id: "plan-mixed".to_owned(),
            name: "Mixed Stage Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::Spike,
                max_vus: 2,
                target_rps: None,
                duration_sec: None,
                stages: vec![
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: Some(20),
                        target_vus: Some(2),
                    },
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: None,
                        target_vus: Some(2),
                    },
                ],
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ping_step("s1")],
            Vec::new(),
        );
        let out = run_load_plan(LoadControllerConfig::new(
            project,
            "plan-mixed",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("mixed stage run succeeds");
        assert!(
            out.report.summary.total_requests > 60,
            "unthrottled stage 2 should bypass arrival semaphore cleanly, got {} requests",
            out.report.summary.total_requests
        );
        assert_eq!(out.report.summary.failed_requests, 0);

        let _ = stop_srv.send(true);
    }

    #[tokio::test]
    async fn sla_abort_on_breach_locks_sla_passed_false_even_when_final_metrics_recover() {
        // 1. Pure unit guarantee: once abort_on_breach fires, final sla_passed is forced false
        // even if every post-hoc aggregate SLA rule evaluates to passed == true.
        let all_passing = vec![SlaResultEntry {
            metric: "error_rate".to_owned(),
            operator: SlaOperator::Lt,
            threshold: 0.30,
            actual: 0.10,
            passed: true,
        }];
        assert!(compute_final_sla_passed(false, &all_passing));
        assert!(!compute_final_sla_passed(true, &all_passing));

        // 2. Live worker + controller test: server fails the first request (500) so the 1s
        // live SLA monitor triggers abort_on_breach while subsequent requests return 200 OK.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let req_seq = Arc::new(AtomicU64::new(0));
        let req_seq_bg = Arc::clone(&req_seq);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let seq = Arc::clone(&req_seq_bg);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                                let seq_inner = Arc::clone(&seq);
                                async move {
                                    let idx = seq_inner.fetch_add(1, Ordering::AcqRel);
                                    if idx < 6 {
                                        // First wave across all 6 VUs: sleep > VU_FLUSH_INTERVAL (50ms)
                                        // and return 500 so all 6 failures flush immediately at ~80ms.
                                        tokio::time::sleep(Duration::from_millis(80)).await;
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                                .body(Full::new(Bytes::from_static(b"err")))
                                                .expect("resp"),
                                        )
                                    } else if idx < 12 {
                                        // Second wave completes near t=965ms with 200 OK, resetting
                                        // VU last_flush while keeping flushed error_rate = 0.50 > 0.30.
                                        tokio::time::sleep(Duration::from_millis(885)).await;
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from_static(b"ok")))
                                                .expect("resp"),
                                        )
                                    } else {
                                        // Third wave buffers 200 OKs in VuLocalMetrics (<50ms window)
                                        // that flush during shutdown after the 1s tick triggers abort_on_breach.
                                        tokio::time::sleep(Duration::from_millis(5)).await;
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from_static(b"ok")))
                                                .expect("resp"),
                                        )
                                    }
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        let plan = LoadPlanSpec {
            id: "plan-sla-lock".to_owned(),
            name: "SLA Lock Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 6,
                target_rps: None,
                duration_sec: Some(10),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: vec![SlaRuleSpec {
                metric: "error_rate".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 0.30,
                abort_on_breach: true,
            }],
            push_report_to_server: false,
        };
        let project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ping_step("s1")],
            Vec::new(),
        );

        let started = Instant::now();
        let out = run_load_plan(LoadControllerConfig::new(
            project.clone(),
            "plan-sla-lock",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ))
        .await
        .expect("load run completes on abort_on_breach");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "expected prompt abort_on_breach, took {:?}",
            started.elapsed()
        );
        assert!(
            !out.report.sla_passed,
            "sla_passed must remain locked false after abort_on_breach even if trailing VUs flush 200 OK"
        );

        // Also verify LocalLoadWorker::take_slice_sla_aborted records and clears the marker cleanly.
        let (err_port, _hits, _acc, stop_err) =
            spawn_fast_http_server(StatusCode::INTERNAL_SERVER_ERROR, "boom").await;
        let mut worker_project = project;
        worker_project.environments[0].variables[0].default_value =
            Some(format!("http://127.0.0.1:{err_port}"));
        let worker = LocalLoadWorker::new(LocalLoadWorkerConfig::new(
            worker_project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ));
        let (tick_tx, _tick_rx) = mpsc::channel(16);
        let rep = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "sla-marker-slice".to_owned(),
                    plan_id: "plan-sla-lock".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 1,
                    max_vus: 1,
                    target_rps: None,
                    duration_sec: 10,
                    csv_offset: 0,
                    csv_stride: 1,
                },
                tick_tx,
            )
            .await
            .expect("worker slice returns report");
        assert!(worker.take_slice_sla_aborted(&rep.slice_id));
        assert!(!worker.take_slice_sla_aborted(&rep.slice_id));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.code == "runner.load_aborted" && e.en.contains("SLA")));

        let _ = stop_tx.send(true);
        let _ = stop_err.send(true);
    }

    #[tokio::test]
    async fn ramping_unique_once_csv_wakes_parked_vus_immediately_without_waiting_for_deadline() {
        let (port, hits, _acc, stop_srv) =
            spawn_fast_http_server(StatusCode::OK, r#"{"ok":true}"#).await;

        let plan = LoadPlanSpec {
            id: "plan-ramping-unique".to_owned(),
            name: "Ramping UniqueOnce Plan".to_owned(),
            scenario_id: "scn-ping".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::Ramping,
                max_vus: 4,
                target_rps: None,
                duration_sec: None,
                stages: vec![LoadStageSpec {
                    duration_sec: 10,
                    target_rps: None,
                    target_vus: Some(1),
                }],
            },
            datasets: vec![DatasetBindingSpec {
                name: "csv".to_owned(),
                asset_key: "rows_csv".to_owned(),
                sharing_mode: DatasetSharingMode::UniqueOnce,
                has_header: true,
            }],
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };
        let mut project = build_http_load_project(
            format!("http://127.0.0.1:{port}"),
            plan,
            Vec::new(),
            vec![ScenarioStepSpec {
                api_key: Some("Ping".to_owned()),
                ..ping_step("s1")
            }],
            Vec::new(),
        );
        project.apis[0].path = "/ping?id=${csv.id}".to_owned();

        let mut inline_csvs = BTreeMap::new();
        inline_csvs.insert(
            "rows_csv".to_owned(),
            b"id\nrow-1\nrow-2\nrow-3\n".to_vec(),
        );

        let worker = LocalLoadWorker::new(
            LocalLoadWorkerConfig::new(
                project.clone(),
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_inline_csvs(inline_csvs.clone()),
        );
        let (tick_tx, _tick_rx) = mpsc::channel(16);
        let started = Instant::now();
        let report = worker
            .execute_slice(
                WorkSlice {
                    slice_id: "ramp-unique-0".to_owned(),
                    plan_id: "plan-ramping-unique".to_owned(),
                    scenario_id: "scn-ping".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 1,
                    max_vus: 4,
                    target_rps: None,
                    duration_sec: 10,
                    csv_offset: 0,
                    csv_stride: 1,
                },
                tick_tx,
            )
            .await
            .expect("ramping UniqueOnce slice succeeds");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(1500),
            "parked VUs should wake immediately on UniqueOnce exhaustion, took {elapsed:?}"
        );
        assert!(
            report.errors.is_empty(),
            "normal UniqueOnce exhaustion must not record errors: {:?}",
            report.errors
        );
        assert_eq!(report.requests_total, 3);
        assert_eq!(hits.load(Ordering::Relaxed), 3);

        // Also verify run_load_plan computes non-zero avg_rps even on sub-millisecond UniqueOnce runs.
        let started_plan = Instant::now();
        let out = run_load_plan(
            LoadControllerConfig::new(
                project,
                "plan-ramping-unique",
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_inline_csvs(inline_csvs),
        )
        .await
        .expect("run_load_plan ramping UniqueOnce succeeds");
        assert!(started_plan.elapsed() < Duration::from_millis(1500));
        assert_eq!(out.report.summary.total_requests, 3);
        assert!(
            out.report.summary.avg_rps > 0.0,
            "avg_rps should stay positive when total_requests > 0 even for <1ms runs"
        );

        let _ = stop_srv.send(true);
    }

    #[test]
    fn render_fast_http_request_expands_vars_renders_dynamic_keys_and_rejects_cycles() {
        let mut engine = TemplateEngine::new();
        let mut global_headers = BTreeMap::new();
        global_headers.insert(
            "X-${vars.global.hdr_key}".to_owned(),
            "${vars.global.hdr_val}".to_owned(),
        );
        let vars = BTreeMap::new();
        let tmpl_ctx = serde_json::json!({
            "vars": {
                "global": {
                    "hdr_key": "Req-Id",
                    "prefix": "fast",
                    "hdr_val": "${vars.global.prefix}-42"
                }
            }
        });
        let rendered = render_fast_http_request(
            "http://127.0.0.1:9000/api/${vars.global.hdr_val}",
            "",
            &global_headers,
            None,
            None,
            &vars,
            None,
            &tmpl_ctx,
            &mut engine,
        )
        .expect("render_fast_http_request succeeds");
        assert_eq!(rendered.url, "http://127.0.0.1:9000/api/fast-42");
        assert_eq!(
            rendered.headers.get("X-Req-Id").map(String::as_str),
            Some("fast-42")
        );

        let cycle_ctx = serde_json::json!({
            "vars": {
                "global": {
                    "a": "${vars.global.b}",
                    "b": "${vars.global.a}"
                }
            }
        });
        let err = render_fast_http_request(
            "http://127.0.0.1:9000/api/test",
            "",
            &BTreeMap::new(),
            None,
            None,
            &vars,
            None,
            &cycle_ctx,
            &mut engine,
        )
        .expect_err("var cycle must return error");
        assert_eq!(err.code, "template.var_cycle_detected");
    }

    #[test]
    fn non_global_bank_set_secret_is_scrubbed_from_load_errors() {
        let secret = "uat-bank-set-secret-123456";
        let mut vars = BTreeMap::new();
        vars.insert(
            "uat_auth".to_owned(),
            serde_json::json!({
                "api_secret": secret,
                "public_label": "ok"
            }),
        );
        let secret_keys = HashSet::from(["api_secret".to_owned()]);
        let collected = collect_secret_values(&vars, &secret_keys);
        assert_eq!(collected, vec![secret.to_owned()]);

        let raw_err = BilingualError::new(
            "runner.protocol_error",
            format!("请求携带敏感值 {secret} 失败"),
            format!("request failed with {secret}"),
        );
        let scrubbed = scrub_error_with_secrets(raw_err, &collected);
        assert!(!scrubbed.zh.contains(secret));
        assert!(!scrubbed.en.contains(secret));
        assert!(scrubbed.zh.contains("[REDACTED]"));
        assert!(scrubbed.en.contains("[REDACTED]"));
    }

    #[test]
    fn fast_http_extract_honors_target_set_slug_and_static_short_circuit() {
        assert!(!fast_http_needs_template(
            "http://127.0.0.1:9000/ping",
            &BTreeMap::from([("X-Static".to_owned(), "1".to_owned())]),
            Some(r#"{"ok":true}"#),
        ));
        assert!(fast_http_needs_template(
            "http://127.0.0.1:9000/${vars.global.path}",
            &BTreeMap::new(),
            None,
        ));
        assert!(fast_http_needs_template(
            "http://127.0.0.1:9000/ping",
            &BTreeMap::new(),
            Some("http_get('https://example.com')"),
        ));

        let resp = KeepAliveHttpResponse {
            view: StepResponseView {
                status_code: Some(200),
                grpc_status: None,
                latency_ms: 1.0,
                headers: BTreeMap::new(),
                body_text: r#"{"tok":"abc"}"#.to_owned(),
                body_json: Some(serde_json::json!({ "tok": "abc" })),
            },
            latency_us: 1000,
            bytes_sent: 10,
            bytes_received: 13,
        };
        let rules = vec![simmock_protocol::ExtractRuleSpec {
            var: "tok".to_owned(),
            source: "jsonpath".to_owned(),
            expr: "$.tok".to_owned(),
            target_set_slug: Some("uat".to_owned()),
        }];
        let mut vu_vars = BTreeMap::new();
        let mut engine = TemplateEngine::new();
        let mut metrics = VuLocalMetrics::new();
        assert!(handle_fast_http_result(
            Ok(resp),
            1000,
            &rules,
            &[],
            false,
            &mut vu_vars,
            &BTreeMap::new(),
            &mut engine,
            &[],
            &mut metrics,
        ));
        assert_eq!(
            vu_vars
                .get("uat")
                .and_then(Value::as_object)
                .and_then(|m| m.get("tok")),
            Some(&serde_json::json!("abc"))
        );
        assert!(!vu_vars.contains_key("tok"));
    }
}
