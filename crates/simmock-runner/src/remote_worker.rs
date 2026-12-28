//! Pure-Rust HTTP/2 gRPC distributed load worker, server, and lossless cluster orchestrator.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::join_all;
use futures_util::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use prost::Message as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use simmock_protocol::{
    validate_project_secrets, LoadReportEnvelope, LoadReportSummary, LoadTimeseriesPoint,
    SimMockProjectEnvelope, SlaRuleSpec, LOAD_REPORT_FORMAT,
};
use simmock_template::{BilingualError, OutboundCaller, OutboundContext, OutboundPolicy};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::{self, sanitize_ascii, scrub_secret};
use crate::grpc::{
    collect_grpc_body_and_trailers, decode_grpc_frames, default_grpc_status_from_http,
    encode_grpc_frame, resolve_socket_addrs, unbracket_host,
};
use crate::http_client::{collect_headers, default_rustls_client_config, DEFAULT_HTTP_TIMEOUT_MS};
use crate::load_engine::{
    compute_final_sla_passed, encode_hdr_histogram_b64, evaluate_sla_rules,
    histogram_to_latency_summary, merge_hdr_histograms_b64, sanitize_finite,
    validate_load_profile, validate_sla_rules, LoadControllerConfig, LoadRunOutput,
    LocalLoadWorker, LocalLoadWorkerConfig, SlaMetricsSnapshot,
};
use crate::scenario::{detect_main_bank_ops, ScenarioExecutor, ScenarioRunConfig};
use crate::secrets::SecretProvider;
use crate::sql_connector::clamp_pool_max_connections;
use crate::worker::{FinalWorkerReport, LoadWorker, MetricsTick, ScenarioPhase, WorkSlice};

/// Versionless HTTP/2 gRPC path for streaming slice execution.
pub const WORKER_SERVICE_EXECUTE_PATH: &str = "/simmock.worker.LoadWorkerService/ExecuteSlice";

/// Versionless HTTP/2 gRPC path for cooperative slice cancellation.
pub const WORKER_SERVICE_STOP_PATH: &str = "/simmock.worker.LoadWorkerService/StopSlice";

/// Versionless HTTP/2 gRPC path for worker health/capacity inspection.
pub const WORKER_SERVICE_HEALTH_PATH: &str = "/simmock.worker.LoadWorkerService/Health";

/// Hard ceiling (16 MiB) for a single length-prefixed gRPC frame exchanged with a worker.
pub const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum gRPC wire envelope bytes including the 5-byte length-prefix header.
const MAX_GRPC_WIRE_BYTES: usize = MAX_GRPC_FRAME_BYTES.saturating_add(5);

const MAX_PENDING_STOPS: usize = 256;
const REMOTE_WORKER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REMOTE_WORKER_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const REMOTE_WORKER_STOP_TIMEOUT: Duration = Duration::from_secs(5);

const GRPC_MESSAGE_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'%').add(b'\r').add(b'\n');

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

struct ChannelStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ChannelStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct ExecuteSliceRequestMsg {
    #[prost(string, tag = "1")]
    project_json: String,
    #[prost(string, tag = "2")]
    slice_json: String,
    #[prost(string, tag = "3")]
    initial_vars_json: String,
    #[prost(string, tag = "4")]
    sla_rules_json: String,
    #[prost(string, tag = "5")]
    proto_sources_json: String,
    #[prost(map = "string, bytes", tag = "6")]
    inline_csvs: HashMap<String, Vec<u8>>,
    #[prost(uint64, tag = "7")]
    request_timeout_ms: u64,
    #[prost(uint32, tag = "8")]
    max_bank_connections: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ExecuteSliceEventMsg {
    #[prost(string, tag = "1")]
    tick_json: String,
    #[prost(string, tag = "2")]
    final_report_json: String,
    #[prost(string, tag = "3")]
    error_json: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StopSliceRequestMsg {
    #[prost(string, tag = "1")]
    slice_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StopSliceResponseMsg {
    #[prost(bool, tag = "1")]
    stopped: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HealthRequestMsg {}

#[derive(Clone, PartialEq, prost::Message)]
struct HealthResponseMsg {
    #[prost(bool, tag = "1")]
    ready: bool,
    #[prost(uint32, tag = "2")]
    active_slices: u32,
}

struct FailClosedSecretProvider;

#[async_trait::async_trait]
impl SecretProvider for FailClosedSecretProvider {
    async fn get_secret(&self, _secret_ref: &str) -> Result<Option<String>, BilingualError> {
        Ok(None)
    }
}

/// Sanitized runtime payload dispatched from controller to a remote [`GrpcRemoteWorker`].
#[derive(Debug, Clone)]
pub struct RemoteWorkerRuntimeContext {
    /// Target project contract validated to contain zero secret values.
    pub project: SimMockProjectEnvelope,
    /// Post-setup initial variables (secret keys stripped).
    pub initial_vars: BTreeMap<String, Value>,
    /// Plan SLA rules (evaluated globally by controller; forwarded for symmetry).
    pub sla_rules: Vec<SlaRuleSpec>,
    /// Inline compiled `.proto` sources required by scenario gRPC steps.
    pub proto_sources: BTreeMap<String, String>,
    /// Inline CSV dataset byte buffers keyed by asset path/key.
    pub inline_csvs: BTreeMap<String, Vec<u8>>,
    /// Per-request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Clamped DB connection limit per datasource (`1..=32`).
    pub max_bank_connections: u32,
}

impl RemoteWorkerRuntimeContext {
    /// Builds a sanitized context, enforcing zero leaked secrets inside `project`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `project` violates zero-secret invariants.
    pub fn sanitized(
        project: SimMockProjectEnvelope,
        mut initial_vars: BTreeMap<String, Value>,
        sla_rules: Vec<SlaRuleSpec>,
        proto_sources: BTreeMap<String, String>,
        inline_csvs: BTreeMap<String, Vec<u8>>,
        request_timeout_ms: u64,
        max_bank_connections: u32,
    ) -> Result<Self, BilingualError> {
        validate_project_secrets(&project)?;
        for set in &project.bank.sets {
            for bank_var in &set.variables {
                if bank_var.is_secret {
                    initial_vars.remove(bank_var.key.trim());
                    let name = bank_var.name.trim();
                    if !name.is_empty() {
                        initial_vars.remove(name);
                    }
                }
            }
        }
        for env in &project.environments {
            for env_var in &env.variables {
                if env_var.is_secret {
                    initial_vars.remove(env_var.key.trim());
                }
            }
        }
        Ok(Self {
            project,
            initial_vars,
            sla_rules,
            proto_sources,
            inline_csvs,
            request_timeout_ms: if request_timeout_ms == 0 {
                DEFAULT_HTTP_TIMEOUT_MS
            } else {
                request_timeout_ms
            },
            max_bank_connections: clamp_pool_max_connections(max_bank_connections),
        })
    }
}

/// Configuration for a [`GrpcRemoteWorker`] client instance.
#[derive(Clone)]
pub struct RemoteWorkerConfig {
    /// Base HTTP/HTTPS gRPC endpoint URL (for example `http://127.0.0.1:50051`).
    pub endpoint: String,
    /// Outbound SSRF/loopback policy enforced before dialing the worker endpoint.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// Optional shared Bearer token sent in `authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Sanitized runtime context sent with `ExecuteSlice`.
    pub context: RemoteWorkerRuntimeContext,
}

impl std::fmt::Debug for RemoteWorkerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteWorkerConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl RemoteWorkerConfig {
    /// Creates a new [`RemoteWorkerConfig`].
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        outbound_policy: Arc<dyn OutboundPolicy>,
        context: RemoteWorkerRuntimeContext,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            outbound_policy,
            auth_token: None,
            context,
        }
    }

    /// Attaches an optional Bearer authentication token.
    #[must_use]
    pub fn with_auth_token(mut self, token: impl Into<Option<String>>) -> Self {
        self.auth_token = token.into().filter(|t| !t.trim().is_empty());
        self
    }
}

/// Endpoint descriptor used by [`run_distributed_remote_load_plan`].
#[derive(Clone, Serialize, Deserialize)]
pub struct RemoteWorkerEndpoint {
    /// Base HTTP/HTTPS gRPC endpoint URL (for example `http://127.0.0.1:50051`).
    pub url: String,
    /// Optional shared Bearer authentication token.
    pub auth_token: Option<String>,
}

impl std::fmt::Debug for RemoteWorkerEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteWorkerEndpoint")
            .field("url", &self.url)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl RemoteWorkerEndpoint {
    /// Creates a new endpoint descriptor without authentication token.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            auth_token: None,
        }
    }

    /// Attaches a Bearer authentication token.
    #[must_use]
    pub fn with_auth_token(mut self, token: impl Into<Option<String>>) -> Self {
        self.auth_token = token.into().filter(|t| !t.trim().is_empty());
        self
    }
}

/// Remote [`LoadWorker`] communicating with [`GrpcRemoteWorkerServer`] over HTTP/2 gRPC.
#[derive(Clone, Debug)]
pub struct GrpcRemoteWorker {
    config: RemoteWorkerConfig,
    tls_config: Arc<rustls::ClientConfig>,
}

impl GrpcRemoteWorker {
    /// Creates a new [`GrpcRemoteWorker`].
    #[must_use]
    pub fn new(config: RemoteWorkerConfig) -> Self {
        Self {
            config,
            tls_config: default_rustls_client_config(),
        }
    }

    fn scrub(&self, err: BilingualError) -> BilingualError {
        scrub_bilingual_error(err, self.config.auth_token.as_deref())
    }

    async fn validate_and_connect(
        &self,
        rpc_path: &str,
    ) -> Result<(Url, hyper::client::conn::http2::SendRequest<Full<Bytes>>), BilingualError> {
        let base = Url::parse(self.config.endpoint.trim()).map_err(|e| {
            self.scrub(error::invalid_url(
                format!("无效的远程 Worker URL `{}`: {e}", self.config.endpoint),
                format!(
                    "invalid remote worker URL `{}`: {e}",
                    sanitize_ascii(&self.config.endpoint)
                ),
            ))
        })?;
        if !matches!(base.scheme(), "http" | "https") {
            return Err(self.scrub(error::invalid_url(
                format!("远程 Worker URL 仅支持 http/https，收到 `{}`", base.scheme()),
                format!(
                    "remote worker URL only supports http/https, got `{}`",
                    sanitize_ascii(base.scheme())
                ),
            )));
        }

        let target = base.join(rpc_path.trim_start_matches('/')).map_err(|e| {
            self.scrub(error::invalid_url(
                format!("无法拼接 Worker RPC 路径 `{rpc_path}`: {e}"),
                format!("failed to join worker RPC path `{}`: {e}", sanitize_ascii(rpc_path)),
            ))
        })?;

        let ctx = OutboundContext {
            caller: Some(OutboundCaller::LoadWorker),
            local_mock_port: None,
            hop_count: 0,
        };
        let checked_addrs = self
            .config
            .outbound_policy
            .resolve_and_check_url(&target, &ctx)
            .await
            .map_err(|e| self.scrub(BilingualError::from(e)))?;

        let host_str = target
            .host_str()
            .ok_or_else(|| self.scrub(error::invalid_url("Worker URL 缺少主机名", "worker URL missing host")))?;
        let port = target
            .port_or_known_default()
            .ok_or_else(|| self.scrub(error::invalid_url("Worker URL 缺少有效端口", "worker URL missing port")))?;

        let connect_fut = async {
            let addrs = match checked_addrs {
                Some(addrs) => addrs,
                None => resolve_socket_addrs(&target, host_str, port).await?,
            };
            let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|e| {
                error::connect_failed(
                    format!("连接远程 Worker `{host_str}:{port}` 失败: {e}"),
                    format!("failed to connect remote worker `{host_str}:{port}`: {e}"),
                )
            })?;

            if target.scheme() == "https" {
                let server_name =
                    ServerName::try_from(unbracket_host(host_str).to_owned()).map_err(|e| {
                        error::invalid_url(
                            format!("无效的 TLS 服务器名 `{host_str}`: {e}"),
                            format!("invalid TLS server name `{}`: {e}", sanitize_ascii(host_str)),
                        )
                    })?;
                let connector = TlsConnector::from(Arc::clone(&self.tls_config));
                let tls_stream = connector.connect(server_name, tcp_stream).await.map_err(|e| {
                    error::connect_failed(
                        format!("远程 Worker TLS 握手失败: {e}"),
                        format!("remote worker TLS handshake failed: {e}"),
                    )
                })?;
                let (sender, conn) =
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .handshake(TokioIo::new(tls_stream))
                        .await
                        .map_err(|e| {
                            error::connect_failed(
                                format!("远程 Worker HTTP/2 握手失败: {e}"),
                                format!("remote worker HTTP/2 handshake failed: {e}"),
                            )
                        })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(sender)
            } else {
                let (sender, conn) =
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .handshake(TokioIo::new(tcp_stream))
                        .await
                        .map_err(|e| {
                            error::connect_failed(
                                format!("远程 Worker HTTP/2 握手失败: {e}"),
                                format!("remote worker HTTP/2 handshake failed: {e}"),
                            )
                        })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(sender)
            }
        };

        let sender = tokio::time::timeout(REMOTE_WORKER_CONNECT_TIMEOUT, connect_fut)
            .await
            .map_err(|_| {
                self.scrub(error::timeout(
                    format!("连接远程 Worker `{host_str}:{port}` 超时"),
                    format!("connecting to remote worker `{host_str}:{port}` timed out"),
                ))
            })?
            .map_err(|e| self.scrub(e))?;

        Ok((target, sender))
    }

    fn build_request(&self, target: &Url, framed_body: Vec<u8>) -> Result<Request<Full<Bytes>>, BilingualError> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(target.as_str())
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        if let Some(tok) = &self.config.auth_token {
            let hv = HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|e| {
                self.scrub(error::protocol_error(
                    format!("无效的 Worker 鉴权令牌头: {e}"),
                    format!("invalid worker auth header: {e}"),
                ))
            })?;
            builder = builder.header("authorization", hv);
        }
        builder.body(Full::new(Bytes::from(framed_body))).map_err(|e| {
            self.scrub(error::protocol_error(
                format!("构造远程 Worker gRPC 请求失败: {e}"),
                format!("failed to build remote worker request: {e}"),
            ))
        })
    }

    async fn send_grpc_unary(
        &self,
        rpc_path: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, BilingualError> {
        if payload.len() > MAX_GRPC_FRAME_BYTES {
            return Err(self.scrub(error::body_too_large(MAX_GRPC_FRAME_BYTES, payload.len())));
        }
        let framed = encode_grpc_frame(payload);
        let timeout_res = tokio::time::timeout(REMOTE_WORKER_BODY_TIMEOUT, async {
            let (target, mut sender) = self.validate_and_connect(rpc_path).await?;
            let req = self.build_request(&target, framed)?;
            let resp = sender.send_request(req).await.map_err(|e| {
                self.scrub(error::protocol_error(
                    format!("发送 gRPC 请求 `{rpc_path}` 失败: {e}"),
                    format!(
                        "failed to send gRPC request `{}`: {e}",
                        sanitize_ascii(rpc_path)
                    ),
                ))
            })?;
            let http_status = resp.status().as_u16();
            let resp_headers = collect_headers(resp.headers());
            validate_grpc_response_preamble(http_status, &resp_headers)
                .map_err(|e| self.scrub(e))?;
            let (body, trailers) =
                collect_grpc_body_and_trailers(resp.into_body(), MAX_GRPC_WIRE_BYTES)
                    .await
                    .map_err(|e| self.scrub(e))?;
            check_grpc_status(http_status, &resp_headers, &trailers)
                .map_err(|e| self.scrub(e))?;
            let frames = decode_grpc_frames_bounded(&body, MAX_GRPC_FRAME_BYTES)
                .map_err(|e| self.scrub(e))?;
            frames.into_iter().next().ok_or_else(|| {
                self.scrub(error::grpc_decode_failed(
                    "gRPC 一元响应缺少帧",
                    "unary gRPC response missing frame",
                ))
            })
        })
        .await;

        match timeout_res {
            Ok(inner) => inner,
            Err(_) => Err(self.scrub(error::timeout(
                format!("调用远程 Worker `{rpc_path}` 超时"),
                format!("remote worker `{}` RPC timed out", sanitize_ascii(rpc_path)),
            ))),
        }
    }

    /// Probes `/simmock.worker.LoadWorkerService/Health`, returning `(ready, active_slices)`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if transport, auth, or protobuf decoding fails.
    pub async fn health(&self) -> Result<(bool, u32), BilingualError> {
        let payload = HealthRequestMsg {}.encode_to_vec();
        let first = self
            .send_grpc_unary(WORKER_SERVICE_HEALTH_PATH, &payload)
            .await?;
        let msg = HealthResponseMsg::decode(&first[..]).map_err(|e| {
            self.scrub(error::grpc_decode_failed(
                format!("解码健康检查响应失败: {e}"),
                format!("failed to decode health response: {e}"),
            ))
        })?;
        Ok((msg.ready, msg.active_slices))
    }
}

#[async_trait::async_trait]
impl LoadWorker for GrpcRemoteWorker {
    async fn execute_slice(
        &self,
        slice: WorkSlice,
        on_tick: mpsc::Sender<MetricsTick>,
    ) -> Result<FinalWorkerReport, BilingualError> {
        let req_msg = ExecuteSliceRequestMsg {
            project_json: serde_json::to_string(&self.config.context.project).map_err(|e| {
                error::protocol_error(
                    format!("序列化项目契约失败: {e}"),
                    format!("failed to serialize project envelope: {e}"),
                )
            })?,
            slice_json: serde_json::to_string(&slice).map_err(|e| {
                error::protocol_error(
                    format!("序列化压测切片失败: {e}"),
                    format!("failed to serialize work slice: {e}"),
                )
            })?,
            initial_vars_json: serde_json::to_string(&self.config.context.initial_vars)
                .map_err(|e| {
                    error::protocol_error(
                        format!("序列化初始变量失败: {e}"),
                        format!("failed to serialize initial vars: {e}"),
                    )
                })?,
            sla_rules_json: serde_json::to_string(&self.config.context.sla_rules).map_err(|e| {
                error::protocol_error(
                    format!("序列化 SLA 规则失败: {e}"),
                    format!("failed to serialize SLA rules: {e}"),
                )
            })?,
            proto_sources_json: serde_json::to_string(&self.config.context.proto_sources)
                .map_err(|e| {
                    error::protocol_error(
                        format!("序列化 proto 源码失败: {e}"),
                        format!("failed to serialize proto sources: {e}"),
                    )
                })?,
            inline_csvs: self
                .config
                .context
                .inline_csvs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            request_timeout_ms: self.config.context.request_timeout_ms,
            max_bank_connections: self.config.context.max_bank_connections,
        };

        let payload = req_msg.encode_to_vec();
        if payload.len() > MAX_GRPC_FRAME_BYTES {
            return Err(error::body_too_large(MAX_GRPC_FRAME_BYTES, payload.len()));
        }
        let framed = encode_grpc_frame(&payload);

        let (target, mut sender) = self
            .validate_and_connect(WORKER_SERVICE_EXECUTE_PATH)
            .await?;
        let req = self.build_request(&target, framed)?;
        let resp = sender.send_request(req).await.map_err(|e| {
            let err = error::protocol_error(
                format!("发送 ExecuteSlice 请求失败: {e}"),
                format!("failed to send ExecuteSlice request: {e}"),
            );
            scrub_bilingual_error(err, self.config.auth_token.as_deref())
        })?;

        let http_status = resp.status().as_u16();
        let resp_headers = collect_headers(resp.headers());
        validate_grpc_response_preamble(http_status, &resp_headers).map_err(|e| self.scrub(e))?;
        let mut body = resp.into_body();
        let mut buffer = Vec::new();
        let mut trailers_map = BTreeMap::new();
        let mut final_report: Option<FinalWorkerReport> = None;

        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|e| {
                self.scrub(error::protocol_error(
                    format!("读取 Worker 流式帧失败: {e}"),
                    format!("failed to read worker stream frame: {e}"),
                ))
            })?;

            match frame.into_data() {
                Ok(data) => {
                    if buffer.len().saturating_add(data.len()) > MAX_GRPC_WIRE_BYTES * 2 {
                        return Err(self.scrub(error::body_too_large(
                            MAX_GRPC_WIRE_BYTES * 2,
                            buffer.len().saturating_add(data.len()),
                        )));
                    }
                    buffer.extend_from_slice(&data);

                    while let Some(raw_msg) = try_pop_grpc_frame(&mut buffer, MAX_GRPC_FRAME_BYTES)
                        .map_err(|e| self.scrub(e))?
                    {
                        let ev = ExecuteSliceEventMsg::decode(&raw_msg[..]).map_err(|e| {
                            self.scrub(error::grpc_decode_failed(
                                format!("解码 Worker 事件失败: {e}"),
                                format!("failed to decode worker event: {e}"),
                            ))
                        })?;

                        if !ev.error_json.is_empty() {
                            if let Ok(parsed_err) =
                                serde_json::from_str::<BilingualError>(&ev.error_json)
                            {
                                return Err(self.scrub(parsed_err));
                            }
                            return Err(self.scrub(error::load_aborted(
                                ev.error_json.clone(),
                                sanitize_ascii(&ev.error_json),
                            )));
                        }
                        if !ev.tick_json.is_empty() {
                            if let Ok(tick) = serde_json::from_str::<MetricsTick>(&ev.tick_json) {
                                let _ = on_tick.try_send(tick);
                            }
                        }
                        if !ev.final_report_json.is_empty() {
                            let report: FinalWorkerReport =
                                serde_json::from_str(&ev.final_report_json).map_err(|e| {
                                    self.scrub(error::grpc_decode_failed(
                                        format!("解析 Worker FinalReport 失败: {e}"),
                                        format!("failed to parse worker final report: {e}"),
                                    ))
                                })?;
                            final_report = Some(report);
                        }
                    }
                }
                Err(non_data) => {
                    if let Ok(trailers) = non_data.into_trailers() {
                        for (k, v) in collect_headers(&trailers) {
                            trailers_map.insert(k, v);
                        }
                    }
                }
            }
        }

        if !buffer.is_empty() {
            return Err(self.scrub(error::grpc_decode_failed(
                format!("Worker 流结束时残留 {} 字节未完整 gRPC 帧", buffer.len()),
                format!(
                    "worker stream ended with {} trailing incomplete gRPC bytes",
                    buffer.len()
                ),
            )));
        }

        check_grpc_status(http_status, &resp_headers, &trailers_map).map_err(|e| self.scrub(e))?;

        final_report.ok_or_else(|| {
            self.scrub(error::load_aborted(
                "远程 Worker 正常结束但未返回 FinalWorkerReport",
                "remote worker stream completed without returning FinalWorkerReport",
            ))
        })
    }

    async fn stop_slice(&self, slice_id: &str) -> Result<(), BilingualError> {
        let payload = StopSliceRequestMsg {
            slice_id: slice_id.to_owned(),
        }
        .encode_to_vec();
        let first = self
            .send_grpc_unary(WORKER_SERVICE_STOP_PATH, &payload)
            .await?;
        let _ = StopSliceResponseMsg::decode(&first[..]).map_err(|e| {
            self.scrub(error::grpc_decode_failed(
                format!("解码 StopSlice 响应失败: {e}"),
                format!("failed to decode StopSlice response: {e}"),
            ))
        })?;
        Ok(())
    }
}

/// Configuration for [`GrpcRemoteWorkerServer`].
#[derive(Clone)]
pub struct RemoteWorkerServerConfig {
    /// Outbound policy applied to load requests executed by this worker.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// Optional secret provider (controller strips secrets; defaults to fail-closed).
    pub secret_provider: Arc<dyn SecretProvider>,
    /// Optional shared Bearer token required on incoming gRPC calls.
    pub auth_token: Option<String>,
    /// Optional asset root directory on this worker node.
    pub asset_root: Option<PathBuf>,
    /// Optional SQLite root directory on this worker node.
    pub sqlite_root: Option<PathBuf>,
}

impl std::fmt::Debug for RemoteWorkerServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteWorkerServerConfig")
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl RemoteWorkerServerConfig {
    /// Creates a new [`RemoteWorkerServerConfig`] with fail-closed local secrets.
    #[must_use]
    pub fn new(outbound_policy: Arc<dyn OutboundPolicy>) -> Self {
        Self {
            outbound_policy,
            secret_provider: Arc::new(FailClosedSecretProvider),
            auth_token: None,
            asset_root: None,
            sqlite_root: None,
        }
    }

    /// Requires a shared Bearer token on every gRPC RPC.
    #[must_use]
    pub fn with_auth_token(mut self, token: impl Into<Option<String>>) -> Self {
        self.auth_token = token.into().filter(|t| !t.trim().is_empty());
        self
    }

    /// Sets custom asset root path on worker.
    #[must_use]
    pub fn with_asset_root(mut self, asset_root: impl Into<Option<PathBuf>>) -> Self {
        self.asset_root = asset_root.into();
        self
    }

    /// Sets custom SQLite root path on worker.
    #[must_use]
    pub fn with_sqlite_root(mut self, sqlite_root: impl Into<Option<PathBuf>>) -> Self {
        self.sqlite_root = sqlite_root.into();
        self
    }
}

/// Running handle returned by [`GrpcRemoteWorkerServer::bind`].
pub struct RemoteWorkerServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<()>,
}

impl RemoteWorkerServerHandle {
    /// Actual bound socket address (useful when binding port `0`).
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Cleanly stops accepting new connections and waits for listener exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
    }
}

#[derive(Default)]
struct WorkerSliceRegistry {
    active: HashMap<String, Arc<LocalLoadWorker>>,
    pending_stops: HashSet<String>,
}

#[derive(Clone)]
struct WorkerServerState {
    config: RemoteWorkerServerConfig,
    slices: Arc<Mutex<WorkerSliceRegistry>>,
}

/// Standalone HTTP/2 gRPC server hosting [`LocalLoadWorker`] execution for distributed load tests.
pub struct GrpcRemoteWorkerServer;

impl GrpcRemoteWorkerServer {
    /// Binds an HTTP/2 gRPC listener on `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if TCP socket binding fails.
    pub async fn bind(
        addr: SocketAddr,
        config: RemoteWorkerServerConfig,
    ) -> Result<RemoteWorkerServerHandle, BilingualError> {
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            error::mock_bind_failed(
                format!("绑定远程 gRPC Worker 地址 `{addr}` 失败: {e}"),
                format!("failed to bind remote gRPC worker on `{addr}`: {e}"),
            )
        })?;
        let actual_addr = listener.local_addr().map_err(|e| {
            error::mock_bind_failed(
                format!("读取 Worker 本地监听地址失败: {e}"),
                format!("failed to query worker local address: {e}"),
            )
        })?;

        let state = Arc::new(WorkerServerState {
            config,
            slices: Arc::new(Mutex::new(WorkerSliceRegistry::default())),
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let join_handle = tokio::spawn(async move {
            let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        let running: Vec<(String, Arc<LocalLoadWorker>)> = {
                            let guard = state.slices.lock().await;
                            guard
                                .active
                                .iter()
                                .map(|(sid, w)| (sid.clone(), Arc::clone(w)))
                                .collect()
                        };
                        let stop_futs = running.into_iter().map(|(sid, w)| async move {
                            let _ = tokio::time::timeout(
                                REMOTE_WORKER_STOP_TIMEOUT,
                                w.stop_slice(&sid),
                            )
                            .await;
                        });
                        join_all(stop_futs).await;
                        let _ = conn_shutdown_tx.send(true);
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let state_clone = Arc::clone(&state);
                        let mut shutdown_watch = conn_shutdown_rx.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_worker_grpc_request(Arc::clone(&state_clone), req)
                            });
                            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(io, svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = &mut conn => {}
                                _ = shutdown_watch.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(2),
                                        conn,
                                    ).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(RemoteWorkerServerHandle {
            addr: actual_addr,
            shutdown_tx: Some(shutdown_tx),
            join_handle,
        })
    }
}

async fn handle_worker_grpc_request(
    state: Arc<WorkerServerState>,
    req: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    if !authorize_bearer_header(req.headers(), state.config.auth_token.as_deref()) {
        return Ok(grpc_unary_error_response(16, "UNAUTHENTICATED"));
    }

    if req.method() != Method::POST {
        return Ok(grpc_unary_error_response(12, "HTTP POST required for gRPC"));
    }

    let path = req.uri().path().to_owned();
    let body_bytes = match tokio::time::timeout(
        REMOTE_WORKER_BODY_TIMEOUT,
        read_bounded_incoming(req.into_body(), MAX_GRPC_WIRE_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(err)) => {
            let status = if err.code == "runner.body_too_large" { 8 } else { 3 };
            return Ok(grpc_unary_error_response(status, &err.en));
        }
        Err(_) => {
            return Ok(grpc_unary_error_response(4, "request body read timed out"));
        }
    };

    let frames = match decode_grpc_frames_bounded(&body_bytes, MAX_GRPC_FRAME_BYTES) {
        Ok(f) => f,
        Err(err) => return Ok(grpc_unary_error_response(3, &err.en)),
    };
    let Some(first_frame) = frames.into_iter().next() else {
        return Ok(grpc_unary_error_response(3, "missing gRPC request frame"));
    };

    let resp = match path.as_str() {
        WORKER_SERVICE_HEALTH_PATH => {
            if HealthRequestMsg::decode(&first_frame[..]).is_err() {
                grpc_unary_error_response(3, "invalid Health request protobuf")
            } else {
                let active_slices = u32::try_from(state.slices.lock().await.active.len())
                    .unwrap_or(u32::MAX);
                let msg = HealthResponseMsg {
                    ready: true,
                    active_slices,
                };
                grpc_unary_ok_response(&msg.encode_to_vec())
            }
        }
        WORKER_SERVICE_STOP_PATH => {
            let Ok(req_msg) = StopSliceRequestMsg::decode(&first_frame[..]) else {
                return Ok(grpc_unary_error_response(3, "invalid StopSlice request"));
            };
            let worker = {
                let mut guard = state.slices.lock().await;
                if let Some(w) = guard.active.get(&req_msg.slice_id) {
                    Some(Arc::clone(w))
                } else {
                    if guard.pending_stops.len() >= MAX_PENDING_STOPS {
                        guard.pending_stops.clear();
                    }
                    guard.pending_stops.insert(req_msg.slice_id.clone());
                    None
                }
            };
            let stopped = if let Some(w) = worker {
                let _ = w.stop_slice(&req_msg.slice_id).await;
                true
            } else {
                false
            };
            grpc_unary_ok_response(&StopSliceResponseMsg { stopped }.encode_to_vec())
        }
        WORKER_SERVICE_EXECUTE_PATH => handle_execute_slice_rpc(state, &first_frame).await,
        _ => grpc_unary_error_response(12, "unknown LoadWorkerService method"),
    };

    Ok(resp)
}

async fn handle_execute_slice_rpc(
    state: Arc<WorkerServerState>,
    frame_bytes: &[u8],
) -> Response<BoxBody> {
    let Ok(req_msg) = ExecuteSliceRequestMsg::decode(frame_bytes) else {
        return grpc_unary_error_response(3, "invalid ExecuteSliceRequest protobuf");
    };
    let Ok(project) = serde_json::from_str::<SimMockProjectEnvelope>(&req_msg.project_json) else {
        return grpc_unary_error_response(3, "invalid project_json");
    };
    if let Err(err) = validate_project_secrets(&project) {
        return grpc_unary_error_response(3, &err.en);
    }
    let Ok(slice) = serde_json::from_str::<WorkSlice>(&req_msg.slice_json) else {
        return grpc_unary_error_response(3, "invalid slice_json");
    };
    let Ok(initial_vars) =
        serde_json::from_str::<BTreeMap<String, Value>>(&req_msg.initial_vars_json)
    else {
        return grpc_unary_error_response(3, "invalid initial_vars_json");
    };
    let Ok(sla_rules) = serde_json::from_str::<Vec<SlaRuleSpec>>(&req_msg.sla_rules_json) else {
        return grpc_unary_error_response(3, "invalid sla_rules_json");
    };
    let Ok(proto_sources) =
        serde_json::from_str::<BTreeMap<String, String>>(&req_msg.proto_sources_json)
    else {
        return grpc_unary_error_response(3, "invalid proto_sources_json");
    };

    if state.config.asset_root.is_none() {
        if let Some(plan) = project.load_plans.iter().find(|p| p.id == slice.plan_id) {
            for binding in &plan.datasets {
                let has_inline = req_msg.inline_csvs.contains_key(&binding.asset_key)
                    || req_msg.inline_csvs.contains_key(&binding.name);
                if !has_inline {
                    return grpc_unary_error_response(
                        3,
                        &format!(
                            "missing inline CSV dataset `{}` when worker asset_root is unset",
                            sanitize_ascii(&binding.asset_key)
                        ),
                    );
                }
            }
        }
    }

    let worker_cfg = LocalLoadWorkerConfig::new(
        project,
        Arc::clone(&state.config.outbound_policy),
        Arc::clone(&state.config.secret_provider),
    )
    .with_proto_sources(proto_sources)
    .with_inline_csvs(req_msg.inline_csvs.into_iter().collect())
    .with_asset_root(state.config.asset_root.clone())
    .with_sqlite_root(state.config.sqlite_root.clone())
    .with_initial_vars(initial_vars)
    .with_sla_rules(sla_rules)
    .with_request_timeout_ms(req_msg.request_timeout_ms.max(1))
    .with_max_bank_connections(clamp_pool_max_connections(req_msg.max_bank_connections));

    let worker = Arc::new(LocalLoadWorker::new(worker_cfg));
    let slice_id = slice.slice_id.clone();
    let pre_stopped = {
        let mut guard = state.slices.lock().await;
        if guard.active.contains_key(&slice_id) {
            return grpc_unary_error_response(6, "slice_id is already running on this worker");
        }
        let pre_stopped = guard.pending_stops.remove(&slice_id);
        guard.active.insert(slice_id.clone(), Arc::clone(&worker));
        pre_stopped
    };
    if pre_stopped {
        let _ = worker.stop_slice(&slice_id).await;
    }

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(128);
    let state_cleanup = Arc::clone(&state);

    tokio::spawn(async move {
        let (tick_tx, mut tick_rx) = mpsc::channel::<MetricsTick>(128);
        let tx_ticks = tx.clone();
        let tick_forwarder = tokio::spawn(async move {
            while let Some(tick) = tick_rx.recv().await {
                if let Ok(tick_json) = serde_json::to_string(&tick) {
                    let msg = ExecuteSliceEventMsg {
                        tick_json,
                        final_report_json: String::new(),
                        error_json: String::new(),
                    };
                    let framed = encode_grpc_frame(&msg.encode_to_vec());
                    if tx_ticks.send(Ok(Frame::data(Bytes::from(framed)))).await.is_err() {
                        break;
                    }
                }
            }
        });

        let disconnect_worker = Arc::clone(&worker);
        let disconnect_sid = slice_id.clone();
        let tx_closed = tx.clone();
        let disconnect_watcher = tokio::spawn(async move {
            tx_closed.closed().await;
            let _ = disconnect_worker.stop_slice(&disconnect_sid).await;
        });

        let exec_res = worker.execute_slice(slice, tick_tx).await;
        disconnect_watcher.abort();
        let _ = disconnect_watcher.await;
        let _ = tick_forwarder.await;

        state_cleanup.slices.lock().await.active.remove(&slice_id);

        let mut trailers = HeaderMap::new();
        match exec_res {
            Ok(report) => {
                if let Ok(final_report_json) = serde_json::to_string(&report) {
                    let msg = ExecuteSliceEventMsg {
                        tick_json: String::new(),
                        final_report_json,
                        error_json: String::new(),
                    };
                    let framed = encode_grpc_frame(&msg.encode_to_vec());
                    let _ = tx.send(Ok(Frame::data(Bytes::from(framed)))).await;
                    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
                } else {
                    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("13"));
                    trailers.insert(
                        HeaderName::from_static("grpc-message"),
                        HeaderValue::from_static("failed to serialize FinalWorkerReport"),
                    );
                }
            }
            Err(err) => {
                if let Ok(error_json) = serde_json::to_string(&err) {
                    let msg = ExecuteSliceEventMsg {
                        tick_json: String::new(),
                        final_report_json: String::new(),
                        error_json,
                    };
                    let framed = encode_grpc_frame(&msg.encode_to_vec());
                    let _ = tx.send(Ok(Frame::data(Bytes::from(framed)))).await;
                }
                trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("2"));
                let encoded_msg = utf8_percent_encode(&err.en, GRPC_MESSAGE_ENCODE_SET).to_string();
                if let Ok(hv) = HeaderValue::from_str(&encoded_msg) {
                    trailers.insert(HeaderName::from_static("grpc-message"), hv);
                }
            }
        }
        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
    });

    let body = BodyExt::boxed(StreamBody::new(ChannelStream(rx)));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

/// Orchestrates `setup_steps` -> parallel execution across `workers` -> lossless HDR histogram
/// merge -> guaranteed `teardown_steps`.
///
/// # Errors
///
/// Returns [`BilingualError`] if `workers` is empty, plan/profile/SLA validation fails, `setup_steps`
/// fails, or any worker fails fatally.
pub async fn run_distributed_load_plan(
    config: LoadControllerConfig,
    workers: Vec<Arc<dyn LoadWorker>>,
) -> Result<LoadRunOutput, BilingualError> {
    if workers.is_empty() {
        return Err(error::load_config_invalid(
            "分布式压测至少需要 1 个 Worker 节点",
            "distributed load plan requires at least 1 worker",
        ));
    }

    run_distributed_inner(config, move |_| Ok(workers)).await
}

/// Orchestrates `setup_steps` once on the controller -> builds `N` [`GrpcRemoteWorker`] clients
/// carrying sanitized post-setup variables -> parallel execution & lossless HDR histogram merge ->
/// guaranteed `teardown_steps`.
///
/// # Errors
///
/// Returns [`BilingualError`] if `endpoints` is empty, URLs fail outbound policy, or execution fails.
/// Checks whether a project contains `is_secret = true` variables with locally resolved values
/// that will be stripped/isolated when dispatching work to remote gRPC workers.
pub async fn detect_distributed_secret_isolation_warnings(
    project: &SimMockProjectEnvelope,
    active_env_slug: Option<&str>,
    secret_provider: &dyn SecretProvider,
) -> Vec<BilingualError> {
    let mut isolated_refs: Vec<String> = Vec::new();
    let code = Some(project.project.code.as_str());

    let selected_env = active_env_slug
        .and_then(|slug| project.environments.iter().find(|e| e.slug == slug))
        .or_else(|| project.environments.iter().find(|e| e.is_default))
        .or_else(|| project.environments.first());
    if let Some(env) = selected_env {
        for var in &env.variables {
            if var.is_secret {
                let sref = simmock_protocol::env_secret_ref("project", code, &env.slug, &var.key);
                if matches!(secret_provider.get_secret(&sref).await, Ok(Some(v)) if !v.is_empty()) {
                    isolated_refs.push(format!("env.{}.{}", env.slug, var.key));
                }
            }
        }
    }

    for set in &project.bank.sets {
        for var in &set.variables {
            if var.is_secret {
                let sref =
                    simmock_protocol::bank_set_secret_ref("project", code, &set.slug, &var.key);
                if matches!(secret_provider.get_secret(&sref).await, Ok(Some(v)) if !v.is_empty()) {
                    isolated_refs.push(format!("bank.{}.{}", set.slug, var.key));
                }
            }
        }
    }

    if isolated_refs.is_empty() {
        return Vec::new();
    }
    let joined = isolated_refs.join(", ");
    vec![BilingualError::new(
        "runner.distributed_secrets_isolated",
        format!(
            "检测到项目包含已解析的本地密钥变量（{joined}）；远程 Worker 默认隔离密钥且不会接收本地明文值"
        ),
        format!(
            "Detected locally resolved secret variables ({joined}); remote workers isolate secrets by default and will not receive local plaintext values"
        ),
    )]
}

pub async fn run_distributed_remote_load_plan(
    config: LoadControllerConfig,
    endpoints: &[RemoteWorkerEndpoint],
) -> Result<LoadRunOutput, BilingualError> {
    if endpoints.is_empty() {
        return Err(error::load_config_invalid(
            "启用分布式远端压测时至少需要 1 个 Worker 地址",
            "distributed remote load plan requires at least 1 endpoint",
        ));
    }

    let env_slug = config
        .project
        .load_plans
        .iter()
        .find(|p| p.id == config.plan_id)
        .map(|p| p.target_env_slug.as_str());
    let warnings = detect_distributed_secret_isolation_warnings(
        &config.project,
        env_slug,
        config.secret_provider.as_ref(),
    )
    .await;
    for warning in &warnings {
        let notice = serde_json::json!({
            "level": "warning",
            "code": warning.code,
            "zh": warning.zh,
            "en": warning.en,
        });
        eprintln!("{notice}");
    }

    let policy = Arc::clone(&config.outbound_policy);
    let project_stripped = config.project.clone();
    let sla_rules = config
        .project
        .load_plans
        .iter()
        .find(|p| p.id == config.plan_id)
        .map(|p| p.sla_rules.clone())
        .unwrap_or_default();
    let proto_sources = config.proto_sources.clone();
    let inline_csvs = config.inline_csvs.clone();
    let request_timeout_ms = config.request_timeout_ms;
    let max_bank_connections = config.max_bank_connections;
    let endpoints_owned = endpoints.to_vec();

    run_distributed_inner(config, move |worker_initial_vars| {
        let ctx = RemoteWorkerRuntimeContext::sanitized(
            project_stripped,
            worker_initial_vars,
            sla_rules,
            proto_sources,
            inline_csvs,
            request_timeout_ms,
            max_bank_connections,
        )?;
        let mut built: Vec<Arc<dyn LoadWorker>> = Vec::with_capacity(endpoints_owned.len());
        for ep in endpoints_owned {
            let wcfg = RemoteWorkerConfig::new(ep.url, Arc::clone(&policy), ctx.clone())
                .with_auth_token(ep.auth_token);
            built.push(Arc::new(GrpcRemoteWorker::new(wcfg)));
        }
        Ok(built)
    })
    .await
}

async fn run_distributed_inner<F>(
    config: LoadControllerConfig,
    build_workers: F,
) -> Result<LoadRunOutput, BilingualError>
where
    F: FnOnce(BTreeMap<String, Value>) -> Result<Vec<Arc<dyn LoadWorker>>, BilingualError>,
{
    let plan = config
        .project
        .load_plans
        .iter()
        .find(|p| p.id == config.plan_id)
        .ok_or_else(|| {
            error::load_config_invalid(
                format!("未找到标识为 `{}` 的压测计划", config.plan_id),
                format!("load plan `{}` not found", sanitize_ascii(&config.plan_id)),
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
                format!("压测计划引用的场景 `{}` 不存在", plan.scenario_id),
                format!(
                    "scenario `{}` referenced by load plan not found",
                    sanitize_ascii(&plan.scenario_id)
                ),
            )
        })?
        .clone();

    if scenario.main_steps.is_empty() {
        return Err(error::load_config_invalid(
            format!("场景 `{}` 的 main_steps 不能为空", scenario.id),
            format!(
                "scenario `{}` main_steps must not be empty",
                sanitize_ascii(&scenario.id)
            ),
        ));
    }

    let duration_sec = validate_load_profile(&plan.profile)?;
    validate_sla_rules(&plan.sla_rules)?;
    validate_project_secrets(&config.project)?;

    let main_bank_ops = detect_main_bank_ops(&scenario, &config.project);
    let clamped_bank_conns = clamp_pool_max_connections(config.max_bank_connections);

    let mut exec_cfg = ScenarioRunConfig::new(
        config.project.clone(),
        Arc::clone(&config.outbound_policy),
        Arc::clone(&config.secret_provider),
    )
    .with_caller(OutboundCaller::LoadWorker)
    .with_local_mock_port(config.local_mock_port)
    .with_proto_sources(config.proto_sources.clone())
    .with_max_bank_connections(clamped_bank_conns)
    .with_default_timeout_ms(config.request_timeout_ms);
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
    let (mut vars, secret_keys) = executor.init_variables(&scenario).await?;
    let empty_extra = BTreeMap::new();
    let started_at = chrono::Utc::now().to_rfc3339();

    let setup_results = executor
        .run_phase(
            ScenarioPhase::Setup,
            &scenario.setup_steps,
            &mut vars,
            &empty_extra,
            true,
        )
        .await;

    if let Some(failed_setup) = setup_results.iter().find(|r| !r.passed) {
        let _ = executor
            .run_phase(
                ScenarioPhase::Teardown,
                &scenario.teardown_steps,
                &mut vars,
                &empty_extra,
                false,
            )
            .await;
        executor.close().await;
        return Err(failed_setup.error.clone().unwrap_or_else(|| {
            error::scenario_failed(
                format!("压测前置步骤 `{}` 执行失败", failed_setup.step_id),
                format!(
                    "load setup step `{}` failed",
                    sanitize_ascii(&failed_setup.step_id)
                ),
            )
        }));
    }

    let mut worker_initial_vars = vars.clone();
    for secret_key in &secret_keys {
        worker_initial_vars.remove(secret_key);
    }

    let workers = match build_workers(worker_initial_vars) {
        Ok(w) => w,
        Err(err) => {
            let _ = executor
                .run_phase(
                    ScenarioPhase::Teardown,
                    &scenario.teardown_steps,
                    &mut vars,
                    &empty_extra,
                    false,
                )
                .await;
            executor.close().await;
            return Err(err);
        }
    };

    let worker_count = u32::try_from(workers.len()).unwrap_or(u32::MAX).max(1);
    let total_vus = plan.profile.max_vus.max(1);
    let base_vus = (total_vus / worker_count).max(1);
    let rem_vus = total_vus % worker_count;
    let split_rps = plan
        .profile
        .target_rps
        .map(|r| (r as f64) / f64::from(worker_count));

    let mut slices = Vec::with_capacity(workers.len());
    for i in 0..workers.len() {
        let idx_u32 = u32::try_from(i).unwrap_or(0);
        let max_vus = if total_vus >= worker_count {
            base_vus + u32::from(idx_u32 < rem_vus)
        } else {
            u32::from(idx_u32 < total_vus).max(1)
        };
        slices.push(WorkSlice {
            slice_id: format!("{}-slice-{idx_u32}", plan.id),
            plan_id: plan.id.clone(),
            scenario_id: scenario.id.clone(),
            target_env_slug: plan.target_env_slug.clone(),
            worker_index: idx_u32,
            total_workers: worker_count,
            max_vus,
            target_rps: split_rps,
            duration_sec,
            csv_offset: u64::from(idx_u32),
            csv_stride: u64::from(worker_count),
        });
    }

    let (tick_tx, mut tick_rx) = mpsc::channel::<MetricsTick>(256);
    let user_tick_tx = config.on_tick.clone();
    let collector_handle = tokio::spawn(async move {
        // Group ticks per (slice_id, second) and roll up across workers per second.
        let mut per_sec: BTreeMap<u64, BTreeMap<String, MetricsTick>> = BTreeMap::new();
        while let Some(tick) = tick_rx.recv().await {
            let second = ((tick.elapsed_ms.saturating_add(500)) / 1000).max(1);
            per_sec
                .entry(second)
                .or_default()
                .insert(tick.slice_id.clone(), tick.clone());
            if let Some(tx) = &user_tick_tx {
                let _ = tx.try_send(tick);
            }
        }

        let mut points = Vec::with_capacity(per_sec.len());
        let mut peak_rps = 0.0_f64;
        let mut prev_failed = 0_u64;
        for (second, slice_map) in per_sec {
            let mut sum_rps = 0.0_f64;
            let mut sum_vus = 0_u32;
            let mut sum_failed = 0_u64;
            let mut max_p99 = 0.0_f64;
            for tick in slice_map.values() {
                sum_rps += tick.rps;
                sum_vus = sum_vus.saturating_add(tick.active_vus);
                sum_failed = sum_failed.saturating_add(tick.requests_failed);
                max_p99 = max_p99.max(tick.p99_ms);
            }
            peak_rps = peak_rps.max(sum_rps);
            let window_errors = sum_failed.saturating_sub(prev_failed);
            prev_failed = sum_failed;
            points.push(LoadTimeseriesPoint {
                second,
                rps: sanitize_finite(sum_rps),
                active_vus: sum_vus,
                errors: window_errors,
                p99_ms: sanitize_finite(max_p99),
            });
        }
        (points, peak_rps)
    });

    if config.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        drop(tick_tx);
        let _ = collector_handle.await;
        let _ = executor
            .run_phase(
                ScenarioPhase::Teardown,
                &scenario.teardown_steps,
                &mut vars,
                &empty_extra,
                false,
            )
            .await;
        executor.close().await;
        return Err(error::load_aborted(
            "压测在启动分布式切片前已取消",
            "distributed load aborted before starting worker slices",
        ));
    }

    let cancel_targets: Vec<(Arc<dyn LoadWorker>, String)> = workers
        .iter()
        .cloned()
        .zip(slices.iter().map(|s| s.slice_id.clone()))
        .collect();
    let cancel_targets_watch = cancel_targets.clone();
    let cancel_forwarder = config.cancel_rx.map(|mut rx| {
        tokio::spawn(async move {
            if *rx.borrow() {
                stop_all_slices_concurrent(&cancel_targets_watch).await;
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    stop_all_slices_concurrent(&cancel_targets_watch).await;
                    break;
                }
            }
        })
    });

    let mut join_set = JoinSet::new();
    let worker_total = workers.len();
    for (worker, slice) in workers.into_iter().zip(slices) {
        let tx_clone = tick_tx.clone();
        join_set.spawn(async move { worker.execute_slice(slice, tx_clone).await });
    }
    drop(tick_tx);

    let mut worker_reports = Vec::with_capacity(worker_total);
    let mut first_err: Option<BilingualError> = None;
    let mut cancelled_siblings = false;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(report)) => worker_reports.push(report),
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                if !cancelled_siblings {
                    cancelled_siblings = true;
                    stop_all_slices_concurrent(&cancel_targets).await;
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(error::load_aborted(
                        format!("分布式 Worker 任务异常退出: {join_err}"),
                        format!("distributed worker task panicked: {join_err}"),
                    ));
                }
                if !cancelled_siblings {
                    cancelled_siblings = true;
                    stop_all_slices_concurrent(&cancel_targets).await;
                }
            }
        }
    }

    if let Some(cf) = cancel_forwarder {
        cf.abort();
    }
    let (timeseries_1s, collected_peak_rps) = collector_handle
        .await
        .unwrap_or_else(|_| (Vec::new(), 0.0));

    let teardown_results = executor
        .run_phase(
            ScenarioPhase::Teardown,
            &scenario.teardown_steps,
            &mut vars,
            &empty_extra,
            false,
        )
        .await;
    executor.close().await;

    if let Some(err) = first_err {
        return Err(err);
    }

    let ended_at = chrono::Utc::now().to_rfc3339();
    let total_requests: u64 = worker_reports.iter().map(|r| r.requests_total).sum();
    let failed_requests: u64 = worker_reports.iter().map(|r| r.requests_failed).sum();
    let max_duration_ms = worker_reports
        .iter()
        .map(|r| r.duration_ms)
        .max()
        .unwrap_or(1)
        .max(1);
    let error_rate = if total_requests > 0 {
        sanitize_finite((failed_requests as f64) / (total_requests as f64))
    } else {
        0.0
    };
    let avg_rps = if total_requests > 0 {
        sanitize_finite((total_requests as f64) / ((max_duration_ms as f64) / 1000.0))
    } else {
        0.0
    };
    let peak_rps = sanitize_finite(collected_peak_rps.max(avg_rps));

    let b64_list: Vec<String> = worker_reports
        .iter()
        .filter(|r| !r.histogram_snapshot_b64.is_empty())
        .map(|r| r.histogram_snapshot_b64.clone())
        .collect();
    let refs: Vec<&str> = b64_list.iter().map(String::as_str).collect();
    let merged_hist = merge_hdr_histograms_b64(&refs)?;
    let merged_b64 = if merged_hist.is_empty() {
        String::new()
    } else {
        encode_hdr_histogram_b64(&merged_hist)?
    };
    let latency_ms = histogram_to_latency_summary(&merged_hist);

    let mut error_breakdown = BTreeMap::new();
    for report in &worker_reports {
        for err in &report.errors {
            *error_breakdown.entry(err.code.clone()).or_insert(0) += 1;
        }
    }

    let sla_snapshot = SlaMetricsSnapshot {
        total_requests,
        failed_requests,
        error_rate,
        avg_rps,
        peak_rps,
        latency_ms: latency_ms.clone(),
    };
    let sla_results = evaluate_sla_rules(&plan.sla_rules, &sla_snapshot)?;
    let sla_passed = compute_final_sla_passed(false, &sla_results);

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
            total_requests,
            success_requests: total_requests.saturating_sub(failed_requests),
            failed_requests,
            avg_rps,
            peak_rps,
            latency_ms,
            error_breakdown,
        },
        sla_passed,
        sla_results,
        timeseries_1s,
        hdr_histogram_b64: (!merged_b64.is_empty()).then_some(merged_b64),
    };

    Ok(LoadRunOutput {
        report,
        main_bank_ops,
        setup_results,
        teardown_results,
    })
}

fn authorize_bearer_header(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(exp) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(raw) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let trimmed = raw.trim();
    let Some((scheme, token)) = trimmed.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return false;
    }
    constant_time_str_eq(token.trim(), exp)
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    let mut diff: u8 = 0;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn stop_all_slices_concurrent(targets: &[(Arc<dyn LoadWorker>, String)]) {
    let futs = targets.iter().map(|(w, sid)| {
        let w = Arc::clone(w);
        let sid = sid.clone();
        async move {
            let _ = tokio::time::timeout(REMOTE_WORKER_STOP_TIMEOUT, w.stop_slice(&sid)).await;
        }
    });
    join_all(futs).await;
}

fn is_grpc_content_type(headers: &BTreeMap<String, String>) -> bool {
    headers
        .get("content-type")
        .is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("application/grpc"))
}

fn validate_grpc_response_preamble(
    http_status: u16,
    headers: &BTreeMap<String, String>,
) -> Result<(), BilingualError> {
    if let Some(status_raw) = headers.get("grpc-status") {
        if let Ok(code) = status_raw.trim().parse::<u32>() {
            if code != 0 {
                return check_grpc_status(http_status, headers, &BTreeMap::new());
            }
        }
    }
    if http_status != 200 || (headers.contains_key("content-type") && !is_grpc_content_type(headers))
    {
        if http_status == 200 {
            let ct = headers.get("content-type").map(String::as_str).unwrap_or("");
            return Err(error::protocol_error(
                format!("远程 Worker 返回非 gRPC Content-Type: `{ct}`"),
                format!(
                    "remote worker returned non-gRPC content-type: `{}`",
                    sanitize_ascii(ct)
                ),
            ));
        }
        return check_grpc_status(http_status, headers, &BTreeMap::new());
    }
    Ok(())
}

fn decode_grpc_frames_bounded(
    bytes: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<Vec<u8>>, BilingualError> {
    let mut offset = 0usize;
    while offset + 5 <= bytes.len() {
        let len = u32::from_be_bytes([
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
        ]) as usize;
        if len > max_frame_bytes {
            return Err(error::body_too_large(max_frame_bytes, len));
        }
        offset = offset.saturating_add(5).saturating_add(len);
        if offset > bytes.len() {
            break;
        }
    }
    decode_grpc_frames(bytes)
}

fn try_pop_grpc_frame(
    buffer: &mut Vec<u8>,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, BilingualError> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    let compressed = buffer[0];
    if compressed != 0 {
        return Err(error::grpc_decode_failed(
            format!("不支持压缩 gRPC 帧（标志位 {compressed}）"),
            format!("compressed gRPC frames unsupported (flag={compressed})"),
        ));
    }
    let len = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if len > max_frame_bytes {
        return Err(error::body_too_large(max_frame_bytes, len));
    }
    if buffer.len() < 5 + len {
        return Ok(None);
    }
    let msg = buffer[5..5 + len].to_vec();
    buffer.drain(0..5 + len);
    Ok(Some(msg))
}

async fn read_bounded_incoming(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, BilingualError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            error::protocol_error(
                format!("读取请求体失败: {e}"),
                format!("failed to read request body: {e}"),
            )
        })?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(error::body_too_large(
                    max_bytes,
                    out.len().saturating_add(data.len()),
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn scrub_bilingual_error(err: BilingualError, secret: Option<&str>) -> BilingualError {
    BilingualError::new(
        err.code,
        scrub_secret(&err.zh, secret),
        sanitize_ascii(&scrub_secret(&err.en, secret)),
    )
}

fn check_grpc_status(
    http_status: u16,
    headers: &BTreeMap<String, String>,
    trailers: &BTreeMap<String, String>,
) -> Result<(), BilingualError> {
    let status = trailers
        .get("grpc-status")
        .or_else(|| headers.get("grpc-status"))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or_else(|| default_grpc_status_from_http(http_status));
    if status == 0 {
        return Ok(());
    }
    let msg = trailers
        .get("grpc-message")
        .or_else(|| headers.get("grpc-message"))
        .cloned()
        .unwrap_or_else(|| format!("grpc-status={status}"));
    Err(error::load_aborted(
        format!("远程 Worker 返回 gRPC 错误状态 {status}: {msg}"),
        format!(
            "remote worker returned gRPC error status {status}: {}",
            sanitize_ascii(&msg)
        ),
    ))
}

fn grpc_unary_ok_response(payload: &[u8]) -> Response<BoxBody> {
    let framed = encode_grpc_frame(payload);
    let mut trailers = HeaderMap::new();
    trailers.insert(HeaderName::from_static("grpc-status"), HeaderValue::from_static("0"));
    let items: Vec<Result<Frame<Bytes>, Infallible>> = vec![
        Ok(Frame::data(Bytes::from(framed))),
        Ok(Frame::trailers(trailers)),
    ];
    let body = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(items)));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

fn grpc_unary_error_response(grpc_status: u32, grpc_message: &str) -> Response<BoxBody> {
    let mut trailers = HeaderMap::new();
    if let Ok(sv) = HeaderValue::from_str(&grpc_status.to_string()) {
        trailers.insert(HeaderName::from_static("grpc-status"), sv);
    }
    let encoded = utf8_percent_encode(grpc_message, GRPC_MESSAGE_ENCODE_SET).to_string();
    if let Ok(mv) = HeaderValue::from_str(&encoded) {
        trailers.insert(HeaderName::from_static("grpc-message"), mv);
    }
    let items: Vec<Result<Frame<Bytes>, Infallible>> = vec![Ok(Frame::trailers(trailers))];
    let body = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(items)));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_frame_decoder_rejects_oversized_and_validates_bearer_constant_time() {
        let len_be = (u32::try_from(MAX_GRPC_FRAME_BYTES + 1).expect("u32")).to_be_bytes();
        let mut buf = vec![0u8, len_be[0], len_be[1], len_be[2], len_be[3], 1, 2, 3];
        let err = try_pop_grpc_frame(&mut buf, MAX_GRPC_FRAME_BYTES).expect_err("oversized rejected");
        assert_eq!(err.code, "runner.body_too_large");

        // Maximum payload size (16 MiB) + 5-byte gRPC header must fit within MAX_GRPC_WIRE_BYTES.
        assert_eq!(MAX_GRPC_WIRE_BYTES, MAX_GRPC_FRAME_BYTES + 5);

        let mut hdr_map = HeaderMap::new();
        hdr_map.insert("authorization", HeaderValue::from_static("Bearer cluster-tok-123"));
        assert!(authorize_bearer_header(&hdr_map, Some("cluster-tok-123")));
        assert!(!authorize_bearer_header(&hdr_map, Some("cluster-tok-124")));
        assert!(!authorize_bearer_header(&hdr_map, Some("cluster-tok-12")));
        assert!(!authorize_bearer_header(&HeaderMap::new(), Some("cluster-tok-123")));
    }

    #[test]
    fn sanitized_context_strips_secret_variables_from_initial_vars() {
        use simmock_protocol::{
            BankSpec, BankVariableSetSpec, BankVariableSpec, EnvVariableSpec, EnvironmentScope,
            EnvironmentSpec, ProjectMeta, PROJECT_FORMAT,
        };

        let project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-07T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "sec-test".to_owned(),
                name: "Sec Test".to_owned(),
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
                variables: vec![
                    EnvVariableSpec {
                        key: "API_SECRET".to_owned(),
                        default_value: None,
                        is_secret: true,
                        description: String::new(),
                    },
                    EnvVariableSpec {
                        key: "PUBLIC_FLAG".to_owned(),
                        default_value: Some("ok".to_owned()),
                        is_secret: false,
                        description: String::new(),
                    },
                ],
            }],
            apis: Vec::new(),
            bank: BankSpec {
                sets: vec![BankVariableSetSpec {
                    slug: "global".to_owned(),
                    name: "Global".to_owned(),
                    description: String::new(),
                    is_builtin: true,
                    variables: vec![BankVariableSpec {
                        key: "db_pwd".to_owned(),
                        name: "DB_PASS".to_owned(),
                        value: None,
                        is_secret: true,
                        source: String::new(),
                        description: None,
                    }],
                    operations: Vec::new(),
                }],
                ..BankSpec::default()
            },
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let mut initial_vars = BTreeMap::new();
        initial_vars.insert("API_SECRET".to_owned(), Value::String("leaked-1".to_owned()));
        initial_vars.insert("DB_PASS".to_owned(), Value::String("leaked-2".to_owned()));
        initial_vars.insert("db_pwd".to_owned(), Value::String("leaked-3".to_owned()));
        initial_vars.insert("PUBLIC_FLAG".to_owned(), Value::String("ok".to_owned()));

        let ctx = RemoteWorkerRuntimeContext::sanitized(
            project,
            initial_vars,
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            0,
            0,
        )
        .expect("sanitized context builds");

        assert!(!ctx.initial_vars.contains_key("API_SECRET"));
        assert!(!ctx.initial_vars.contains_key("DB_PASS"));
        assert!(!ctx.initial_vars.contains_key("db_pwd"));
        assert_eq!(
            ctx.initial_vars.get("PUBLIC_FLAG"),
            Some(&Value::String("ok".to_owned()))
        );
    }

    #[test]
    fn non_grpc_http_error_response_preamble_fails_before_frame_decode() {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "text/html; charset=utf-8".to_owned());
        let err = validate_grpc_response_preamble(404, &headers)
            .expect_err("404 HTML must fail before frame decoding");
        assert!(err.en.contains("gRPC error status 12"), "got: {}", err.en);
    }

    #[tokio::test]
    async fn distributed_preflight_warns_when_local_secret_exists() {
        use simmock_protocol::{
            BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, ProjectMeta,
            PROJECT_FORMAT,
        };
        struct OneSecretProvider;

        #[async_trait::async_trait]
        impl SecretProvider for OneSecretProvider {
            async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
                if secret_ref == "project/dist-warn/env/dev/API_SECRET" {
                    Ok(Some("super-secret-value".to_owned()))
                } else {
                    Ok(None)
                }
            }
        }

        let project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "dist-warn".to_owned(),
                name: "Dist Warn".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "dev".to_owned(),
                name: "Dev".to_owned(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "API_SECRET".to_owned(),
                    default_value: None,
                    is_secret: true,
                    description: String::new(),
                }],
            }],
            apis: Vec::new(),
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let warnings = detect_distributed_secret_isolation_warnings(
            &project,
            Some("dev"),
            &OneSecretProvider,
        )
        .await;
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "runner.distributed_secrets_isolated");
        assert!(warnings[0].en.contains("env.dev.API_SECRET"));
        assert!(!warnings[0].en.contains("super-secret-value"));
    }
}
