//! Single-port multi-protocol dynamic mock server (HTTP, GraphQL, SSE, WebSocket, and gRPC).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use rand::Rng;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use simmock_matcher::{
    evaluate_rule, evaluate_ws_message, lookup_case_insensitive, match_graphql, match_grpc,
    match_sse, match_stub, match_ws_handshake, resolve_sse_resume, CompiledRoutes, GraphQlRequest,
    GraphQlStubRule, GrpcRequest, GrpcStubRule, MatchMode, MatchOperator, MatchRequest,
    PredicateRule, RouteCandidate, RouteRequest, SseRequest, SseStubRule, StubCandidate,
    WsFrameMessage, WsHandshakeRequest, WsHandshakeRule, WsMessageRule, WsRulesConfig,
};
use simmock_protocol::{
    bank_set_secret_ref, bank_var_symbol, env_secret_ref, ApiSpec, AssetKind, AssetManifestEntry,
    BankOperationSpec, BankOperationType, ExampleStub, GrpcCallType, ProtocolKind,
    ScenarioStepKind, ScenarioStepSpec, SimMockProjectEnvelope, SseEventSpec, WsFrameSpec,
    WsFrameType, WsRulesSpec,
};
use simmock_template::{
    build_template_context, extract_client_ip_from_headers, mock_error_json, parse_request_body,
    resolve_error_locale_from_headers, BilingualError, GuardedHttpClient, OutboundCaller,
    OutboundPolicy, TemplateEngine, TemplateRequestContext, VarExpandOptions,
    SIMMOCK_ERROR_CODE_HEADER,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use url::Url;

use crate::error;
use crate::grpc::{
    decode_grpc_frames, encode_grpc_frame, grpc_status_code, DynamicProtoRegistry,
};
use crate::http_client::{
    collect_headers, RunnerHttpClient, RunnerHttpRequest, RunnerHttpTransport,
    DEFAULT_MAX_RESPONSE_BYTES,
};
use crate::secrets::SecretProvider;

pub(crate) type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const TRAFFIC_PREVIEW_MAX_CHARS: usize = 4096;
pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const GRPC_MESSAGE_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'%').add(b'\r').add(b'\n');

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static RECORDED_SEQ: AtomicU64 = AtomicU64::new(1);

/// Origin of the response served by the single-port mock server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MockMatchSource {
    /// Served directly from a matched local stub example.
    Stub,
    /// Forwarded to an upstream server via passthrough proxy.
    Proxy,
    /// No route or stub matched and no upstream proxy handled the request.
    Miss,
}

/// Real-time traffic telemetry event emitted for every request served by [`MockServerHandle`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MockTrafficEvent {
    /// Unique event identifier.
    pub id: String,
    /// Local port the mock server was listening on.
    pub port: u16,
    /// Detected wire protocol for the request.
    pub protocol: ProtocolKind,
    /// Request method (`GET`, `POST`, etc.).
    pub method: String,
    /// Request path.
    pub path: String,
    /// Response status code (`101` for WebSocket upgrades, `200` for gRPC HTTP/2).
    pub status_code: u16,
    /// Request handling latency in milliseconds.
    pub latency_ms: f64,
    /// Whether the response came from a stub, upstream proxy, or miss.
    pub match_source: MockMatchSource,
    /// Matched API route key, if any.
    pub matched_api_key: Option<String>,
    /// Matched stub example name, if any.
    pub matched_example_name: Option<String>,
    /// Lowercased request headers/metadata.
    pub request_headers: BTreeMap<String, String>,
    /// Lowercased response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Truncated UTF-8 preview of the request payload.
    pub request_preview: String,
    /// Truncated UTF-8 preview of the response payload.
    pub response_preview: String,
    /// RFC-3339 UTC timestamp when the event was recorded.
    pub timestamp_utc: String,
}

/// Stub entry auto-recorded during an upstream proxy passthrough miss.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecordedStubEntry {
    /// Wire protocol of the recorded endpoint.
    pub protocol: ProtocolKind,
    /// Request method.
    pub method: String,
    /// Normalized request path.
    pub path: String,
    /// Canonical API route key (`METHOD:/path`).
    pub api_key: String,
    /// Recorded [`ExampleStub`] (`is_recorded == true`).
    pub example: ExampleStub,
    /// RFC-3339 UTC timestamp when the stub was recorded.
    pub recorded_at_utc: String,
}

/// Startup configuration for [`MockServerHandle`].
#[derive(Clone)]
pub struct MockServerConfig {
    /// Local socket address to bind (defaults to `127.0.0.1:0`).
    pub bind_addr: SocketAddr,
    /// Project envelope containing routes, stubs, environments, and proxy rules.
    pub project: SimMockProjectEnvelope,
    /// Host-injected outbound network security policy.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// In-memory `.proto` sources compiled into [`DynamicProtoRegistry`].
    pub proto_sources: BTreeMap<String, String>,
    /// Optional workspace root directory for external static assets.
    pub asset_root: Option<PathBuf>,
    /// Optional in-memory static assets keyed by `asset_key` or `relative_path`.
    pub inline_assets: BTreeMap<String, Vec<u8>>,
    /// Optional bounded channel receiving live [`MockTrafficEvent`] telemetry via `try_send`.
    pub traffic_tx: Option<mpsc::Sender<MockTrafficEvent>>,
    /// Optional active environment slug overriding the default `is_default` environment.
    pub active_env_slug: Option<String>,
    /// Optional runtime secret provider injected into mock request resolution when enabled.
    pub secrets: Option<Arc<dyn SecretProvider>>,
    /// Enables per-request secret resolution via `secrets` (default `false` for security isolation).
    pub resolve_mock_secrets: bool,
    /// Allows `is_write = true` DB/Redis steps during Mock pre/post pipelines (default `false`).
    pub allow_write_steps: bool,
}

impl fmt::Debug for MockServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("project_code", &self.project.project.code)
            .field("proto_sources_count", &self.proto_sources.len())
            .field("asset_root", &self.asset_root)
            .field("inline_assets_count", &self.inline_assets.len())
            .field("has_traffic_tx", &self.traffic_tx.is_some())
            .field("active_env_slug", &self.active_env_slug)
            .field("has_secrets", &self.secrets.is_some())
            .field("resolve_mock_secrets", &self.resolve_mock_secrets)
            .field("allow_write_steps", &self.allow_write_steps)
            .finish_non_exhaustive()
    }
}

impl MockServerConfig {
    /// Creates a [`MockServerConfig`] bound to `127.0.0.1:0` with default options.
    #[must_use]
    pub fn new(project: SimMockProjectEnvelope, outbound_policy: Arc<dyn OutboundPolicy>) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            project,
            outbound_policy,
            proto_sources: BTreeMap::new(),
            asset_root: None,
            inline_assets: BTreeMap::new(),
            traffic_tx: None,
            active_env_slug: None,
            secrets: None,
            resolve_mock_secrets: false,
            allow_write_steps: false,
        }
    }

    /// Overrides the local TCP bind address.
    #[must_use]
    pub const fn with_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr = bind_addr;
        self
    }

    /// Supplies in-memory `.proto` sources compiled for dynamic gRPC mock serving.
    #[must_use]
    pub fn with_proto_sources(mut self, proto_sources: BTreeMap<String, String>) -> Self {
        self.proto_sources = proto_sources;
        self
    }

    /// Configures an optional workspace root directory for external static assets.
    #[must_use]
    pub fn with_asset_root(mut self, asset_root: impl Into<PathBuf>) -> Self {
        self.asset_root = Some(asset_root.into());
        self
    }

    /// Supplies in-memory static assets keyed by `asset_key` or `relative_path`.
    #[must_use]
    pub fn with_inline_assets(mut self, inline_assets: BTreeMap<String, Vec<u8>>) -> Self {
        self.inline_assets = inline_assets;
        self
    }

    /// Attaches a non-blocking [`MockTrafficEvent`] telemetry sender.
    #[must_use]
    pub fn with_traffic_tx(mut self, traffic_tx: mpsc::Sender<MockTrafficEvent>) -> Self {
        self.traffic_tx = Some(traffic_tx);
        self
    }

    /// Selects the active environment slug used for `${env.*}` template resolution.
    #[must_use]
    pub fn with_active_env(mut self, slug: impl Into<String>) -> Self {
        self.active_env_slug = Some(slug.into());
        self
    }

    /// Injects a runtime [`SecretProvider`] for Mock request execution.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretProvider>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Enables or disables resolving secret variables during Mock requests (default `false`).
    #[must_use]
    pub const fn with_resolve_mock_secrets(mut self, enabled: bool) -> Self {
        self.resolve_mock_secrets = enabled;
        self
    }

    /// Enables or disables executing `is_write = true` DB/Redis steps during Mock requests (default `false`).
    #[must_use]
    pub const fn with_allow_write_steps(mut self, enabled: bool) -> Self {
        self.allow_write_steps = enabled;
        self
    }
}

#[derive(Debug)]
struct CompiledProtocolTable {
    routes: CompiledRoutes,
    api_indices: BTreeMap<String, usize>,
    display_keys: BTreeMap<String, String>,
}

impl CompiledProtocolTable {
    fn from_apis(apis: &[ApiSpec], protocol: ProtocolKind) -> Self {
        let mut candidates = Vec::new();
        let mut api_indices = BTreeMap::new();
        let mut display_keys = BTreeMap::new();

        for (idx, api) in apis.iter().enumerate() {
            if api.protocol != protocol {
                continue;
            }
            let base_key = canonical_api_key(api);
            let route_key = if api_indices.contains_key(&base_key) {
                format!("{base_key}#{idx}")
            } else {
                base_key.clone()
            };
            let method = {
                let trimmed = api.method.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            };
            candidates.push(RouteCandidate {
                api_key: route_key.clone(),
                match_type: api.match_type,
                priority: api.priority,
                sort_order: api.sort_order,
                method,
                pattern: Some(api.path.clone()),
            });
            api_indices.insert(route_key.clone(), idx);
            display_keys.insert(route_key, base_key);
        }

        Self {
            routes: CompiledRoutes::new(&candidates),
            api_indices,
            display_keys,
        }
    }
}

#[derive(Debug)]
pub(crate) struct CompiledProjectSnapshot {
    project: SimMockProjectEnvelope,
    pub(crate) normalized_base_path: String,
    active_env_slug: String,
    active_env: serde_json::Map<String, Value>,
    bank_vars: BTreeMap<String, Value>,
    http_table: CompiledProtocolTable,
    graphql_table: CompiledProtocolTable,
    sse_table: CompiledProtocolTable,
    ws_table: CompiledProtocolTable,
    grpc_apis: Vec<usize>,
    proto_registry: Option<Arc<DynamicProtoRegistry>>,
    assets_by_key: BTreeMap<String, AssetManifestEntry>,
    assets_by_path: BTreeMap<String, AssetManifestEntry>,
}

impl CompiledProjectSnapshot {
    fn compile(
        project: SimMockProjectEnvelope,
        mut proto_sources: BTreeMap<String, String>,
        asset_root: Option<&Path>,
        inline_assets: &BTreeMap<String, Vec<u8>>,
        active_env_slug: Option<&str>,
    ) -> Result<Self, BilingualError> {
        let mut assets_by_key = BTreeMap::new();
        let mut assets_by_path = BTreeMap::new();
        for entry in &project.assets_manifest {
            assets_by_key.insert(entry.asset_key.clone(), entry.clone());
            assets_by_path.insert(entry.relative_path.clone(), entry.clone());

            if entry.kind == AssetKind::Proto
                && !proto_sources.contains_key(&entry.relative_path)
                && !proto_sources.contains_key(&entry.asset_key)
            {
                if let Some(bytes) = inline_assets
                    .get(&entry.asset_key)
                    .or_else(|| inline_assets.get(&entry.relative_path))
                {
                    let text = std::str::from_utf8(bytes).map_err(|e| {
                        error::proto_compile_failed(
                            format!(
                                "内联 Proto 资源 `{}` 不是有效 UTF-8: {e}",
                                entry.relative_path
                            ),
                            format!(
                                "inline proto asset `{}` is not valid UTF-8: {e}",
                                sanitize_ascii(&entry.relative_path)
                            ),
                        )
                    })?;
                    proto_sources.insert(entry.relative_path.clone(), text.to_owned());
                } else if let Some(root) = asset_root {
                    let bytes = resolve_asset_file_bytes_sync(root, &entry.relative_path).map_err(
                        |(_status, err)| {
                            error::proto_compile_failed(
                                format!(
                                    "无法加载清单中的 Proto 资源 `{}`: {}",
                                    entry.relative_path, err.zh
                                ),
                                format!(
                                    "failed to load manifest proto asset `{}`: {}",
                                    sanitize_ascii(&entry.relative_path),
                                    sanitize_ascii(&err.en)
                                ),
                            )
                        },
                    )?;
                    let text = std::str::from_utf8(&bytes).map_err(|e| {
                        error::proto_compile_failed(
                            format!(
                                "Proto 资源文件 `{}` 不是有效 UTF-8: {e}",
                                entry.relative_path
                            ),
                            format!(
                                "proto asset file `{}` is not valid UTF-8: {e}",
                                sanitize_ascii(&entry.relative_path)
                            ),
                        )
                    })?;
                    proto_sources.insert(entry.relative_path.clone(), text.to_owned());
                }
            }
        }

        let proto_registry = if proto_sources.is_empty() {
            None
        } else {
            let entry_keys: Vec<&str> = proto_sources.keys().map(String::as_str).collect();
            Some(Arc::new(DynamicProtoRegistry::from_proto_sources(
                &entry_keys,
                &proto_sources,
            )?))
        };

        let normalized_base_path = normalize_base_path(&project.project.base_path);
        let active_env_slug_resolved = project
            .environments
            .iter()
            .find(|e| active_env_slug.is_some_and(|slug| e.slug == slug))
            .or_else(|| project.environments.iter().find(|e| e.is_default))
            .or_else(|| project.environments.first())
            .map(|e| e.slug.clone())
            .unwrap_or_default();
        let active_env = resolve_active_env(&project, active_env_slug);
        let bank_vars = resolve_bank_vars(&project);

        let http_table = CompiledProtocolTable::from_apis(&project.apis, ProtocolKind::Http);
        let graphql_table = CompiledProtocolTable::from_apis(&project.apis, ProtocolKind::Graphql);
        let sse_table = CompiledProtocolTable::from_apis(&project.apis, ProtocolKind::Sse);
        let ws_table = CompiledProtocolTable::from_apis(&project.apis, ProtocolKind::Websocket);
        let grpc_apis = project
            .apis
            .iter()
            .enumerate()
            .filter_map(|(idx, api)| (api.protocol == ProtocolKind::Grpc).then_some(idx))
            .collect();

        Ok(Self {
            project,
            normalized_base_path,
            active_env_slug: active_env_slug_resolved,
            active_env,
            bank_vars,
            http_table,
            graphql_table,
            sse_table,
            ws_table,
            grpc_apis,
            proto_registry,
            assets_by_key,
            assets_by_path,
        })
    }
}

pub(crate) struct MockServerState {
    pub(crate) port: u16,
    pub(crate) snapshot: RwLock<Arc<CompiledProjectSnapshot>>,
    pub(crate) outbound_policy: Arc<dyn OutboundPolicy>,
    pub(crate) secrets: Option<Arc<dyn SecretProvider>>,
    pub(crate) allow_persistent_writeback: bool,
    pub(crate) resolve_mock_secrets: bool,
    pub(crate) allow_write_steps: bool,
    pub(crate) asset_root: Option<PathBuf>,
    pub(crate) inline_assets: Arc<BTreeMap<String, Vec<u8>>>,
    pub(crate) traffic_tx: Option<mpsc::Sender<MockTrafficEvent>>,
    pub(crate) active_env_slug: Option<String>,
    pub(crate) recorded_stubs: Mutex<Vec<RecordedStubEntry>>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

pub(crate) async fn compile_snapshot_blocking(
    project: SimMockProjectEnvelope,
    proto_sources: BTreeMap<String, String>,
    asset_root: Option<PathBuf>,
    inline_assets: Arc<BTreeMap<String, Vec<u8>>>,
    active_env_slug: Option<String>,
) -> Result<CompiledProjectSnapshot, BilingualError> {
    tokio::task::spawn_blocking(move || {
        CompiledProjectSnapshot::compile(
            project,
            proto_sources,
            asset_root.as_deref(),
            &inline_assets,
            active_env_slug.as_deref(),
        )
    })
    .await
    .map_err(|e| {
        let detail = e.to_string();
        error::proto_compile_failed(
            format!("项目快照编译任务异常终止: {detail}"),
            format!(
                "project snapshot compile task failed: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?
}

/// Live handle to a running single-port multi-protocol dynamic mock server.
pub struct MockServerHandle {
    local_addr: SocketAddr,
    state: Arc<MockServerState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    drain_rx: mpsc::Receiver<()>,
}

impl fmt::Debug for MockServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockServerHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl MockServerHandle {
    /// Starts the single-port multi-protocol mock server.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `.proto` compilation or TCP socket binding fails.
    pub async fn start(config: MockServerConfig) -> Result<Self, BilingualError> {
        let inline_assets = Arc::new(config.inline_assets);
        let initial_snapshot = compile_snapshot_blocking(
            config.project,
            config.proto_sources,
            config.asset_root.clone(),
            Arc::clone(&inline_assets),
            config.active_env_slug.clone(),
        )
        .await?;

        let listener = TcpListener::bind(config.bind_addr).await.map_err(|e| {
            let detail = e.to_string();
            error::mock_bind_failed(
                format!("无法绑定监听地址 `{}`: {detail}", config.bind_addr),
                format!(
                    "failed to bind `{}`: {}",
                    config.bind_addr,
                    sanitize_ascii(&detail)
                ),
            )
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            let detail = e.to_string();
            error::mock_bind_failed(
                format!("无法读取已绑定的本地监听地址: {detail}"),
                format!(
                    "failed to read bound local address: {}",
                    sanitize_ascii(&detail)
                ),
            )
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (drain_tx, drain_rx) = mpsc::channel::<()>(1);

        let state = Arc::new(MockServerState {
            port: local_addr.port(),
            snapshot: RwLock::new(Arc::new(initial_snapshot)),
            outbound_policy: config.outbound_policy,
            secrets: config.secrets,
            allow_persistent_writeback: false,
            resolve_mock_secrets: config.resolve_mock_secrets,
            allow_write_steps: config.allow_write_steps,
            asset_root: config.asset_root,
            inline_assets,
            traffic_tx: config.traffic_tx,
            active_env_slug: config.active_env_slug,
            recorded_stubs: Mutex::new(Vec::new()),
            shutdown_rx: shutdown_rx.clone(),
        });

        let accept_state = Arc::clone(&state);
        let mut accept_shutdown_rx = shutdown_rx;
        let accept_drain_tx = drain_tx;
        let accept_task = tokio::spawn(async move {
            let _accept_guard = accept_drain_tx;
            loop {
                let accepted = tokio::select! {
                    biased;
                    changed = accept_shutdown_rx.changed() => {
                        if changed.is_err() || *accept_shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };

                let Ok((stream, peer_addr)) = accepted else {
                    if *accept_shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                };

                let peer_ip = peer_addr.ip().to_string();
                let conn_state = Arc::clone(&accept_state);
                let mut conn_shutdown_rx = accept_shutdown_rx.clone();
                let conn_drain_tx = _accept_guard.clone();

                tokio::spawn(async move {
                    let _conn_guard = conn_drain_tx;
                    let io = TokioIo::new(stream);
                    let service_state = Arc::clone(&conn_state);
                    let task_drain_tx = _conn_guard.clone();
                    let service = service_fn(move |req: Request<Incoming>| {
                        let req_state = Arc::clone(&service_state);
                        let req_drain = task_drain_tx.clone();
                        let req_peer_ip = peer_ip.clone();
                        async move {
                            Ok::<Response<BoxBody>, Infallible>(
                                handle_request(req_state, req, req_drain, req_peer_ip).await,
                            )
                        }
                    });

                    let builder = AutoServerBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection_with_upgrades(io, service);
                    tokio::pin!(conn);

                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_shutdown_rx.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
                        }
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            state,
            shutdown_tx,
            accept_task,
            drain_rx,
        })
    }

    /// Returns the actual local socket address bound by the TCP listener.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the actual local TCP port bound by the listener.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Atomically compiles and swaps the active project and `.proto` snapshot without rebinding.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if compiling the new `.proto` sources fails (leaving the
    /// currently active snapshot untouched).
    pub async fn reload_project(
        &self,
        project: SimMockProjectEnvelope,
        proto_sources: BTreeMap<String, String>,
    ) -> Result<(), BilingualError> {
        // Compile completely on a blocking thread before acquiring the write lock so in-flight
        // requests are never blocked during compilation and compilation failures leave the active
        // snapshot intact.
        let compiled = compile_snapshot_blocking(
            project,
            proto_sources,
            self.state.asset_root.clone(),
            Arc::clone(&self.state.inline_assets),
            self.state.active_env_slug.clone(),
        )
        .await?;

        let mut guard = self.state.snapshot.write().await;
        *guard = Arc::new(compiled);
        Ok(())
    }

    /// Returns all upstream proxy responses recorded via `record_on_miss`.
    pub async fn recorded_stubs(&self) -> Vec<RecordedStubEntry> {
        self.state.recorded_stubs.lock().await.clone()
    }

    /// Signals graceful shutdown and awaits termination of the listener and active tasks.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut self.accept_task)
            .await
            .is_err()
        {
            self.accept_task.abort();
        }
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, self.drain_rx.recv()).await;
    }
}

struct ReceiverStream<T>(mpsc::Receiver<T>);

impl<T> Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

async fn handle_request(
    state: Arc<MockServerState>,
    req: Request<Incoming>,
    drain_tx: mpsc::Sender<()>,
    peer_ip: String,
) -> Response<BoxBody> {
    let start_instant = Instant::now();
    let snapshot = Arc::clone(&*state.snapshot.read().await);

    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);
    let headers = collect_headers(req.headers());
    let query = parse_query_params(raw_query.as_deref());
    let client_ip = extract_client_ip_from_headers(&headers, Some(&peer_ip));

    handle_snapshot_request(
        state,
        snapshot,
        req,
        method,
        raw_path,
        raw_query,
        headers,
        query,
        client_ip,
        start_instant,
        drain_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_snapshot_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    raw_query: Option<String>,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    client_ip: Option<String>,
    start_instant: Instant,
    drain_tx: mpsc::Sender<()>,
) -> Response<BoxBody> {
    // 1. WebSocket Upgrade
    if is_websocket_upgrade(&headers) {
        return handle_websocket_request(
            state,
            snapshot,
            req,
            method,
            raw_path,
            headers,
            query,
            client_ip,
            start_instant,
            drain_tx,
        )
        .await;
    }

    // 2. gRPC (content-type starts with "application/grpc")
    if is_grpc_request(&headers) {
        return handle_grpc_request(
            state,
            snapshot,
            req,
            method,
            raw_path,
            headers,
            client_ip,
            start_instant,
        )
        .await;
    }

    let stripped_path = strip_base_path(&snapshot.normalized_base_path, &raw_path);

    // 3. SSE (Accept contains "text/event-stream" AND matching ProtocolKind::Sse API)
    if is_sse_accept(&headers) {
        if let Some((effective_path, matched_route)) =
            match_protocol_table(&snapshot.sse_table, &method, stripped_path.as_deref())
        {
            return handle_sse_request(
                state,
                snapshot,
                req,
                method,
                raw_path,
                effective_path,
                headers,
                query,
                client_ip,
                matched_route,
                start_instant,
                drain_tx,
            )
            .await;
        }
    }

    // 4. GraphQL (matching ProtocolKind::Graphql API)
    if let Some((effective_path, matched_route)) =
        match_protocol_table(&snapshot.graphql_table, &method, stripped_path.as_deref())
    {
        return handle_graphql_request(
            state,
            snapshot,
            req,
            method,
            raw_path,
            effective_path,
            headers,
            query,
            client_ip,
            matched_route,
            start_instant,
        )
        .await;
    }

    // 5. HTTP (default)
    handle_http_request(
        state,
        snapshot,
        req,
        method,
        raw_path,
        raw_query,
        stripped_path,
        headers,
        query,
        client_ip,
        start_instant,
    )
    .await
}

// ---------------------------------------------------------------------------
// 1. WebSocket Handler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_websocket_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    client_ip: Option<String>,
    start_instant: Instant,
    drain_tx: mpsc::Sender<()>,
) -> Response<BoxBody> {
    let stripped_path = strip_base_path(&snapshot.normalized_base_path, &raw_path);
    let err_locale = resolve_error_locale_from_headers(&headers);
    let Some((effective_path, route_match)) =
        match_protocol_table(&snapshot.ws_table, &method, stripped_path.as_deref())
    else {
        let err = BilingualError::new(
            "mock.ws_not_found",
            format!("未匹配到 WebSocket 路由 `{raw_path}`"),
            format!("No matching WebSocket route for `{}`", sanitize_ascii(&raw_path)),
        );
        let resp_body = mock_error_json(404, &err, err_locale);
        let resp_headers = mock_error_headers(&err.code);
        emit_traffic(
            &state,
            MockTrafficEvent {
                id: next_event_id(),
                port: state.port,
                protocol: ProtocolKind::Websocket,
                method,
                path: raw_path,
                status_code: 404,
                latency_ms: elapsed_ms(start_instant),
                match_source: MockMatchSource::Miss,
                matched_api_key: None,
                matched_example_name: None,
                request_headers: headers,
                response_headers: resp_headers.clone(),
                request_preview: String::new(),
                response_preview: truncate_preview(&resp_body),
                timestamp_utc: Utc::now().to_rfc3339(),
            },
        );
        return build_full_response(404, &resp_headers, Bytes::from(resp_body));
    };

    let api = &snapshot.project.apis[route_match.api_index];
    let ws_handshake_req = WsHandshakeRequest {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
    };

    let (selected_stub, selected_subprotocol, reject_status) = select_ws_stub(
        api,
        &ws_handshake_req,
        &query,
        &route_match.path_params,
        &snapshot.bank_vars,
    );

    let Some(stub) = selected_stub else {
        let status = reject_status.unwrap_or(404);
        let err = BilingualError::new(
            "mock.ws_handshake_rejected",
            "WebSocket 握手校验未通过",
            "WebSocket handshake did not match any configured stub",
        );
        let resp_body = mock_error_json(status, &err, err_locale);
        let resp_headers = mock_error_headers(&err.code);
        emit_traffic(
            &state,
            MockTrafficEvent {
                id: next_event_id(),
                port: state.port,
                protocol: ProtocolKind::Websocket,
                method,
                path: raw_path,
                status_code: status,
                latency_ms: elapsed_ms(start_instant),
                match_source: MockMatchSource::Miss,
                matched_api_key: Some(route_match.display_api_key),
                matched_example_name: None,
                request_headers: headers,
                response_headers: resp_headers.clone(),
                request_preview: String::new(),
                response_preview: truncate_preview(&resp_body),
                timestamp_utc: Utc::now().to_rfc3339(),
            },
        );
        return build_full_response(status, &resp_headers, Bytes::from(resp_body));
    };

    let Some(ws_key) = lookup_case_insensitive(&headers, "sec-websocket-key")
        .map(str::trim)
        .filter(|k| !k.is_empty())
    else {
        let err = BilingualError::new(
            "mock.ws_missing_key",
            "WebSocket 握手缺少 Sec-WebSocket-Key 请求头",
            "Missing Sec-WebSocket-Key header for WebSocket upgrade",
        );
        let resp_body = mock_error_json(400, &err, err_locale);
        let resp_headers = mock_error_headers(&err.code);
        emit_traffic(
            &state,
            MockTrafficEvent {
                id: next_event_id(),
                port: state.port,
                protocol: ProtocolKind::Websocket,
                method,
                path: raw_path,
                status_code: 400,
                latency_ms: elapsed_ms(start_instant),
                match_source: MockMatchSource::Miss,
                matched_api_key: Some(route_match.display_api_key),
                matched_example_name: Some(stub.name.clone()),
                request_headers: headers,
                response_headers: resp_headers.clone(),
                request_preview: String::new(),
                response_preview: truncate_preview(&resp_body),
                timestamp_utc: Utc::now().to_rfc3339(),
            },
        );
        return build_full_response(400, &resp_headers, Bytes::from(resp_body));
    };

    let accept_value = compute_ws_accept_key(ws_key);
    let mut resp_headers = merge_headers(&snapshot.project.project.global_headers, &stub.response_headers);
    resp_headers.insert("upgrade".to_owned(), "websocket".to_owned());
    resp_headers.insert("connection".to_owned(), "Upgrade".to_owned());
    resp_headers.insert("sec-websocket-accept".to_owned(), accept_value);

    let negotiated_proto = selected_subprotocol.or_else(|| {
        lookup_case_insensitive(&stub.response_headers, "sec-websocket-protocol")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    if let Some(proto) = &negotiated_proto {
        resp_headers.insert("sec-websocket-protocol".to_owned(), proto.clone());
    }

    let template_ctx = build_template_context(&TemplateRequestContext {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
        query: query.clone(),
        path_params: route_match.path_params.clone(),
        metadata: headers.clone(),
        client_ip,
        env: snapshot.active_env.clone(),
        vars: snapshot.bank_vars.clone(),
        ..TemplateRequestContext::default()
    });
    let ws_rules = stub.ws_rules.clone().unwrap_or(WsRulesSpec {
        on_connect: Vec::new(),
        on_message: Vec::new(),
        interval_push: None,
    });
    let faker_locale = non_empty_owned(&snapshot.project.project.faker_locale);
    let outbound_policy = Arc::clone(&state.outbound_policy);
    let port = state.port;
    let mut shutdown_rx = state.shutdown_rx.clone();
    let on_upgrade = hyper::upgrade::on(req);

    tokio::spawn(async move {
        let _ws_guard = drain_tx;
        if *shutdown_rx.borrow() {
            return;
        }
        let upgraded = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                return;
            }
            res = on_upgrade => match res {
                Ok(u) => u,
                Err(_) => return,
            }
        };
        let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;

        // Emit on_connect frames immediately after handshake completes.
        for frame in &ws_rules.on_connect {
            if *shutdown_rx.borrow() {
                return;
            }
            let msg = render_ws_frame(
                frame,
                &template_ctx,
                faker_locale.as_deref(),
                &outbound_policy,
                port,
            )
            .await;
            if ws.send(msg).await.is_err() {
                return;
            }
        }

        let mut interval_state = ws_rules
            .interval_push
            .as_ref()
            .filter(|spec| spec.enabled && spec.interval_ms > 0)
            .map(|spec| {
                let period = Duration::from_millis(spec.interval_ms);
                let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let frame_spec = WsFrameSpec {
                    frame_type: spec.frame_type,
                    payload: spec.payload.clone(),
                };
                (ticker, frame_spec)
            });

        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(200),
                            async {
                                let _ = ws.send(Message::Close(None)).await;
                                let _ = ws.close(None).await;
                            },
                        )
                        .await;
                        break;
                    }
                }
                _ = async {
                    if let Some((ticker, _)) = interval_state.as_mut() {
                        ticker.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Some((_, frame_spec)) = interval_state.as_ref() {
                        let msg = render_ws_frame(
                            frame_spec,
                            &template_ctx,
                            faker_locale.as_deref(),
                            &outbound_policy,
                            port,
                        )
                        .await;
                        if ws.send(msg).await.is_err() {
                            break;
                        }
                    }
                }
                maybe_msg = ws.next() => {
                    match maybe_msg {
                        Some(Ok(Message::Text(text))) => {
                            let inbound = WsFrameMessage {
                                frame_type: "text".to_owned(),
                                payload: text.to_string(),
                            };
                            if !dispatch_ws_inbound_replies(
                                &mut ws,
                                &ws_rules,
                                &inbound,
                                &template_ctx,
                                faker_locale.as_deref(),
                                &outbound_policy,
                                port,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Binary(bin))) => {
                            let inbound = WsFrameMessage {
                                frame_type: "binary".to_owned(),
                                payload: decode_ws_binary_payload(&bin),
                            };
                            if !dispatch_ws_inbound_replies(
                                &mut ws,
                                &ws_rules,
                                &inbound,
                                &template_ctx,
                                faker_locale.as_deref(),
                                &outbound_policy,
                                port,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            if ws.send(Message::Pong(data)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                }
            }
        }
    });

    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Websocket,
            method,
            path: raw_path,
            status_code: 101,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Stub,
            matched_api_key: Some(route_match.display_api_key),
            matched_example_name: Some(stub.name.clone()),
            request_headers: headers,
            response_headers: resp_headers.clone(),
            request_preview: String::new(),
            response_preview: String::new(),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    build_full_response(101, &resp_headers, Bytes::new())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_ws_inbound_replies<S>(
    ws: &mut WebSocketStream<S>,
    ws_rules: &WsRulesSpec,
    inbound: &WsFrameMessage,
    base_ctx: &Value,
    faker_locale: Option<&str>,
    outbound_policy: &Arc<dyn OutboundPolicy>,
    port: u16,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut msg_ctx = base_ctx.clone();
    if let Value::Object(map) = &mut msg_ctx {
        let parsed_json = serde_json::from_str::<Value>(&inbound.payload).ok();
        map.insert(
            "message".to_owned(),
            json!({
                "frame_type": inbound.frame_type,
                "payload": inbound.payload,
                "json": parsed_json,
            }),
        );
    }

    for rule in &ws_rules.on_message {
        let single_config = WsRulesConfig {
            on_connect: Vec::new(),
            on_message: vec![WsMessageRule {
                match_operator: rule.match_operator,
                match_value: rule.match_value.clone(),
                replies: rule
                    .replies
                    .iter()
                    .map(|r| WsFrameMessage {
                        frame_type: ws_frame_type_str(r.frame_type).to_owned(),
                        payload: r.payload.clone(),
                    })
                    .collect(),
            }],
        };

        let eval = evaluate_ws_message(&single_config, Some(inbound));
        if !eval.matched {
            continue;
        }

        if rule.reply_delay_ms > 0
            && !sleep_or_shutdown(Duration::from_millis(rule.reply_delay_ms), shutdown_rx).await
        {
            return false;
        }

        for reply in &eval.replies {
            let spec = WsFrameSpec {
                frame_type: if reply.frame_type.eq_ignore_ascii_case("binary") {
                    WsFrameType::Binary
                } else {
                    WsFrameType::Text
                },
                payload: reply.payload.clone(),
            };
            let msg = render_ws_frame(&spec, &msg_ctx, faker_locale, outbound_policy, port).await;
            if ws.send(msg).await.is_err() {
                return false;
            }
        }
    }

    true
}

async fn render_ws_frame(
    spec: &WsFrameSpec,
    ctx: &Value,
    faker_locale: Option<&str>,
    outbound_policy: &Arc<dyn OutboundPolicy>,
    port: u16,
) -> Message {
    let rendered = render_text_async(
        spec.payload.clone(),
        ctx.clone(),
        faker_locale.map(str::to_owned),
        Arc::clone(outbound_policy),
        port,
    )
    .await
    .unwrap_or_else(|_| spec.payload.clone());

    match spec.frame_type {
        WsFrameType::Text => Message::Text(rendered.into()),
        WsFrameType::Binary => {
            let bytes = if let Some(b64) = rendered.strip_prefix("base64:") {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .unwrap_or_else(|_| rendered.into_bytes())
            } else {
                rendered.into_bytes()
            };
            Message::Binary(bytes.into())
        }
    }
}

fn decode_ws_binary_payload(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.starts_with("base64:") => text.to_owned(),
        _ => format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        ),
    }
}

fn select_ws_stub<'a>(
    api: &'a ApiSpec,
    ws_req: &WsHandshakeRequest,
    query: &BTreeMap<String, String>,
    path_params: &BTreeMap<String, String>,
    vars: &BTreeMap<String, Value>,
) -> (Option<&'a ExampleStub>, Option<String>, Option<u16>) {
    if api.examples.is_empty() {
        return (None, None, Some(404));
    }

    let mut hits: Vec<(&ExampleStub, u32, Option<String>)> = Vec::new();
    let mut last_reject_status = None;

    for ex in &api.examples {
        let mut expected_subprotocol = None;
        let mut subprotocol_operator = MatchOperator::EqualTo;
        let mut remaining_headers = BTreeMap::new();

        for (k, v) in &ex.match_headers {
            if k.eq_ignore_ascii_case("sec-websocket-protocol") {
                let (op, val) = extract_string_operator_and_value(v);
                subprotocol_operator = op;
                expected_subprotocol = val;
            } else {
                remaining_headers.insert(k.clone(), v.clone());
            }
        }

        // Enforce mandatory WebSocket protocol constraints (Upgrade + Sec-WebSocket-Protocol).
        let proto_rule = WsHandshakeRule {
            path: String::new(),
            expected_subprotocol: expected_subprotocol.clone(),
            subprotocol_operator,
            header_predicates: Vec::new(),
        };
        let hs = match_ws_handshake(ws_req, &proto_rule);
        if !hs.matched {
            last_reject_status = Some(hs.status_code);
            continue;
        }

        let has_subproto_check = expected_subprotocol.is_some()
            || matches!(
                subprotocol_operator,
                MatchOperator::Exists | MatchOperator::Absent
            );

        // Evaluate all non-protocol predicates jointly under `ex.match_mode` (All or Any).
        let cand = StubCandidate::from_maps(
            &ex.name,
            ex.match_mode,
            ex.is_default,
            ex.sort_order,
            (!remaining_headers.is_empty()).then_some(&remaining_headers),
            (!ex.match_query.is_empty()).then_some(&ex.match_query),
            (!ex.match_path_params.is_empty()).then_some(&ex.match_path_params),
            None,
        );
        let has_predicates = !cand.predicates.is_empty();
        let mreq = MatchRequest {
            method: ws_req.method.clone(),
            path: ws_req.path.clone(),
            headers: ws_req.headers.clone(),
            query: query.clone(),
            path_params: path_params.clone(),
            vars: vars.clone(),
            ..MatchRequest::default()
        };
        let stub_res = match_stub(&[cand], &mreq);
        if !stub_res.matched {
            last_reject_status = Some(400);
            continue;
        }

        let score = if ex.is_default {
            0
        } else if has_subproto_check {
            if has_predicates {
                stub_res.diagnostics.score.saturating_add(10)
            } else {
                1_010
            }
        } else {
            stub_res.diagnostics.score
        };
        hits.push((ex, score, hs.selected_subprotocol));
    }

    hits.sort_by(|(a, a_score, _), (b, b_score, _)| {
        a.is_default
            .cmp(&b.is_default)
            .then_with(|| b_score.cmp(a_score))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
            .then_with(|| a.name.cmp(&b.name))
    });

    match hits.into_iter().next() {
        Some((stub, _, subproto)) => (Some(stub), subproto, None),
        None => (None, None, last_reject_status),
    }
}

// ---------------------------------------------------------------------------
// 2. gRPC Handler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_grpc_request_with_snapshot(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    headers: BTreeMap<String, String>,
    client_ip: Option<String>,
    start_instant: Instant,
) -> Response<BoxBody> {
    handle_grpc_request(
        state,
        snapshot,
        req,
        method,
        raw_path,
        headers,
        client_ip,
        start_instant,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_grpc_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    headers: BTreeMap<String, String>,
    client_ip: Option<String>,
    start_instant: Instant,
) -> Response<BoxBody> {
    let body_bytes = match read_incoming_body_limited(req.into_body(), DEFAULT_MAX_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return finish_grpc_error(
                &state,
                method,
                raw_path,
                headers,
                None,
                None,
                13,
                &err.en,
                String::new(),
                start_instant,
            );
        }
    };

    let raw_frames = match decode_grpc_frames(&body_bytes) {
        Ok(frames) => frames,
        Err(err) => {
            return finish_grpc_error(
                &state,
                method,
                raw_path,
                headers,
                None,
                None,
                13,
                &err.en,
                String::new(),
                start_instant,
            );
        }
    };

    let normalized_req_path = raw_path.trim().trim_start_matches('/');
    let matched_api = snapshot.grpc_apis.iter().find_map(|&idx| {
        let api = &snapshot.project.apis[idx];
        let api_grpc_path = grpc_api_normalized_path(api);
        if api_grpc_path == normalized_req_path {
            Some(api)
        } else {
            None
        }
    });

    let Some(api) = matched_api else {
        return finish_grpc_error(
            &state,
            method,
            raw_path,
            headers,
            None,
            None,
            5,
            "gRPC method not found",
            String::new(),
            start_instant,
        );
    };
    let display_api_key = canonical_api_key(api);

    let Some(registry) = &snapshot.proto_registry else {
        return finish_grpc_error(
            &state,
            method,
            raw_path,
            headers,
            Some(display_api_key),
            None,
            13,
            "no compiled .proto descriptor registry configured",
            String::new(),
            start_instant,
        );
    };

    let method_desc = match registry.resolve_method(&raw_path, None) {
        Ok(desc) => desc,
        Err(err) => {
            return finish_grpc_error(
                &state,
                method,
                raw_path,
                headers,
                Some(display_api_key),
                None,
                5,
                &err.en,
                String::new(),
                start_instant,
            );
        }
    };

    let input_desc = method_desc.input();
    let output_desc = method_desc.output();
    let mut decoded_frames = Vec::with_capacity(raw_frames.len());
    for frame in &raw_frames {
        match registry.decode_protobuf_to_json(&input_desc, frame) {
            Ok(val) => decoded_frames.push(val),
            Err(err) => {
                return finish_grpc_error(
                    &state,
                    method,
                    raw_path,
                    headers,
                    Some(display_api_key),
                    None,
                    13,
                    &err.en,
                    String::new(),
                    start_instant,
                );
            }
        }
    }

    let request_body_json = match decoded_frames.len() {
        0 => Some(json!({})),
        1 => Some(decoded_frames[0].clone()),
        _ => Some(Value::Array(decoded_frames.clone())),
    };
    let request_preview = request_body_json
        .as_ref()
        .and_then(|v| serde_json::to_string(v).ok())
        .unwrap_or_default();

    let call_type = api.grpc.as_ref().map_or_else(
        || match (method_desc.is_client_streaming(), method_desc.is_server_streaming()) {
            (false, false) => GrpcCallType::Unary,
            (false, true) => GrpcCallType::ServerStreaming,
            (true, false) => GrpcCallType::ClientStreaming,
            (true, true) => GrpcCallType::BidiStreaming,
        },
        |g| g.call_type,
    );

    let grpc_req = GrpcRequest {
        path: raw_path.clone(),
        metadata: headers.clone(),
        body_json: request_body_json.clone(),
    };

    let Some(stub) = select_grpc_stub(api, &grpc_req, call_type) else {
        return finish_grpc_error(
            &state,
            method,
            raw_path,
            headers,
            Some(display_api_key),
            None,
            5,
            "no matching gRPC stub example",
            request_preview,
            start_instant,
        );
    };

    let delay_ms = compute_delay_ms(stub);
    if delay_ms > 0 {
        let mut shutdown_rx = state.shutdown_rx.clone();
        let _ = sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await;
    }

    let grpc_status = lookup_case_insensitive(&stub.response_headers, "grpc-status")
        .map_or(0, grpc_status_code);
    let grpc_message = lookup_case_insensitive(&stub.response_headers, "grpc-message")
        .map(str::to_owned);

    let faker_locale = non_empty_owned(&snapshot.project.project.faker_locale);
    let mut extra_headers = merge_headers(&snapshot.project.project.global_headers, &stub.response_headers);
    extra_headers.retain(|k, _| {
        !k.eq_ignore_ascii_case("grpc-status")
            && !k.eq_ignore_ascii_case("grpc-message")
            && !k.eq_ignore_ascii_case("content-type")
            && !k.eq_ignore_ascii_case("content-length")
    });
    extra_headers.insert("content-type".to_owned(), "application/grpc".to_owned());

    let mut encoded_frames: Vec<Bytes> = Vec::new();
    let mut rendered_messages_for_preview: Vec<Value> = Vec::new();

    if !(grpc_status != 0 && stub.response_body.trim().is_empty()) {
        let rendered_values = match render_grpc_response_messages(
            stub,
            call_type,
            &method,
            &raw_path,
            &headers,
            client_ip.as_deref(),
            &decoded_frames,
            request_body_json.as_ref(),
            &snapshot.active_env,
            &snapshot.bank_vars,
            faker_locale,
            Arc::clone(&state.outbound_policy),
            state.port,
        )
        .await
        {
            Ok(values) => values,
            Err(err) => {
                return finish_grpc_error(
                    &state,
                    method,
                    raw_path,
                    headers,
                    Some(display_api_key),
                    Some(stub.name.clone()),
                    13,
                    &err.en,
                    request_preview,
                    start_instant,
                );
            }
        };

        for val in rendered_values {
            match registry.encode_json_to_protobuf(&output_desc, &val) {
                Ok(proto_bytes) => {
                    encoded_frames.push(Bytes::from(encode_grpc_frame(&proto_bytes)));
                    rendered_messages_for_preview.push(val);
                }
                Err(err) => {
                    return finish_grpc_error(
                        &state,
                        method,
                        raw_path,
                        headers,
                        Some(display_api_key),
                        Some(stub.name.clone()),
                        13,
                        &err.en,
                        request_preview,
                        start_instant,
                    );
                }
            }
        }
    }

    let response_preview = serde_json::to_string(&rendered_messages_for_preview).unwrap_or_default();

    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Grpc,
            method,
            path: raw_path,
            status_code: 200,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Stub,
            matched_api_key: Some(display_api_key),
            matched_example_name: Some(stub.name.clone()),
            request_headers: headers,
            response_headers: extra_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&response_preview),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    build_grpc_http2_response(encoded_frames, &extra_headers, grpc_status, grpc_message.as_deref())
}

#[allow(clippy::too_many_arguments)]
async fn render_grpc_response_messages(
    stub: &ExampleStub,
    call_type: GrpcCallType,
    method: &str,
    path: &str,
    metadata: &BTreeMap<String, String>,
    client_ip: Option<&str>,
    decoded_frames: &[Value],
    request_body_json: Option<&Value>,
    env: &serde_json::Map<String, Value>,
    vars: &BTreeMap<String, Value>,
    faker_locale: Option<String>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> Result<Vec<Value>, BilingualError> {
    let raw_tpl = stub.response_body.trim();
    if raw_tpl.is_empty() {
        return Ok(vec![json!({})]);
    }

    // For BidiStreaming with multiple inbound frames and a JSON object (non-array) template,
    // render once per inbound frame so echo/transform templates can reference `${request.body.*}`.
    let parsed_is_array = matches!(serde_json::from_str::<Value>(raw_tpl), Ok(Value::Array(_)));
    if call_type == GrpcCallType::BidiStreaming && decoded_frames.len() > 1 && !parsed_is_array {
        let mut results = Vec::with_capacity(decoded_frames.len());
        for (idx, frame_val) in decoded_frames.iter().enumerate() {
            let mut ctx = build_template_context(&TemplateRequestContext {
                method: method.to_owned(),
                path: path.to_owned(),
                headers: metadata.clone(),
                metadata: metadata.clone(),
                body_json: Some(frame_val.clone()),
                client_ip: client_ip.map(str::to_owned),
                env: env.clone(),
                vars: vars.clone(),
                ..TemplateRequestContext::default()
            });
            if let Value::Object(map) = &mut ctx {
                if let Some(Value::Object(req_obj)) = map.get_mut("request") {
                    req_obj.insert("messages".to_owned(), Value::Array(decoded_frames.to_vec()));
                    req_obj.insert("frame_index".to_owned(), json!(idx));
                }
                if let Some(Value::Object(req_obj)) = map.get_mut("req") {
                    req_obj.insert("messages".to_owned(), Value::Array(decoded_frames.to_vec()));
                    req_obj.insert("frame_index".to_owned(), json!(idx));
                }
            }
            let rendered = render_json_value_async(
                raw_tpl.to_owned(),
                ctx,
                faker_locale.clone(),
                Arc::clone(&outbound_policy),
                port,
            )
            .await?;
            results.push(rendered);
        }
        return Ok(results);
    }

    let mut ctx = build_template_context(&TemplateRequestContext {
        method: method.to_owned(),
        path: path.to_owned(),
        headers: metadata.clone(),
        metadata: metadata.clone(),
        body_json: request_body_json.cloned(),
        client_ip: client_ip.map(str::to_owned),
        env: env.clone(),
        vars: vars.clone(),
        ..TemplateRequestContext::default()
    });
    if let Value::Object(map) = &mut ctx {
        if let Some(Value::Object(req_obj)) = map.get_mut("request") {
            req_obj.insert("messages".to_owned(), Value::Array(decoded_frames.to_vec()));
        }
        if let Some(Value::Object(req_obj)) = map.get_mut("req") {
            req_obj.insert("messages".to_owned(), Value::Array(decoded_frames.to_vec()));
        }
    }

    let rendered = render_json_value_async(
        raw_tpl.to_owned(),
        ctx,
        faker_locale,
        outbound_policy,
        port,
    )
    .await?;

    match call_type {
        GrpcCallType::ServerStreaming | GrpcCallType::BidiStreaming => match rendered {
            Value::Array(items) => Ok(items),
            single => Ok(vec![single]),
        },
        GrpcCallType::Unary | GrpcCallType::ClientStreaming => Ok(vec![rendered]),
    }
}

fn select_grpc_stub<'a>(
    api: &'a ApiSpec,
    grpc_req: &GrpcRequest,
    call_type: GrpcCallType,
) -> Option<&'a ExampleStub> {
    if api.examples.is_empty() {
        return None;
    }

    let call_type_str = match call_type {
        GrpcCallType::Unary => "unary",
        GrpcCallType::ServerStreaming => "server_streaming",
        GrpcCallType::ClientStreaming => "client_streaming",
        GrpcCallType::BidiStreaming => "bidi_streaming",
    };

    let mut hits: Vec<(&ExampleStub, u32)> = Vec::new();
    for ex in &api.examples {
        let metadata_predicates = StubCandidate::from_maps(
            &ex.name,
            ex.match_mode,
            ex.is_default,
            ex.sort_order,
            (!ex.match_headers.is_empty()).then_some(&ex.match_headers),
            None,
            None,
            None,
        )
        .predicates
        .into_iter()
        .map(|mut rule| {
            if let Some(rest) = rule.target.strip_prefix("header:") {
                rule.target = format!("metadata:{rest}");
            }
            rule
        })
        .collect();

        let body_predicates = StubCandidate::from_maps(
            &ex.name,
            ex.match_mode,
            ex.is_default,
            ex.sort_order,
            None,
            None,
            None,
            (!ex.match_body.is_empty()).then_some(&ex.match_body),
        )
        .predicates;

        let rule = GrpcStubRule {
            path: grpc_api_normalized_path(api),
            call_type: call_type_str.to_owned(),
            grpc_status: lookup_case_insensitive(&ex.response_headers, "grpc-status")
                .unwrap_or("OK")
                .to_owned(),
            metadata_predicates,
            body_predicates,
            match_mode: ex.match_mode,
        };

        let res = match_grpc(grpc_req, &rule);
        if res.matched {
            let score = if ex.is_default { 0 } else { res.diagnostics.score };
            hits.push((ex, score));
        }
    }

    hits.sort_by(|(a, a_score), (b, b_score)| {
        a.is_default
            .cmp(&b.is_default)
            .then_with(|| b_score.cmp(a_score))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
            .then_with(|| a.name.cmp(&b.name))
    });

    hits.into_iter().next().map(|(stub, _)| stub)
}

#[allow(clippy::too_many_arguments)]
fn finish_grpc_error(
    state: &MockServerState,
    method: String,
    path: String,
    request_headers: BTreeMap<String, String>,
    matched_api_key: Option<String>,
    matched_example_name: Option<String>,
    grpc_status: u32,
    grpc_message: &str,
    request_preview: String,
    start_instant: Instant,
) -> Response<BoxBody> {
    let mut resp_headers = BTreeMap::new();
    resp_headers.insert("content-type".to_owned(), "application/grpc".to_owned());
    let clean_msg = sanitize_ascii(grpc_message);

    emit_traffic(
        state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Grpc,
            method,
            path,
            status_code: 200,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Miss,
            matched_api_key,
            matched_example_name,
            request_headers,
            response_headers: resp_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&clean_msg),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    build_grpc_http2_response(Vec::new(), &resp_headers, grpc_status, Some(&clean_msg))
}

pub(crate) fn build_grpc_http2_response(
    frames: Vec<Bytes>,
    headers: &BTreeMap<String, String>,
    grpc_status: u32,
    grpc_message: Option<&str>,
) -> Response<BoxBody> {
    let mut items: Vec<Result<Frame<Bytes>, Infallible>> =
        frames.into_iter().map(|b| Ok(Frame::data(b))).collect();

    let mut trailers = HeaderMap::new();
    if let Ok(status_val) = HeaderValue::from_str(&grpc_status.to_string()) {
        trailers.insert(HeaderName::from_static("grpc-status"), status_val);
    }
    if let Some(msg) = grpc_message.filter(|m| !m.is_empty()) {
        let encoded = utf8_percent_encode(msg, GRPC_MESSAGE_ENCODE_SET).to_string();
        if let Ok(msg_val) = HeaderValue::from_str(&encoded) {
            trailers.insert(HeaderName::from_static("grpc-message"), msg_val);
        }
    }
    items.push(Ok(Frame::trailers(trailers)));

    let body = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(items)));
    let mut builder = Response::builder().status(StatusCode::OK);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

// ---------------------------------------------------------------------------
// 3. SSE Handler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_sse_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    effective_path: String,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    client_ip: Option<String>,
    route_match: MatchedProtocolRoute,
    start_instant: Instant,
    drain_tx: mpsc::Sender<()>,
) -> Response<BoxBody> {
    let err_locale = resolve_error_locale_from_headers(&headers);
    let body_bytes =
        match read_incoming_body_limited(req.into_body(), DEFAULT_MAX_RESPONSE_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                let status_code = if err.code == "runner.body_too_large" {
                    413
                } else {
                    400
                };
                let resp_body = mock_error_json(status_code, &err, err_locale);
                let resp_headers = mock_error_headers(&err.code);
                emit_traffic(
                    &state,
                    MockTrafficEvent {
                        id: next_event_id(),
                        port: state.port,
                        protocol: ProtocolKind::Sse,
                        method,
                        path: raw_path,
                        status_code,
                        latency_ms: elapsed_ms(start_instant),
                        match_source: MockMatchSource::Miss,
                        matched_api_key: Some(route_match.display_api_key),
                        matched_example_name: None,
                        request_headers: headers,
                        response_headers: resp_headers.clone(),
                        request_preview: String::new(),
                        response_preview: truncate_preview(&resp_body),
                        timestamp_utc: Utc::now().to_rfc3339(),
                    },
                );
                return build_full_response(status_code, &resp_headers, Bytes::from(resp_body));
            }
        };

    let parsed_body = parse_request_body(&headers, &body_bytes);
    let request_preview = parsed_body.raw_text.clone();
    let body_json = parsed_body.json_body_for_template();

    let api = &snapshot.project.apis[route_match.api_index];
    let sse_req = SseRequest {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
        query: query.clone(),
    };

    // Validate SSE Accept semantics once via `match_sse`; all stub predicates (headers, query,
    // path_params, body, and MatchMode::All/Any + fallback) are evaluated by `select_stub_example`.
    let accept_ok = match_sse(
        &sse_req,
        &SseStubRule {
            path: String::new(),
            method: None,
            header_predicates: Vec::new(),
            ..SseStubRule::default()
        },
    )
    .matched;

    let stub_match_req = MatchRequest {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
        query: query.clone(),
        path_params: route_match.path_params.clone(),
        vars: snapshot.bank_vars.clone(),
        ..MatchRequest::default()
    }
    .with_parsed_body(&parsed_body);

    let selected = if accept_ok {
        select_stub_example(api, &stub_match_req)
    } else {
        None
    };

    let Some(stub) = selected else {
        let err = BilingualError::new(
            "mock.sse_not_found",
            "未匹配到对应的 SSE 示例桩",
            "No matching SSE stub example found",
        );
        let resp_body = mock_error_json(404, &err, err_locale);
        let resp_headers = mock_error_headers(&err.code);
        emit_traffic(
            &state,
            MockTrafficEvent {
                id: next_event_id(),
                port: state.port,
                protocol: ProtocolKind::Sse,
                method,
                path: raw_path,
                status_code: 404,
                latency_ms: elapsed_ms(start_instant),
                match_source: MockMatchSource::Miss,
                matched_api_key: Some(route_match.display_api_key),
                matched_example_name: None,
                request_headers: headers,
                response_headers: resp_headers.clone(),
                request_preview: truncate_preview(&request_preview),
                response_preview: truncate_preview(&resp_body),
                timestamp_utc: Utc::now().to_rfc3339(),
            },
        );
        return build_full_response(404, &resp_headers, Bytes::from(resp_body));
    };

    let initial_delay = compute_delay_ms(stub);
    if initial_delay > 0 {
        let mut shutdown_rx = state.shutdown_rx.clone();
        let _ = sleep_or_shutdown(Duration::from_millis(initial_delay), &mut shutdown_rx).await;
    }

    let all_events: Vec<SseEventSpec> = match &stub.sse_events {
        Some(list) if !list.is_empty() => list.clone(),
        _ if !stub.response_body.is_empty() => vec![SseEventSpec {
            event: String::new(),
            id: None,
            delay_ms: 0,
            data: stub.response_body.clone(),
        }],
        _ => Vec::new(),
    };
    let total_event_count = all_events.len();
    let resume_plan = resolve_sse_resume(&headers, all_events.iter().map(|ev| ev.id.as_deref()));
    let events: Vec<SseEventSpec> = if resume_plan.resumed {
        all_events
            .into_iter()
            .skip(resume_plan.start_index)
            .collect()
    } else {
        all_events
    };

    let status_code = if stub.status_code == 0 {
        200
    } else {
        stub.status_code
    };
    let mut resp_headers = merge_headers(&snapshot.project.project.global_headers, &stub.response_headers);
    resp_headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
    resp_headers.insert("cache-control".to_owned(), "no-cache".to_owned());

    let template_ctx = build_template_context(&TemplateRequestContext {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
        query: query.clone(),
        path_params: route_match.path_params.clone(),
        metadata: headers.clone(),
        body_json,
        raw_body: Some(request_preview.clone()),
        client_ip,
        env: snapshot.active_env.clone(),
        vars: snapshot.bank_vars.clone(),
        ..TemplateRequestContext::default()
    });
    let faker_locale = non_empty_owned(&snapshot.project.project.faker_locale);
    let outbound_policy = Arc::clone(&state.outbound_policy);
    let port = state.port;
    let mut shutdown_rx = state.shutdown_rx.clone();

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    let event_count = events.len();
    tokio::spawn(async move {
        let _sse_guard = drain_tx;
        for ev in events {
            if *shutdown_rx.borrow() || tx.is_closed() {
                break;
            }
            if ev.delay_ms > 0
                && !sleep_or_sse_cancel(Duration::from_millis(ev.delay_ms), &mut shutdown_rx, &tx)
                    .await
            {
                break;
            }
            if *shutdown_rx.borrow() || tx.is_closed() {
                break;
            }
            let rendered_data = render_text_async(
                ev.data.clone(),
                template_ctx.clone(),
                faker_locale.clone(),
                Arc::clone(&outbound_policy),
                port,
            )
            .await
            .unwrap_or_else(|_| ev.data.clone());
            let wire = format_sse_wire_frame(&ev.event, ev.id.as_deref(), &rendered_data);
            let mut sent = false;
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = tx.send(Ok(Frame::data(Bytes::from(wire.clone())))) => {
                        sent = res.is_ok();
                        break;
                    }
                }
            }
            if !sent {
                break;
            }
        }
    });

    let response_preview = if let Some(matched_id) = resume_plan
        .matched_last_event_id
        .as_deref()
        .filter(|_| resume_plan.resumed)
    {
        let safe_id = truncate_sse_resume_id(matched_id);
        format!("sse_stream({event_count}/{total_event_count} events, resumed_after={safe_id})")
    } else {
        format!("sse_stream({event_count} events)")
    };

    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Sse,
            method,
            path: raw_path,
            status_code,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Stub,
            matched_api_key: Some(route_match.display_api_key),
            matched_example_name: Some(stub.name.clone()),
            request_headers: headers,
            response_headers: resp_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview,
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    let body = BodyExt::boxed(StreamBody::new(ReceiverStream(rx)));
    build_streaming_response(status_code, &resp_headers, body)
}

async fn sleep_or_sse_cancel<T>(
    duration: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
    tx: &mpsc::Sender<T>,
) -> bool {
    if *shutdown_rx.borrow() || tx.is_closed() {
        return false;
    }
    let sleep = tokio::time::sleep(duration);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return false;
                }
            }
            () = tx.closed() => return false,
            () = &mut sleep => return true,
        }
    }
}

fn truncate_sse_resume_id(id: &str) -> String {
    id.chars().take(64).collect()
}

fn format_sse_wire_frame(event: &str, id: Option<&str>, data: &str) -> String {
    let mut out = String::new();
    let clean_event = event.replace(['\r', '\n'], "");
    if !clean_event.is_empty() {
        out.push_str("event: ");
        out.push_str(&clean_event);
        out.push('\n');
    }
    if let Some(id_val) = id {
        let clean_id = id_val.replace(['\r', '\n'], "");
        if !clean_id.is_empty() {
            out.push_str("id: ");
            out.push_str(&clean_id);
            out.push('\n');
        }
    }
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line.trim_end_matches('\r'));
        out.push('\n');
    }
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// 4. GraphQL Handler
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_graphql_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    effective_path: String,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    client_ip: Option<String>,
    route_match: MatchedProtocolRoute,
    start_instant: Instant,
) -> Response<BoxBody> {
    let err_locale = resolve_error_locale_from_headers(&headers);
    let body_bytes = match read_incoming_body_limited(req.into_body(), DEFAULT_MAX_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            let status_code = if err.code == "runner.body_too_large" {
                413
            } else {
                400
            };
            let resp_body = mock_error_json(status_code, &err, err_locale);
            let resp_headers = mock_error_headers(&err.code);
            emit_traffic(
                &state,
                MockTrafficEvent {
                    id: next_event_id(),
                    port: state.port,
                    protocol: ProtocolKind::Graphql,
                    method,
                    path: raw_path,
                    status_code,
                    latency_ms: elapsed_ms(start_instant),
                    match_source: MockMatchSource::Miss,
                    matched_api_key: Some(route_match.display_api_key),
                    matched_example_name: None,
                    request_headers: headers,
                    response_headers: resp_headers.clone(),
                    request_preview: String::new(),
                    response_preview: truncate_preview(&resp_body),
                    timestamp_utc: Utc::now().to_rfc3339(),
                },
            );
            return build_full_response(status_code, &resp_headers, Bytes::from(resp_body));
        }
    };

    let request_preview = String::from_utf8_lossy(&body_bytes).into_owned();
    let body_json: Option<Value> = serde_json::from_slice(&body_bytes).ok();

    let gql_req = GraphQlRequest::from_http_parts(
        method.clone(),
        effective_path.clone(),
        headers.clone(),
        &query,
        body_json.clone(),
    );

    let api = &snapshot.project.apis[route_match.api_index];
    let Some((stub, resolved_operation_name)) = select_graphql_stub(
        api,
        &gql_req,
        &query,
        &route_match.path_params,
        &snapshot.bank_vars,
    ) else {
        let err = BilingualError::new(
            "mock.graphql_not_found",
            "未匹配到对应的 GraphQL 示例桩",
            "No matching GraphQL stub example found",
        );
        let resp_body = mock_error_json(404, &err, err_locale);
        let resp_headers = mock_error_headers(&err.code);
        emit_traffic(
            &state,
            MockTrafficEvent {
                id: next_event_id(),
                port: state.port,
                protocol: ProtocolKind::Graphql,
                method,
                path: raw_path,
                status_code: 404,
                latency_ms: elapsed_ms(start_instant),
                match_source: MockMatchSource::Miss,
                matched_api_key: Some(route_match.display_api_key),
                matched_example_name: None,
                request_headers: headers,
                response_headers: resp_headers.clone(),
                request_preview: truncate_preview(&request_preview),
                response_preview: truncate_preview(&resp_body),
                timestamp_utc: Utc::now().to_rfc3339(),
            },
        );
        return build_full_response(404, &resp_headers, Bytes::from(resp_body));
    };

    let delay_ms = compute_delay_ms(stub);
    if delay_ms > 0 {
        let mut shutdown_rx = state.shutdown_rx.clone();
        let _ = sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await;
    }

    let mut ctx = build_template_context(&TemplateRequestContext {
        method: method.clone(),
        path: effective_path.clone(),
        headers: headers.clone(),
        query: query.clone(),
        path_params: route_match.path_params.clone(),
        metadata: headers.clone(),
        body_json,
        raw_body: Some(request_preview.clone()),
        client_ip,
        env: snapshot.active_env.clone(),
        vars: snapshot.bank_vars.clone(),
        ..TemplateRequestContext::default()
    });
    if let Value::Object(map) = &mut ctx {
        map.insert(
            "graphql".to_owned(),
            json!({
                "operationName": resolved_operation_name,
                "operation_name": resolved_operation_name,
                "query": gql_req.query,
                "variables": gql_req.variables.clone().unwrap_or_else(|| json!({})),
            }),
        );
    }

    let faker_locale = non_empty_owned(&snapshot.project.project.faker_locale);
    let rendered = match render_stub_body_async(
        stub.response_body.clone(),
        stub.response_format.clone(),
        ctx.clone(),
        faker_locale.clone(),
        Arc::clone(&state.outbound_policy),
        state.port,
    )
    .await
    {
        Ok(body) => body,
        Err(err) => {
            let resp_body = mock_error_json(500, &err, err_locale);
            let resp_headers = mock_error_headers(&err.code);
            emit_traffic(
                &state,
                MockTrafficEvent {
                    id: next_event_id(),
                    port: state.port,
                    protocol: ProtocolKind::Graphql,
                    method,
                    path: raw_path,
                    status_code: 500,
                    latency_ms: elapsed_ms(start_instant),
                    match_source: MockMatchSource::Stub,
                    matched_api_key: Some(route_match.display_api_key),
                    matched_example_name: Some(stub.name.clone()),
                    request_headers: headers,
                    response_headers: resp_headers.clone(),
                    request_preview: truncate_preview(&request_preview),
                    response_preview: truncate_preview(&resp_body),
                    timestamp_utc: Utc::now().to_rfc3339(),
                },
            );
            return build_full_response(500, &resp_headers, Bytes::from(resp_body));
        }
    };

    let status_code = if stub.status_code == 0 {
        200
    } else {
        stub.status_code
    };
    let mut resp_headers = render_response_headers_async(
        merge_headers(&snapshot.project.project.global_headers, &stub.response_headers),
        ctx,
        faker_locale,
        Arc::clone(&state.outbound_policy),
        state.port,
    )
    .await;
    strip_inline_framing_headers(&mut resp_headers);
    if !resp_headers.contains_key("content-type") {
        resp_headers.insert("content-type".to_owned(), "application/json".to_owned());
    }

    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Graphql,
            method,
            path: raw_path,
            status_code,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Stub,
            matched_api_key: Some(route_match.display_api_key),
            matched_example_name: Some(stub.name.clone()),
            request_headers: headers,
            response_headers: resp_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&rendered),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    build_full_response(status_code, &resp_headers, Bytes::from(rendered))
}

fn select_graphql_stub<'a>(
    api: &'a ApiSpec,
    gql_req: &GraphQlRequest,
    query: &BTreeMap<String, String>,
    path_params: &BTreeMap<String, String>,
    vars: &BTreeMap<String, Value>,
) -> Option<(&'a ExampleStub, Option<String>)> {
    if api.examples.is_empty() {
        return None;
    }

    let effective_variables = gql_req
        .variables
        .as_ref()
        .filter(|v| !v.is_null())
        .or_else(|| {
            gql_req
                .body
                .as_ref()
                .and_then(|b| b.get("variables"))
                .filter(|v| !v.is_null())
        })
        .cloned();

    let vars_match_req = MatchRequest {
        method: gql_req.method.clone(),
        path: gql_req.path.clone(),
        headers: gql_req.headers.clone(),
        body: effective_variables,
        vars: vars.clone(),
        ..MatchRequest::default()
    };
    let full_body_match_req = MatchRequest {
        method: gql_req.method.clone(),
        path: gql_req.path.clone(),
        headers: gql_req.headers.clone(),
        query: query.clone(),
        path_params: path_params.clone(),
        body: gql_req.body.clone(),
        vars: vars.clone(),
        ..MatchRequest::default()
    };

    let mut hits: Vec<(&ExampleStub, u32, Option<String>)> = Vec::new();
    for ex in &api.examples {
        let mut operation_name = None;
        let mut operation_operator = MatchOperator::EqualTo;
        let mut var_map = BTreeMap::new();
        let mut body_extra_map = BTreeMap::new();

        for (k, v) in &ex.match_body {
            if matches!(
                k.as_str(),
                "operationName"
                    | "operation_name"
                    | "$.operationName"
                    | "jsonpath:$.operationName"
                    | "$.operation_name"
                    | "jsonpath:$.operation_name"
            ) {
                let (op, val) = extract_string_operator_and_value(v);
                operation_operator = op;
                operation_name = val;
            } else if let Some(rest) = k.strip_prefix("jsonpath:$.variables.") {
                var_map.insert(format!("jsonpath:$.{rest}"), v.clone());
            } else if let Some(rest) = k.strip_prefix("$.variables.") {
                var_map.insert(format!("jsonpath:$.{rest}"), v.clone());
            } else if let Some(rest) = k.strip_prefix("variables.") {
                var_map.insert(format!("jsonpath:$.{rest}"), v.clone());
            } else if matches!(k.as_str(), "query" | "$.query" | "jsonpath:$.query") {
                body_extra_map.insert(k.clone(), v.clone());
            } else {
                var_map.insert(k.clone(), v.clone());
            }
        }

        let has_op_check = operation_name.is_some()
            || matches!(
                operation_operator,
                MatchOperator::Exists | MatchOperator::Absent
            );

        // Evaluate operationName (and extract parsed operationName) via `match_graphql`.
        let op_rule = GraphQlStubRule {
            path: String::new(),
            method: None,
            operation_name,
            operation_operator,
            variable_predicates: Vec::new(),
            header_predicates: Vec::new(),
            match_mode: MatchMode::All,
        };
        let op_res = match_graphql(gql_req, &op_rule);

        let header_and_var_predicates = StubCandidate::from_maps(
            &ex.name,
            ex.match_mode,
            ex.is_default,
            ex.sort_order,
            (!ex.match_headers.is_empty()).then_some(&ex.match_headers),
            None,
            None,
            (!var_map.is_empty()).then_some(&var_map),
        )
        .predicates;

        let extra_predicates = StubCandidate::from_maps(
            &ex.name,
            ex.match_mode,
            ex.is_default,
            ex.sort_order,
            None,
            (!ex.match_query.is_empty()).then_some(&ex.match_query),
            (!ex.match_path_params.is_empty()).then_some(&ex.match_path_params),
            (!body_extra_map.is_empty()).then_some(&body_extra_map),
        )
        .predicates;

        let mut total_predicates = 0usize;
        let mut passed_predicates = 0usize;

        if has_op_check {
            total_predicates += 1;
            if op_res.matched {
                passed_predicates += 1;
            }
        }

        for rule in &header_and_var_predicates {
            total_predicates += 1;
            if evaluate_rule(&vars_match_req, rule).matched {
                passed_predicates += 1;
            }
        }

        for rule in &extra_predicates {
            total_predicates += 1;
            if evaluate_rule(&full_body_match_req, rule).matched {
                passed_predicates += 1;
            }
        }

        let matched = if total_predicates == 0 {
            true
        } else {
            match ex.match_mode {
                MatchMode::All => passed_predicates == total_predicates,
                MatchMode::Any => passed_predicates >= 1,
            }
        };
        if !matched {
            continue;
        }

        let score = if ex.is_default {
            0
        } else if total_predicates == 0 {
            1
        } else {
            match ex.match_mode {
                MatchMode::All => 1_000_u32.saturating_add(
                    u32::try_from(total_predicates)
                        .unwrap_or(u32::MAX / 10)
                        .saturating_mul(10),
                ),
                MatchMode::Any => u32::try_from(passed_predicates)
                    .unwrap_or(u32::MAX / 5)
                    .saturating_mul(5),
            }
        };
        hits.push((ex, score, op_res.operation_name));
    }

    hits.sort_by(|(a, a_score, _), (b, b_score, _)| {
        a.is_default
            .cmp(&b.is_default)
            .then_with(|| b_score.cmp(a_score))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
            .then_with(|| a.name.cmp(&b.name))
    });

    hits.into_iter().next().map(|(stub, _, op)| (stub, op))
}

// ---------------------------------------------------------------------------
// 5. HTTP Handler (+ Static Assets + Upstream Proxy Passthrough)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_http_request(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    req: Request<Incoming>,
    method: String,
    raw_path: String,
    raw_query: Option<String>,
    stripped_path: Option<String>,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    client_ip: Option<String>,
    start_instant: Instant,
) -> Response<BoxBody> {
    let err_locale = resolve_error_locale_from_headers(&headers);
    let body_bytes = match read_incoming_body_limited(req.into_body(), DEFAULT_MAX_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            let status_code = if err.code == "runner.body_too_large" {
                413
            } else {
                400
            };
            let resp_body = mock_error_json(status_code, &err, err_locale);
            let resp_headers = mock_error_headers(&err.code);
            emit_traffic(
                &state,
                MockTrafficEvent {
                    id: next_event_id(),
                    port: state.port,
                    protocol: ProtocolKind::Http,
                    method,
                    path: raw_path,
                    status_code,
                    latency_ms: elapsed_ms(start_instant),
                    match_source: MockMatchSource::Miss,
                    matched_api_key: None,
                    matched_example_name: None,
                    request_headers: headers,
                    response_headers: resp_headers.clone(),
                    request_preview: String::new(),
                    response_preview: truncate_preview(&resp_body),
                    timestamp_utc: Utc::now().to_rfc3339(),
                },
            );
            return build_full_response(status_code, &resp_headers, Bytes::from(resp_body));
        }
    };

    let parsed_body = parse_request_body(&headers, &body_bytes);
    let request_preview = parsed_body.raw_text.clone();
    let body_json = parsed_body.json_body_for_template();

    let mut matched_api_key_on_miss: Option<String> = None;

    if let Some((effective_path, route_match)) =
        match_protocol_table(&snapshot.http_table, &method, stripped_path.as_deref())
    {
        let api = &snapshot.project.apis[route_match.api_index];
        let needs_per_request_runtime = state.resolve_mock_secrets
            || !api.pre_steps.is_empty()
            || !api.post_steps.is_empty()
            || api.examples.iter().any(|ex| !ex.pre_steps.is_empty());

        let (mut req_env, mut req_vars) = if needs_per_request_runtime {
            resolve_per_request_env_and_vars(&state, &snapshot).await
        } else {
            (serde_json::Map::new(), BTreeMap::new())
        };
        let mut step_traces: Vec<String> = Vec::new();
        let req_ns = if needs_per_request_runtime {
            Some(BTreeMap::from([(
                "request".to_owned(),
                json!({
                    "method": method,
                    "path": effective_path,
                    "headers": headers,
                    "query": query,
                    "path_params": route_match.path_params,
                    "body": body_json,
                }),
            )]))
        } else {
            None
        };
        if needs_per_request_runtime && !api.pre_steps.is_empty() {
            execute_mock_steps(
                &state,
                &snapshot,
                &api.pre_steps,
                &mut req_vars,
                &req_env,
                req_ns.as_ref().unwrap(),
                &mut step_traces,
            )
            .await;
        }

        let match_req = MatchRequest {
            method: method.clone(),
            path: effective_path.clone(),
            headers: headers.clone(),
            query: query.clone(),
            path_params: route_match.path_params.clone(),
            vars: if needs_per_request_runtime {
                req_vars.clone()
            } else {
                snapshot.bank_vars.clone()
            },
            ..MatchRequest::default()
        }
        .with_parsed_body(&parsed_body);

        if let Some(stub) = select_stub_example(api, &match_req) {
            if needs_per_request_runtime && !stub.pre_steps.is_empty() {
                execute_mock_steps(
                    &state,
                    &snapshot,
                    &stub.pre_steps,
                    &mut req_vars,
                    &req_env,
                    req_ns.as_ref().unwrap(),
                    &mut step_traces,
                )
                .await;
            }
            let delay_ms = compute_delay_ms(stub);
            if delay_ms > 0 {
                let mut shutdown_rx = state.shutdown_rx.clone();
                let _ = sleep_or_shutdown(Duration::from_millis(delay_ms), &mut shutdown_rx).await;
            }

            let status_code = if stub.status_code == 0 {
                200
            } else {
                stub.status_code
            };
            let post_env = if needs_per_request_runtime && !api.post_steps.is_empty() {
                Some(req_env.clone())
            } else {
                None
            };
            let ctx = build_template_context(&TemplateRequestContext {
                method: method.clone(),
                path: effective_path.clone(),
                headers: headers.clone(),
                query: query.clone(),
                path_params: route_match.path_params.clone(),
                metadata: headers.clone(),
                body_json,
                raw_body: Some(request_preview.clone()),
                form: parsed_body.form.clone(),
                client_ip,
                env: if needs_per_request_runtime {
                    std::mem::take(&mut req_env)
                } else {
                    snapshot.active_env.clone()
                },
                vars: if needs_per_request_runtime {
                    req_vars.clone()
                } else {
                    snapshot.bank_vars.clone()
                },
            });
            let faker_locale = non_empty_owned(&snapshot.project.project.faker_locale);
            let mut resp_headers = render_response_headers_async(
                merge_headers(&snapshot.project.project.global_headers, &stub.response_headers),
                ctx.clone(),
                faker_locale.clone(),
                Arc::clone(&state.outbound_policy),
                state.port,
            )
            .await;

            // Static asset delivery vs template rendering.
            if !stub.asset_delivery.trim().is_empty()
                && !stub.asset_delivery.trim().eq_ignore_ascii_case("inline")
            {
                let asset_ref = extract_asset_ref(stub);
                match resolve_static_asset(&state, &snapshot, asset_ref).await {
                    Ok(asset) => {
                        if !resp_headers.contains_key("content-type") {
                            resp_headers.insert("content-type".to_owned(), asset.mime_type);
                        }
                        if stub.asset_delivery.trim().eq_ignore_ascii_case("attachment")
                            && !resp_headers.contains_key("content-disposition")
                        {
                            let file_name = asset
                                .file_name
                                .unwrap_or_else(|| "asset.bin".to_owned())
                                .replace(['"', '\r', '\n', '\\'], "_");
                            resp_headers.insert(
                                "content-disposition".to_owned(),
                                format!("attachment; filename=\"{file_name}\""),
                            );
                        }
                        let preview_bytes =
                            &asset.bytes[..asset.bytes.len().min(TRAFFIC_PREVIEW_MAX_CHARS * 4)];
                        let preview = String::from_utf8_lossy(preview_bytes).into_owned();
                        emit_traffic(
                            &state,
                            MockTrafficEvent {
                                id: next_event_id(),
                                port: state.port,
                                protocol: ProtocolKind::Http,
                                method,
                                path: raw_path,
                                status_code,
                                latency_ms: elapsed_ms(start_instant),
                                match_source: MockMatchSource::Stub,
                                matched_api_key: Some(route_match.display_api_key),
                                matched_example_name: Some(stub.name.clone()),
                                request_headers: headers,
                                response_headers: resp_headers.clone(),
                                request_preview: truncate_preview(&request_preview),
                                response_preview: truncate_preview(&preview),
                                timestamp_utc: Utc::now().to_rfc3339(),
                            },
                        );
                        return build_full_response(
                            status_code,
                            &resp_headers,
                            Bytes::from(asset.bytes),
                        );
                    }
                    Err((err_status, err)) => {
                        let resp_body = mock_error_json(err_status, &err, err_locale);
                        let err_headers = mock_error_headers(&err.code);
                        emit_traffic(
                            &state,
                            MockTrafficEvent {
                                id: next_event_id(),
                                port: state.port,
                                protocol: ProtocolKind::Http,
                                method,
                                path: raw_path,
                                status_code: err_status,
                                latency_ms: elapsed_ms(start_instant),
                                match_source: MockMatchSource::Stub,
                                matched_api_key: Some(route_match.display_api_key),
                                matched_example_name: Some(stub.name.clone()),
                                request_headers: headers,
                                response_headers: err_headers.clone(),
                                request_preview: truncate_preview(&request_preview),
                                response_preview: truncate_preview(&resp_body),
                                timestamp_utc: Utc::now().to_rfc3339(),
                            },
                        );
                        return build_full_response(err_status, &err_headers, Bytes::from(resp_body));
                    }
                }
            }

            let rendered = match render_stub_body_async(
                stub.response_body.clone(),
                stub.response_format.clone(),
                ctx,
                faker_locale,
                Arc::clone(&state.outbound_policy),
                state.port,
            )
            .await
            {
                Ok(body) => body,
                Err(err) => {
                    let resp_body = mock_error_json(500, &err, err_locale);
                    let err_headers = mock_error_headers(&err.code);
                    emit_traffic(
                        &state,
                        MockTrafficEvent {
                            id: next_event_id(),
                            port: state.port,
                            protocol: ProtocolKind::Http,
                            method,
                            path: raw_path,
                            status_code: 500,
                            latency_ms: elapsed_ms(start_instant),
                            match_source: MockMatchSource::Stub,
                            matched_api_key: Some(route_match.display_api_key),
                            matched_example_name: Some(stub.name.clone()),
                            request_headers: headers,
                            response_headers: err_headers.clone(),
                            request_preview: truncate_preview(&request_preview),
                            response_preview: truncate_preview(&resp_body),
                            timestamp_utc: Utc::now().to_rfc3339(),
                        },
                    );
                    return build_full_response(500, &err_headers, Bytes::from(resp_body));
                }
            };

            strip_inline_framing_headers(&mut resp_headers);
            if !resp_headers.contains_key("content-type") {
                let default_ct = if stub.response_format.eq_ignore_ascii_case("json")
                    || rendered.trim_start().starts_with('{')
                    || rendered.trim_start().starts_with('[')
                {
                    "application/json"
                } else {
                    "text/plain; charset=utf-8"
                };
                resp_headers.insert("content-type".to_owned(), default_ct.to_owned());
            }

            if needs_per_request_runtime && !api.post_steps.is_empty() {
                let mut post_extra = req_ns.unwrap_or_default();
                post_extra.insert(
                    "response".to_owned(),
                    json!({
                        "status_code": status_code,
                        "headers": resp_headers,
                        "body": rendered,
                    }),
                );
                let empty_env = serde_json::Map::new();
                execute_mock_steps(
                    &state,
                    &snapshot,
                    &api.post_steps,
                    &mut req_vars,
                    post_env.as_ref().unwrap_or(&empty_env),
                    &post_extra,
                    &mut step_traces,
                )
                .await;
            }
            if !step_traces.is_empty() {
                resp_headers.insert("x-simmock-step-trace".to_owned(), step_traces.join(","));
            }

            emit_traffic(
                &state,
                MockTrafficEvent {
                    id: next_event_id(),
                    port: state.port,
                    protocol: ProtocolKind::Http,
                    method,
                    path: raw_path,
                    status_code,
                    latency_ms: elapsed_ms(start_instant),
                    match_source: MockMatchSource::Stub,
                    matched_api_key: Some(route_match.display_api_key),
                    matched_example_name: Some(stub.name.clone()),
                    request_headers: headers,
                    response_headers: resp_headers.clone(),
                    request_preview: truncate_preview(&request_preview),
                    response_preview: truncate_preview(&rendered),
                    timestamp_utc: Utc::now().to_rfc3339(),
                },
            );

            return build_full_response(status_code, &resp_headers, Bytes::from(rendered));
        }
        matched_api_key_on_miss = Some(route_match.display_api_key);
    }

    // Upstream proxy passthrough on Miss.
    if let Some((target_env_slug, record_on_miss)) = snapshot
        .project
        .project
        .upstream_proxy
        .as_ref()
        .filter(|p| p.enabled)
        .map(|p| (p.target_env_slug.clone(), p.record_on_miss))
    {
        return handle_upstream_proxy(
            state,
            snapshot,
            target_env_slug,
            record_on_miss,
            method,
            raw_path,
            raw_query,
            headers,
            body_bytes,
            request_preview,
            start_instant,
        )
        .await;
    }

    // 406 when route matched but no stub example matched; 404 when no route matched.
    let (miss_status, miss_err) = if matched_api_key_on_miss.is_some() {
        (
            406u16,
            BilingualError::new(
                "mock.stub_not_matched",
                format!("接口已命中但未匹配到任何示例桩：`{method} {raw_path}`"),
                format!(
                    "Route matched but no stub example matched `{} {}`",
                    sanitize_ascii(&method),
                    sanitize_ascii(&raw_path)
                ),
            ),
        )
    } else {
        (
            404u16,
            BilingualError::new(
                "mock.not_found",
                format!("未匹配到对应的 Mock 路由或示例桩：`{method} {raw_path}`"),
                format!(
                    "No matching mock route or stub example found for `{} {}`",
                    sanitize_ascii(&method),
                    sanitize_ascii(&raw_path)
                ),
            ),
        )
    };
    let miss_body = mock_error_json(miss_status, &miss_err, err_locale);
    let miss_headers = mock_error_headers(&miss_err.code);
    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Http,
            method,
            path: raw_path,
            status_code: miss_status,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Miss,
            matched_api_key: matched_api_key_on_miss,
            matched_example_name: None,
            request_headers: headers,
            response_headers: miss_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&miss_body),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );
    build_full_response(miss_status, &miss_headers, Bytes::from(miss_body))
}

#[allow(clippy::too_many_arguments)]
async fn handle_upstream_proxy(
    state: Arc<MockServerState>,
    snapshot: Arc<CompiledProjectSnapshot>,
    target_env_slug: String,
    record_on_miss: bool,
    method: String,
    raw_path: String,
    raw_query: Option<String>,
    headers: BTreeMap<String, String>,
    body_bytes: Vec<u8>,
    request_preview: String,
    start_instant: Instant,
) -> Response<BoxBody> {
    let base_url = match resolve_upstream_base_url(
        &snapshot.project,
        &target_env_slug,
        state.active_env_slug.as_deref(),
    ) {
        Ok(url) => url,
        Err(err) => {
            return finish_proxy_error(
                &state,
                method,
                raw_path,
                headers,
                request_preview,
                &err,
                start_instant,
            );
        }
    };

    let target_url = match build_upstream_target_url(&base_url, &raw_path, raw_query.as_deref()) {
        Ok(url) => url,
        Err(err) => {
            return finish_proxy_error(
                &state,
                method,
                raw_path,
                headers,
                request_preview,
                &err,
                start_instant,
            );
        }
    };

    let current_hop = match lookup_case_insensitive(&headers, "x-simmock-hop") {
        None => 0,
        Some(raw) => raw.trim().parse::<u32>().unwrap_or(u32::MAX),
    };
    let next_hop = current_hop.saturating_add(1);

    let mut proxy_headers = BTreeMap::new();
    for (k, v) in &headers {
        if !is_hop_by_hop_header(k)
            && !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("x-simmock-hop")
        {
            proxy_headers.insert(k.clone(), v.clone());
        }
    }
    proxy_headers.insert("x-simmock-hop".to_owned(), next_hop.to_string());

    let mut proxy_req = RunnerHttpRequest::new(method.clone(), target_url);
    proxy_req.headers = proxy_headers;
    if !body_bytes.is_empty() {
        proxy_req.body = Some(body_bytes);
    }

    let proxy_client = RunnerHttpClient::new(
        Arc::clone(&state.outbound_policy),
        OutboundCaller::MockPassthrough,
    )
    .with_local_mock_port(state.port);

    let upstream_resp = match proxy_client.execute_with_hop(proxy_req, next_hop).await {
        Ok(resp) => resp,
        Err(err) => {
            return finish_proxy_error(
                &state,
                method,
                raw_path,
                headers,
                request_preview,
                &err,
                start_instant,
            );
        }
    };

    let drop_content_encoding = upstream_resp.decompressed_from.is_some();
    let mut clean_resp_headers = BTreeMap::new();
    for (k, v) in &upstream_resp.headers {
        if !is_hop_by_hop_header(k)
            && !k.eq_ignore_ascii_case("content-length")
            && !(drop_content_encoding && k.eq_ignore_ascii_case("content-encoding"))
        {
            clean_resp_headers.insert(k.clone(), v.clone());
        }
    }

    let response_text = String::from_utf8_lossy(&upstream_resp.body).into_owned();
    if record_on_miss {
        let recorded_path =
            strip_base_path(&snapshot.normalized_base_path, &raw_path).unwrap_or_else(|| raw_path.clone());
        let api_key = format!("{}:{}", method.to_ascii_uppercase(), recorded_path);
        let seq = RECORDED_SEQ.fetch_add(1, Ordering::Relaxed);
        let response_format = if clean_resp_headers
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"))
        {
            "json".to_owned()
        } else {
            "text".to_owned()
        };
        let entry = RecordedStubEntry {
            protocol: ProtocolKind::Http,
            method: method.clone(),
            path: recorded_path,
            api_key,
            example: ExampleStub {
                name: format!("recorded-{seq}"),
                match_headers: BTreeMap::new(),
                match_query: BTreeMap::new(),
                match_body: BTreeMap::new(),
                match_mode: MatchMode::All,
                match_path_params: BTreeMap::new(),
                pre_steps: Vec::new(),
                status_code: upstream_resp.status,
                response_headers: clean_resp_headers.clone(),
                response_body: response_text.clone(),
                response_format,
                response_delay: 0,
                delay_strategy: "fixed".to_owned(),
                delay_min: 0,
                delay_max: 0,
                asset_delivery: "inline".to_owned(),
                is_recorded: true,
                sort_order: 0,
                is_default: false,
                sse_events: None,
                ws_rules: None,
            },
            recorded_at_utc: Utc::now().to_rfc3339(),
        };
        state.recorded_stubs.lock().await.push(entry);
    }

    emit_traffic(
        &state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Http,
            method,
            path: raw_path,
            status_code: upstream_resp.status,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Proxy,
            matched_api_key: None,
            matched_example_name: None,
            request_headers: headers,
            response_headers: clean_resp_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&response_text),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );

    build_full_response(
        upstream_resp.status,
        &clean_resp_headers,
        Bytes::from(upstream_resp.body),
    )
}

fn finish_proxy_error(
    state: &MockServerState,
    method: String,
    path: String,
    request_headers: BTreeMap<String, String>,
    request_preview: String,
    err: &BilingualError,
    start_instant: Instant,
) -> Response<BoxBody> {
    let err_locale = resolve_error_locale_from_headers(&request_headers);
    let resp_body = mock_error_json(502, err, err_locale);
    let resp_headers = mock_error_headers(&err.code);
    emit_traffic(
        state,
        MockTrafficEvent {
            id: next_event_id(),
            port: state.port,
            protocol: ProtocolKind::Http,
            method,
            path,
            status_code: 502,
            latency_ms: elapsed_ms(start_instant),
            match_source: MockMatchSource::Proxy,
            matched_api_key: None,
            matched_example_name: None,
            request_headers,
            response_headers: resp_headers.clone(),
            request_preview: truncate_preview(&request_preview),
            response_preview: truncate_preview(&resp_body),
            timestamp_utc: Utc::now().to_rfc3339(),
        },
    );
    build_full_response(502, &resp_headers, Bytes::from(resp_body))
}

// ---------------------------------------------------------------------------
// Static Asset Resolution (Strict Path-Traversal & Symlink-Escape Guard)
// ---------------------------------------------------------------------------

struct ResolvedAsset {
    bytes: Vec<u8>,
    mime_type: String,
    file_name: Option<String>,
}

fn extract_asset_ref(stub: &ExampleStub) -> &str {
    let body_trimmed = stub.response_body.trim();
    if !body_trimmed.is_empty() {
        return body_trimmed;
    }
    if let Some((_, rhs)) = stub.asset_delivery.split_once(':') {
        return rhs.trim();
    }
    ""
}

async fn resolve_static_asset(
    state: &MockServerState,
    snapshot: &CompiledProjectSnapshot,
    asset_ref: &str,
) -> Result<ResolvedAsset, (u16, BilingualError)> {
    if asset_ref.is_empty() {
        return Err((
            404,
            BilingualError::new(
                "mock.asset_not_found",
                "静态资源引用为空",
                "Static asset reference is empty",
            ),
        ));
    }

    // 1. Check manifest entry first (resolving asset_key -> relative_path + mime_type).
    if let Some(entry) = snapshot
        .assets_by_key
        .get(asset_ref)
        .or_else(|| snapshot.assets_by_path.get(asset_ref))
    {
        if let Some(bytes) = state
            .inline_assets
            .get(&entry.asset_key)
            .or_else(|| state.inline_assets.get(&entry.relative_path))
        {
            return Ok(ResolvedAsset {
                bytes: bytes.clone(),
                mime_type: non_empty_mime(&entry.mime_type),
                file_name: extract_file_name(&entry.relative_path),
            });
        }
        let Some(root) = state.asset_root.as_deref() else {
            return Err((
                404,
                BilingualError::new(
                    "mock.asset_not_found",
                    format!("未找到静态资源 `{}`（未配置资源根目录）", entry.asset_key),
                    format!(
                        "Static asset `{}` not found (no asset_root configured)",
                        sanitize_ascii(&entry.asset_key)
                    ),
                ),
            ));
        };
        let bytes = read_guarded_asset_file(root, &entry.relative_path).await?;
        return Ok(ResolvedAsset {
            bytes,
            mime_type: non_empty_mime(&entry.mime_type),
            file_name: extract_file_name(&entry.relative_path),
        });
    }

    // 2. Check inline_assets directly by ref.
    if let Some(bytes) = state.inline_assets.get(asset_ref) {
        return Ok(ResolvedAsset {
            bytes: bytes.clone(),
            mime_type: "application/octet-stream".to_owned(),
            file_name: extract_file_name(asset_ref),
        });
    }

    // 3. Validate relative path (even before checking asset_root so traversal always returns 403).
    validate_relative_asset_path(asset_ref)?;

    let Some(root) = state.asset_root.as_deref() else {
        return Err((
            404,
            BilingualError::new(
                "mock.asset_not_found",
                format!("未找到静态资源 `{asset_ref}`"),
                format!("Static asset `{}` not found", sanitize_ascii(asset_ref)),
            ),
        ));
    };

    let bytes = read_guarded_asset_file(root, asset_ref).await?;
    Ok(ResolvedAsset {
        bytes,
        mime_type: guess_mime_from_path(asset_ref).to_owned(),
        file_name: extract_file_name(asset_ref),
    })
}

fn validate_relative_asset_path(raw: &str) -> Result<PathBuf, (u16, BilingualError)> {
    if raw.is_empty() || raw.contains('\0') {
        return Err((
            403,
            BilingualError::new(
                "mock.asset_forbidden",
                "拒绝访问非法静态资源路径",
                "Rejected invalid static asset path",
            ),
        ));
    }

    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err((
            403,
            BilingualError::new(
                "mock.asset_forbidden",
                "禁止使用绝对路径读取静态资源",
                "Absolute static asset paths are forbidden",
            ),
        ));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err((
                    403,
                    BilingualError::new(
                        "mock.asset_forbidden",
                        "检测到静态资源路径穿越（禁止包含 `..` 或根路径）",
                        "Static asset path traversal rejected (`..` or rooted path forbidden)",
                    ),
                ));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err((
            403,
            BilingualError::new(
                "mock.asset_forbidden",
                "静态资源路径不能为空",
                "Static asset path must not be empty",
            ),
        ));
    }

    Ok(clean)
}

fn resolve_asset_file_bytes_sync(root: &Path, rel: &str) -> Result<Vec<u8>, (u16, BilingualError)> {
    let clean_rel = validate_relative_asset_path(rel)?;
    let canonical_root = std::fs::canonicalize(root).map_err(|_| {
        (
            404,
            BilingualError::new(
                "mock.asset_not_found",
                "静态资源根目录不存在",
                "Static asset root directory does not exist",
            ),
        )
    })?;

    let candidate = canonical_root.join(&clean_rel);
    let canonical_target = std::fs::canonicalize(&candidate).map_err(|_| {
        (
            404,
            BilingualError::new(
                "mock.asset_not_found",
                format!("未找到静态资源文件 `{rel}`"),
                format!("Static asset file `{}` not found", sanitize_ascii(rel)),
            ),
        )
    })?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err((
            403,
            BilingualError::new(
                "mock.asset_forbidden",
                "检测到静态资源越界符号链接逃逸，已拒绝读取",
                "Static asset symlink escape outside asset_root rejected",
            ),
        ));
    }

    if !canonical_target.is_file() {
        return Err((
            403,
            BilingualError::new(
                "mock.asset_forbidden",
                "静态资源目标不是普通文件",
                "Static asset target is not a regular file",
            ),
        ));
    }

    use std::io::Read as _;

    let file = std::fs::File::open(&canonical_target).map_err(|e| {
        let detail = e.to_string();
        (
            500,
            BilingualError::new(
                "mock.asset_read_failed",
                format!("打开静态资源失败: {detail}"),
                format!("Failed to open static asset: {}", sanitize_ascii(&detail)),
            ),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        let detail = e.to_string();
        (
            500,
            BilingualError::new(
                "mock.asset_read_failed",
                format!("读取静态资源元数据失败: {detail}"),
                format!(
                    "Failed to read static asset metadata: {}",
                    sanitize_ascii(&detail)
                ),
            ),
        )
    })?;
    let file_len = meta.len();
    if file_len > DEFAULT_MAX_RESPONSE_BYTES as u64 {
        let observed = usize::try_from(file_len).unwrap_or(usize::MAX);
        return Err((
            413,
            error::body_too_large(DEFAULT_MAX_RESPONSE_BYTES, observed),
        ));
    }

    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take((DEFAULT_MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            let detail = e.to_string();
            (
                500,
                BilingualError::new(
                    "mock.asset_read_failed",
                    format!("读取静态资源失败: {detail}"),
                    format!("Failed to read static asset: {}", sanitize_ascii(&detail)),
                ),
            )
        })?;
    if bytes.len() > DEFAULT_MAX_RESPONSE_BYTES {
        return Err((
            413,
            error::body_too_large(DEFAULT_MAX_RESPONSE_BYTES, bytes.len()),
        ));
    }
    Ok(bytes)
}

async fn read_guarded_asset_file(root: &Path, rel: &str) -> Result<Vec<u8>, (u16, BilingualError)> {
    let root_owned = root.to_path_buf();
    let rel_owned = rel.to_owned();
    tokio::task::spawn_blocking(move || resolve_asset_file_bytes_sync(&root_owned, &rel_owned))
        .await
        .map_err(|e| {
            let detail = e.to_string();
            (
                500,
                BilingualError::new(
                    "mock.asset_read_failed",
                    format!("读取静态资源任务异常: {detail}"),
                    format!(
                        "Static asset reader task failed: {}",
                        sanitize_ascii(&detail)
                    ),
                ),
            )
        })?
}

// ---------------------------------------------------------------------------
// Template Rendering Helpers (Isolated on spawn_blocking)
// ---------------------------------------------------------------------------

fn build_template_engine(
    faker_locale: Option<&str>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> TemplateEngine {
    let runner_http = RunnerHttpClient::new(Arc::clone(&outbound_policy), OutboundCaller::TemplateHttpFn)
        .with_local_mock_port(port);
    let guarded_http = GuardedHttpClient::new(
        outbound_policy,
        Arc::new(RunnerHttpTransport::new(runner_http)),
        OutboundCaller::TemplateHttpFn,
    )
    .with_local_mock_port(port);

    TemplateEngine::new()
        .with_locale(faker_locale)
        .with_http_client(guarded_http)
}

async fn render_text_async(
    template: String,
    ctx: Value,
    faker_locale: Option<String>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> Result<String, BilingualError> {
    if !template.contains("${") {
        return Ok(template);
    }
    tokio::task::spawn_blocking(move || {
        let mut engine = build_template_engine(faker_locale.as_deref(), outbound_policy, port);
        let ctx = engine.expand_context_vars(&ctx, VarExpandOptions::default())?;
        engine.render_text(&template, &ctx)
    })
    .await
    .map_err(|e| {
        let detail = e.to_string();
        error::protocol_error(
            format!("模板渲染任务异常: {detail}"),
            format!("template rendering task failed: {}", sanitize_ascii(&detail)),
        )
    })?
}

async fn render_json_value_async(
    template: String,
    ctx: Value,
    faker_locale: Option<String>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> Result<Value, BilingualError> {
    tokio::task::spawn_blocking(move || {
        let mut engine = build_template_engine(faker_locale.as_deref(), outbound_policy, port);
        let ctx = engine.expand_context_vars(&ctx, VarExpandOptions::default())?;
        if let Ok(parsed) = serde_json::from_str::<Value>(&template) {
            engine.render_json(&parsed, &ctx)
        } else {
            let rendered_text = engine.render_text(&template, &ctx)?;
            serde_json::from_str::<Value>(&rendered_text).map_err(|e| {
                let detail = e.to_string();
                error::protocol_error(
                    format!("渲染结果不是有效 JSON: {detail}"),
                    format!(
                        "rendered payload is not valid JSON: {}",
                        sanitize_ascii(&detail)
                    ),
                )
            })
        }
    })
    .await
    .map_err(|e| {
        let detail = e.to_string();
        error::protocol_error(
            format!("模板渲染任务异常: {detail}"),
            format!("template rendering task failed: {}", sanitize_ascii(&detail)),
        )
    })?
}

async fn render_stub_body_async(
    response_body: String,
    response_format: String,
    ctx: Value,
    faker_locale: Option<String>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> Result<String, BilingualError> {
    if response_body.is_empty() {
        return Ok(String::new());
    }
    tokio::task::spawn_blocking(move || {
        let mut engine = build_template_engine(faker_locale.as_deref(), outbound_policy, port);
        let ctx = engine.expand_context_vars(&ctx, VarExpandOptions::default())?;
        let prefer_json = response_format.is_empty() || response_format.eq_ignore_ascii_case("json");
        if prefer_json {
            if let Ok(parsed) = serde_json::from_str::<Value>(&response_body) {
                if matches!(parsed, Value::Object(_) | Value::Array(_))
                    || response_format.eq_ignore_ascii_case("json")
                {
                    let rendered = engine.render_json(&parsed, &ctx)?;
                    return serde_json::to_string(&rendered).map_err(|e| {
                        let detail = e.to_string();
                        error::protocol_error(
                            format!("序列化渲染 JSON 响应失败: {detail}"),
                            format!(
                                "failed to serialize rendered JSON response: {}",
                                sanitize_ascii(&detail)
                            ),
                        )
                    });
                }
            }
        }
        engine.render_text(&response_body, &ctx)
    })
    .await
    .map_err(|e| {
        let detail = e.to_string();
        error::protocol_error(
            format!("模板渲染任务异常: {detail}"),
            format!("template rendering task failed: {}", sanitize_ascii(&detail)),
        )
    })?
}

async fn render_response_headers_async(
    headers: BTreeMap<String, String>,
    ctx: Value,
    faker_locale: Option<String>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    port: u16,
) -> BTreeMap<String, String> {
    let has_templates = headers
        .iter()
        .any(|(k, v)| k.contains("${") || v.contains("${"));
    if !has_templates {
        return headers;
    }
    tokio::task::spawn_blocking(move || {
        let mut engine = build_template_engine(faker_locale.as_deref(), outbound_policy, port);
        let ctx = engine
            .expand_context_vars(&ctx, VarExpandOptions::default())
            .unwrap_or(ctx);
        let mut out = BTreeMap::new();
        for (k, v) in headers {
            let rendered_key = if k.contains("${") {
                engine.render_text(&k, &ctx).unwrap_or(k)
            } else {
                k
            };
            if rendered_key.trim().is_empty() {
                continue;
            }
            let rendered = if v.contains("${") {
                engine.render_text(&v, &ctx).unwrap_or(v)
            } else {
                v
            };
            out.insert(rendered_key, rendered);
        }
        out
    })
    .await
    .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Utility & Protocol Matching Helpers
// ---------------------------------------------------------------------------

struct MatchedProtocolRoute {
    api_index: usize,
    display_api_key: String,
    path_params: BTreeMap<String, String>,
}

fn match_protocol_table(
    table: &CompiledProtocolTable,
    method: &str,
    effective_path: Option<&str>,
) -> Option<(String, MatchedProtocolRoute)> {
    let path = effective_path?;
    let res = table.routes.match_route(&RouteRequest {
        method: method.to_owned(),
        path: path.to_owned(),
    });
    if !res.matched {
        return None;
    }
    let route_key = res.api_key?;
    let &api_index = table.api_indices.get(&route_key)?;
    let display_api_key = table
        .display_keys
        .get(&route_key)
        .cloned()
        .unwrap_or(route_key);
    Some((
        path.to_owned(),
        MatchedProtocolRoute {
            api_index,
            display_api_key,
            path_params: res.path_params,
        },
    ))
}

fn select_stub_example<'a>(api: &'a ApiSpec, match_req: &MatchRequest) -> Option<&'a ExampleStub> {
    if api.examples.is_empty() {
        return None;
    }
    let candidate_keys: Vec<String> = api
        .examples
        .iter()
        .enumerate()
        .map(|(idx, ex)| format!("{}\0{idx:08}", ex.name))
        .collect();
    let candidates: Vec<StubCandidate> = api
        .examples
        .iter()
        .zip(candidate_keys.iter())
        .map(|(ex, key)| {
            StubCandidate::from_maps(
                key,
                ex.match_mode,
                ex.is_default,
                ex.sort_order,
                (!ex.match_headers.is_empty()).then_some(&ex.match_headers),
                (!ex.match_query.is_empty()).then_some(&ex.match_query),
                (!ex.match_path_params.is_empty()).then_some(&ex.match_path_params),
                (!ex.match_body.is_empty()).then_some(&ex.match_body),
            )
        })
        .collect();
    let res = match_stub(&candidates, match_req);
    let winning_key = res.stub_name?;
    let (_, idx_str) = winning_key.rsplit_once('\0')?;
    let idx = idx_str.parse::<usize>().ok()?;
    api.examples.get(idx)
}

fn compute_delay_ms(stub: &ExampleStub) -> u64 {
    let strategy = stub.delay_strategy.trim().to_ascii_lowercase();
    match strategy.as_str() {
        "random" | "uniform" => {
            let low = stub.delay_min.min(stub.delay_max);
            let high = stub.delay_min.max(stub.delay_max);
            if low == high {
                low
            } else {
                rand::thread_rng().gen_range(low..=high)
            }
        }
        _ => stub.response_delay,
    }
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => !(changed.is_err() || *shutdown_rx.borrow()),
        () = tokio::time::sleep(duration) => true,
    }
}

fn canonical_api_key(api: &ApiSpec) -> String {
    if api.protocol == ProtocolKind::Grpc {
        return format!("/{}", grpc_api_normalized_path(api));
    }
    let method = api.method.trim().to_ascii_uppercase();
    if method.is_empty() {
        api.path.clone()
    } else {
        format!("{method}:{}", api.path)
    }
}

fn grpc_api_normalized_path(api: &ApiSpec) -> String {
    let trimmed = api.path.trim().trim_start_matches('/');
    if !trimmed.is_empty() {
        return trimmed.to_owned();
    }
    if let Some(grpc) = &api.grpc {
        return format!(
            "{}/{}",
            grpc.service.trim().trim_start_matches('/'),
            grpc.method_name.trim().trim_start_matches('/')
        );
    }
    String::new()
}

pub(crate) fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

pub(crate) fn strip_base_path(normalized_base_path: &str, raw_path: &str) -> Option<String> {
    if normalized_base_path.is_empty() {
        return Some(raw_path.to_owned());
    }
    if raw_path == normalized_base_path {
        return Some("/".to_owned());
    }
    raw_path
        .strip_prefix(normalized_base_path)
        .filter(|rest| rest.starts_with('/'))
        .map(str::to_owned)
}

fn resolve_active_env(
    project: &SimMockProjectEnvelope,
    active_env_slug: Option<&str>,
) -> serde_json::Map<String, Value> {
    let mut env_map = serde_json::Map::new();

    let selected_env = active_env_slug
        .and_then(|slug| project.environments.iter().find(|e| e.slug == slug))
        .or_else(|| project.environments.iter().find(|e| e.is_default))
        .or_else(|| project.environments.first());

    if let Some(env) = selected_env {
        for var in &env.variables {
            if !var.is_secret {
                if let Some(val) = &var.default_value {
                    env_map.insert(var.key.clone(), Value::String(val.clone()));
                }
            }
        }
    }

    env_map
}

struct NullSecretProvider;

#[async_trait::async_trait]
impl SecretProvider for NullSecretProvider {
    async fn get_secret(&self, _secret_ref: &str) -> Result<Option<String>, BilingualError> {
        Ok(None)
    }
}

async fn resolve_per_request_env_and_vars(
    state: &MockServerState,
    snapshot: &CompiledProjectSnapshot,
) -> (serde_json::Map<String, Value>, BTreeMap<String, Value>) {
    let mut env_map = snapshot.active_env.clone();
    let mut vars = snapshot.bank_vars.clone();

    if !state.resolve_mock_secrets {
        return (env_map, vars);
    }
    let Some(provider) = state.secrets.as_ref() else {
        return (env_map, vars);
    };
    let pc = Some(snapshot.project.project.code.as_str());

    if let Some(env) = snapshot
        .project
        .environments
        .iter()
        .find(|e| e.slug == snapshot.active_env_slug)
    {
        for var in &env.variables {
            if var.is_secret {
                let sref = env_secret_ref("project", pc, &env.slug, &var.key);
                if let Ok(Some(secret)) = provider.get_secret(&sref).await {
                    env_map.insert(var.key.clone(), Value::String(secret));
                }
            }
        }
    }

    for set in &snapshot.project.bank.sets {
        for var in &set.variables {
            if var.is_secret {
                let sym = bank_var_symbol(var);
                let sref = bank_set_secret_ref("project", pc, &set.slug, &var.key);
                if let Ok(Some(secret)) = provider.get_secret(&sref).await {
                    let entry = vars
                        .entry(set.slug.clone())
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Value::Object(map) = entry {
                        map.insert(sym.to_owned(), Value::String(secret.clone()));
                    }
                    if set.slug == "global"
                        && !snapshot.project.bank.sets.iter().any(|s| s.slug == sym)
                    {
                        vars.insert(sym.to_owned(), Value::String(secret));
                    }
                }
            }
        }
    }

    (env_map, vars)
}

fn find_mock_bank_op<'a>(
    snapshot: &'a CompiledProjectSnapshot,
    step: &ScenarioStepSpec,
) -> Option<&'a BankOperationSpec> {
    let op_key = step.operation_key.as_deref()?.trim();
    if let Some(slug) = step
        .operation_set_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return snapshot
            .project
            .bank
            .sets
            .iter()
            .find(|s| s.slug == slug)
            .and_then(|s| s.operations.iter().find(|o| o.key == op_key));
    }
    snapshot
        .project
        .bank
        .sets
        .iter()
        .flat_map(|s| s.operations.iter())
        .find(|o| o.key == op_key)
}

async fn execute_mock_steps(
    state: &MockServerState,
    snapshot: &CompiledProjectSnapshot,
    steps: &[ScenarioStepSpec],
    vars: &mut BTreeMap<String, Value>,
    env_map: &serde_json::Map<String, Value>,
    base_extra: &BTreeMap<String, Value>,
    trace_out: &mut Vec<String>,
) {
    let mut runnable = Vec::with_capacity(steps.len());
    for step in steps {
        match step.kind {
            ScenarioStepKind::BankOp => {
                if let Some(op) = find_mock_bank_op(snapshot, step) {
                    if op.is_write
                        && matches!(
                            op.op_type,
                            BankOperationType::DbQuery | BankOperationType::RedisCmd
                        )
                        && !state.allow_write_steps
                    {
                        trace_out.push(format!("skipped_write_guard:{}", step.id));
                        continue;
                    }
                }
                runnable.push(step.clone());
            }
            ScenarioStepKind::Delay => {
                let mut clamped = step.clone();
                clamped.delay_ms = Some(step.delay_ms.unwrap_or(0).min(500));
                runnable.push(clamped);
            }
            _ => runnable.push(step.clone()),
        }
    }
    if runnable.is_empty() {
        return;
    }

    let secret_provider: Arc<dyn SecretProvider> = if state.resolve_mock_secrets {
        state
            .secrets
            .clone()
            .unwrap_or_else(|| Arc::new(NullSecretProvider))
    } else {
        Arc::new(NullSecretProvider)
    };
    // Mock mode always keeps persistent bank writeback disabled.
    let _ = state.allow_persistent_writeback;
    let mut cfg = crate::scenario::ScenarioRunConfig::new(
        snapshot.project.clone(),
        Arc::clone(&state.outbound_policy),
        secret_provider,
    )
    .with_local_mock_port(Some(state.port))
    .with_allow_persistent_writeback(false)
    .with_set_var_default_target_global(true);
    if !snapshot.active_env_slug.is_empty() {
        cfg = cfg.with_env_slug(snapshot.active_env_slug.clone());
    }
    if let Some(root) = &state.asset_root {
        cfg = cfg.with_sqlite_root(root.clone());
    }
    let Ok(executor) = crate::scenario::ScenarioExecutor::build(cfg).await else {
        return;
    };
    let mut extra = base_extra.clone();
    extra.insert("env".to_owned(), Value::Object(env_map.clone()));
    let _ = executor
        .run_phase(crate::worker::ScenarioPhase::Main, &runnable, vars, &extra, false)
        .await;
    executor.close().await;
}

fn resolve_bank_vars(project: &SimMockProjectEnvelope) -> BTreeMap<String, Value> {
    let mut vars = BTreeMap::new();

    for set in &project.bank.sets {
        let mut set_map = serde_json::Map::new();
        for bank_var in &set.variables {
            if bank_var.is_secret {
                continue;
            }
            let sym = bank_var_symbol(bank_var);
            if sym.is_empty() {
                continue;
            }
            if let Some(val) = &bank_var.value {
                set_map.insert(sym.to_owned(), Value::String(val.clone()));
                // Keep flat global slot only as internal compatibility for non-colliding keys.
                if set.slug == "global" && !project.bank.sets.iter().any(|s| s.slug == sym) {
                    vars.insert(sym.to_owned(), Value::String(val.clone()));
                }
            }
        }
        vars.insert(set.slug.clone(), Value::Object(set_map));
    }

    vars
}

fn resolve_upstream_base_url(
    project: &SimMockProjectEnvelope,
    target_env_slug: &str,
    active_env_slug: Option<&str>,
) -> Result<String, BilingualError> {
    let env = if !target_env_slug.trim().is_empty() {
        project
            .environments
            .iter()
            .find(|e| e.slug == target_env_slug.trim())
    } else {
        active_env_slug
            .and_then(|slug| project.environments.iter().find(|e| e.slug == slug))
            .or_else(|| project.environments.iter().find(|e| e.is_default))
            .or_else(|| project.environments.first())
    };

    let Some(env) = env else {
        return Err(error::invalid_url(
            format!("未找到透传代理目标环境 `{target_env_slug}`"),
            format!(
                "upstream proxy target environment `{}` not found",
                sanitize_ascii(target_env_slug)
            ),
        ));
    };

    env.variables
        .iter()
        .find(|v| !v.is_secret && v.key.eq_ignore_ascii_case("BASE_URL"))
        .and_then(|v| v.default_value.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            error::invalid_url(
                format!("透传代理环境 `{}` 缺少非敏感变量 BASE_URL", env.slug),
                format!(
                    "upstream proxy environment `{}` is missing non-secret BASE_URL",
                    sanitize_ascii(&env.slug)
                ),
            )
        })
}

fn build_upstream_target_url(
    base_url: &str,
    raw_path: &str,
    raw_query: Option<&str>,
) -> Result<String, BilingualError> {
    let trimmed_base = base_url.trim().trim_end_matches('/');
    let path_part = if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    let joined = match raw_query.filter(|q| !q.is_empty()) {
        Some(q) => format!("{trimmed_base}{path_part}?{q}"),
        None => format!("{trimmed_base}{path_part}"),
    };
    Url::parse(&joined).map_err(|e| {
        let detail = e.to_string();
        error::invalid_url(
            format!("构造透传目标 URL 失败: {detail}"),
            format!(
                "failed to build upstream target URL: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;
    Ok(joined)
}

fn extract_string_operator_and_value(spec: &Value) -> (MatchOperator, Option<String>) {
    let cand = StubCandidate::from_maps(
        "tmp",
        MatchMode::All,
        false,
        0,
        Some(&BTreeMap::from([("k".to_owned(), spec.clone())])),
        None,
        None,
        None,
    );
    let Some(PredicateRule {
        operator, expected, ..
    }) = cand.predicates.into_iter().next()
    else {
        return (MatchOperator::EqualTo, None);
    };
    let val = expected.and_then(|v| match v {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    });
    (operator, val)
}

fn is_websocket_upgrade(headers: &BTreeMap<String, String>) -> bool {
    let upgrade_ws = lookup_case_insensitive(headers, "upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let conn_upgrade = lookup_case_insensitive(headers, "connection").is_some_and(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    upgrade_ws && conn_upgrade
}

pub(crate) fn is_grpc_request(headers: &BTreeMap<String, String>) -> bool {
    lookup_case_insensitive(headers, "content-type").is_some_and(|ct| {
        let lower = ct.trim().to_ascii_lowercase();
        lower
            .strip_prefix("application/grpc")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(';') || rest.starts_with('+'))
    })
}

fn is_sse_accept(headers: &BTreeMap<String, String>) -> bool {
    lookup_case_insensitive(headers, "accept")
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/event-stream"))
}

fn compute_ws_accept_key(sec_ws_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_ws_key.as_bytes());
    hasher.update(WS_ACCEPT_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

pub(crate) fn parse_query_params(raw_query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(q) = raw_query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), v.into_owned());
        }
    }
    map
}

async fn read_incoming_body_limited(
    mut body: Incoming,
    limit: usize,
) -> Result<Vec<u8>, BilingualError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            let detail = e.to_string();
            error::protocol_error(
                format!("读取请求体失败: {detail}"),
                format!("failed to read request body: {}", sanitize_ascii(&detail)),
            )
        })?;
        if let Some(chunk) = frame.data_ref() {
            let next_len = out.len().saturating_add(chunk.len());
            if next_len > limit {
                return Err(error::body_too_large(limit, next_len));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

fn merge_headers(
    global_headers: &BTreeMap<String, String>,
    stub_headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    for (k, v) in global_headers {
        merged.insert(k.trim().to_ascii_lowercase(), v.clone());
    }
    for (k, v) in stub_headers {
        merged.insert(k.trim().to_ascii_lowercase(), v.clone());
    }
    merged
}

pub(crate) fn build_full_response(
    status_code: u16,
    headers: &BTreeMap<String, String>,
    body: Bytes,
) -> Response<BoxBody> {
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(Full::new(body).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

fn build_streaming_response(
    status_code: u16,
    headers: &BTreeMap<String, String>,
    body: BoxBody,
) -> Response<BoxBody> {
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

pub(crate) fn mock_error_headers(err_code: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "content-type".to_owned(),
            "application/json; charset=utf-8".to_owned(),
        ),
        (SIMMOCK_ERROR_CODE_HEADER.to_owned(), err_code.to_owned()),
    ])
}

fn emit_traffic(state: &MockServerState, event: MockTrafficEvent) {
    if let Some(tx) = &state.traffic_tx {
        // Non-blocking try_send ensures a slow/full telemetry consumer never stalls live traffic.
        let _ = tx.try_send(event);
    }
}

fn next_event_id() -> String {
    let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("evt-{seq}")
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn truncate_preview(raw: &str) -> String {
    if raw.chars().count() <= TRAFFIC_PREVIEW_MAX_CHARS {
        raw.to_owned()
    } else {
        raw.chars().take(TRAFFIC_PREVIEW_MAX_CHARS).collect()
    }
}

fn strip_inline_framing_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !is_hop_by_hop_header(k)
            && !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("content-encoding")
    });
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn ws_frame_type_str(frame_type: WsFrameType) -> &'static str {
    match frame_type {
        WsFrameType::Text => "text",
        WsFrameType::Binary => "binary",
    }
}

fn non_empty_owned(s: &str) -> Option<String> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn non_empty_mime(mime: &str) -> String {
    let trimmed = mime.trim();
    if trimmed.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn extract_file_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
}

fn guess_mime_from_path(path: &str) -> &'static str {
    match Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => "application/json",
        Some("txt" | "log" | "proto") => "text/plain; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("xml") => "application/xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn sanitize_ascii(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde_json::json;
    use simmock_matcher::{MatchMode, MatchOperator, MatchType, WsFrameMessage};
    use simmock_protocol::{
        ApiSpec, AssetKind, AssetManifestEntry, BankSpec, EnvVariableSpec, EnvironmentScope,
        EnvironmentSpec, ExampleStub, GrpcCallType, GrpcMethodSpec, ProjectMeta, ProtocolKind,
        SimMockProjectEnvelope, SseEventSpec, UpstreamProxySpec, WsFrameSpec, WsFrameType,
        WsIntervalPushSpec, WsOnMessageRule, WsRulesSpec, PROJECT_FORMAT,
    };
    use simmock_template::{DesktopLocalPolicy, OutboundCaller, ServerStrictPolicy};
    use tokio::sync::mpsc;

    use super::*;
    use crate::{
        DynamicProtoRegistry, GraphQlClient, GraphQlClientRequest, GrpcClient, GrpcClientRequest,
        RunnerHttpClient, RunnerHttpRequest, SseClient, SseClientRequest, WsClient,
        WsClientRequest,
    };

    const DEMO_PROTO: &str = r#"
syntax = "proto3";
package demo;

message EchoRequest {
  string name = 1;
}

message EchoReply {
  string message = 1;
}

service Greeter {
  rpc SayHello (EchoRequest) returns (EchoReply);
  rpc StreamHello (EchoRequest) returns (stream EchoReply);
  rpc CollectHello (stream EchoRequest) returns (EchoReply);
  rpc ChatHello (stream EchoRequest) returns (stream EchoReply);
  rpc MissingStub (EchoRequest) returns (EchoReply);
}
"#;

    fn base_project(apis: Vec<ApiSpec>) -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-04T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "mock-test".to_owned(),
                name: "Mock Test".to_owned(),
                description: String::new(),
                faker_locale: "zh_CN".to_owned(),
                base_path: String::new(),
                default_port: 0,
                global_headers: BTreeMap::from([("X-Global-Mock".to_owned(), "simmock".to_owned())]),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "local".to_owned(),
                name: "Local".to_owned(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "GREETING".to_owned(),
                    default_value: Some("hello-env".to_owned()),
                    is_secret: false,
                    description: String::new(),
                }],
            }],
            apis,
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        }
    }

    fn base_stub(name: &str, status_code: u16, body: &str) -> ExampleStub {
        ExampleStub {
            name: name.to_owned(),
            match_headers: BTreeMap::new(),
            match_query: BTreeMap::new(),
            match_body: BTreeMap::new(),
            match_mode: MatchMode::All,
            match_path_params: BTreeMap::new(),
            pre_steps: Vec::new(),
            status_code,
            response_headers: BTreeMap::new(),
            response_body: body.to_owned(),
            response_format: "json".to_owned(),
            response_delay: 0,
            delay_strategy: "fixed".to_owned(),
            delay_min: 0,
            delay_max: 0,
            asset_delivery: "inline".to_owned(),
            is_recorded: false,
            sort_order: 0,
            is_default: true,
            sse_events: None,
            ws_rules: None,
        }
    }

    fn base_api(
        protocol: ProtocolKind,
        method: &str,
        path: &str,
        examples: Vec<ExampleStub>,
    ) -> ApiSpec {
        ApiSpec {
            protocol,
            directory_path: String::new(),
            method: method.to_owned(),
            path: path.to_owned(),
            match_type: MatchType::Exact,
            priority: 10,
            name: format!("{method} {path}"),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples,
        }
    }

    #[tokio::test]
    async fn http_template_faker_delay_base_path_and_nonblocking_traffic_events() {
        let mut order_stub = base_stub(
            "order-created",
            201,
            r#"{"order_id":"${request.path_params.id}","env":"${env.GREETING}","name":"${faker.name()}","vip":{"$if":"${req.body.vip}","$then":true,"$else":false}}"#,
        );
        order_stub.response_delay = 25;
        order_stub.delay_strategy = "fixed".to_owned();

        let mut uniform_stub = base_stub("uniform-delay", 200, r#"{"delayed":true}"#);
        uniform_stub.delay_strategy = "uniform".to_owned();
        uniform_stub.delay_min = 20;
        uniform_stub.delay_max = 45;

        let mut order_api = base_api(ProtocolKind::Http, "POST", "/orders/{id}", vec![order_stub]);
        order_api.match_type = MatchType::Template;

        let uniform_api = base_api(ProtocolKind::Http, "GET", "/slow", vec![uniform_stub]);

        let mut project = base_project(vec![order_api, uniform_api]);
        project.project.base_path = "/api".to_owned();

        // Bounded channel of size 1: subsequent requests MUST NOT block when channel is full.
        let (tx, mut rx) = mpsc::channel(1);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(project, policy.clone()).with_traffic_tx(tx),
        )
        .await
        .expect("start mock server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());

        let t0 = Instant::now();
        let mut req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/api/orders/ord-77", handle.port()),
        );
        req.headers
            .insert("content-type".to_owned(), "application/json".to_owned());
        req.body = Some(br#"{"vip":true}"#.to_vec());
        let resp = client.execute(req).await.expect("POST /api/orders/ord-77");
        assert!(t0.elapsed() >= Duration::from_millis(20));
        assert_eq!(resp.status, 201);
        assert_eq!(
            resp.headers.get("x-global-mock").map(String::as_str),
            Some("simmock")
        );
        let payload = resp.json().expect("json response");
        assert_eq!(payload["order_id"], json!("ord-77"));
        assert_eq!(payload["env"], json!("hello-env"));
        assert_eq!(payload["vip"], json!(true));
        assert!(!payload["name"].as_str().unwrap_or_default().is_empty());

        // Channel now has 1 item (full). Issue 2 more requests WITHOUT draining `rx`.
        let t1 = Instant::now();
        let slow_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/api/slow", handle.port()),
            ))
            .await
            .expect("GET /api/slow must not block when traffic channel is full");
        assert!(t1.elapsed() >= Duration::from_millis(15));
        assert_eq!(slow_resp.status, 200);

        let miss_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/api/missing", handle.port()),
            ))
            .await
            .expect("GET /api/missing should return 404");
        assert_eq!(miss_resp.status, 404);

        let evt = rx.recv().await.expect("first traffic event captured");
        assert_eq!(evt.port, handle.port());
        assert_eq!(evt.protocol, ProtocolKind::Http);
        assert_eq!(evt.method, "POST");
        assert_eq!(evt.status_code, 201);
        assert_eq!(evt.match_source, MockMatchSource::Stub);
        assert_eq!(evt.matched_example_name.as_deref(), Some("order-created"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn reload_project_swaps_routes_atomically_without_rebinding() {
        let initial_project = base_project(vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/status",
            vec![base_stub("alpha", 200, r#"{"stage":"alpha"}"#)],
        )]);

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle =
            MockServerHandle::start(MockServerConfig::new(initial_project, policy.clone()))
                .await
                .expect("start mock server");
        let port = handle.port();

        let client =
            RunnerHttpClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);

        let before = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{port}/status"),
            ))
            .await
            .expect("initial GET");
        assert_eq!(before.json(), Some(json!({"stage": "alpha"})));

        // Reload with broken proto must fail atomically and preserve active snapshot.
        let mut bad_protos = BTreeMap::new();
        bad_protos.insert("broken.proto".to_owned(), "syntax = broken;;;".to_owned());
        let bad_reload = handle
            .reload_project(
                base_project(vec![base_api(
                    ProtocolKind::Http,
                    "GET",
                    "/status",
                    vec![base_stub("never", 200, r#"{"stage":"never"}"#)],
                )]),
                bad_protos,
            )
            .await;
        assert!(bad_reload.is_err());

        let still_alpha = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{port}/status"),
            ))
            .await
            .expect("still alpha after failed reload");
        assert_eq!(still_alpha.json(), Some(json!({"stage": "alpha"})));

        // Valid reload updates route immediately on the exact same port.
        let updated_project = base_project(vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/status",
            vec![base_stub("beta", 200, r#"{"stage":"beta"}"#)],
        )]);
        handle
            .reload_project(updated_project, BTreeMap::new())
            .await
            .expect("valid reload succeeds");

        let after = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{port}/status"),
            ))
            .await
            .expect("post-reload GET");
        assert_eq!(after.json(), Some(json!({"stage": "beta"})));
        assert_eq!(handle.port(), port);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn static_asset_delivery_blocks_path_traversal_and_symlink_escape() {
        let unique = format!(
            "simmock-assets-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let temp_base = std::env::temp_dir().join(unique);
        let asset_root = temp_base.join("assets");
        std::fs::create_dir_all(asset_root.join("files")).expect("create asset dir");

        let secret_file = temp_base.join("secret.txt");
        std::fs::write(&secret_file, b"TOP_SECRET_DO_NOT_LEAK").expect("write secret");
        std::fs::write(asset_root.join("files/public.txt"), b"PUBLIC_ASSET_OK")
            .expect("write public asset");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_file, asset_root.join("files/escape-link.txt"))
                .expect("create escape symlink");
        }

        let mut public_stub = base_stub("public-file", 200, "public-doc");
        public_stub.asset_delivery = "attachment".to_owned();

        let mut inline_stub = base_stub("inline-bin", 200, "mem-logo");
        inline_stub.asset_delivery = "file".to_owned();

        let mut traversal_stub = base_stub("traversal", 200, "../secret.txt");
        traversal_stub.asset_delivery = "file".to_owned();

        let mut symlink_stub = base_stub("symlink-escape", 200, "files/escape-link.txt");
        symlink_stub.asset_delivery = "file".to_owned();

        let mut project = base_project(vec![
            base_api(ProtocolKind::Http, "GET", "/assets/public", vec![public_stub]),
            base_api(ProtocolKind::Http, "GET", "/assets/inline", vec![inline_stub]),
            base_api(
                ProtocolKind::Http,
                "GET",
                "/assets/traversal",
                vec![traversal_stub],
            ),
            base_api(
                ProtocolKind::Http,
                "GET",
                "/assets/symlink",
                vec![symlink_stub],
            ),
        ]);
        project.assets_manifest = vec![AssetManifestEntry {
            asset_key: "public-doc".to_owned(),
            kind: AssetKind::MockAttachment,
            relative_path: "files/public.txt".to_owned(),
            sha256: String::new(),
            size_bytes: 15,
            mime_type: "text/plain".to_owned(),
        }];

        let mut inline_assets = BTreeMap::new();
        inline_assets.insert("mem-logo".to_owned(), b"INLINE_BYTES_OK".to_vec());

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(project, policy.clone())
                .with_asset_root(&asset_root)
                .with_inline_assets(inline_assets),
        )
        .await
        .expect("start mock server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());

        let pub_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/assets/public", handle.port()),
            ))
            .await
            .expect("public asset");
        assert_eq!(pub_resp.status, 200);
        assert_eq!(pub_resp.body, b"PUBLIC_ASSET_OK");
        assert!(pub_resp
            .headers
            .get("content-disposition")
            .is_some_and(|v| v.contains("attachment")));

        let mem_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/assets/inline", handle.port()),
            ))
            .await
            .expect("inline asset");
        assert_eq!(mem_resp.status, 200);
        assert_eq!(mem_resp.body, b"INLINE_BYTES_OK");

        let trav_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/assets/traversal", handle.port()),
            ))
            .await
            .expect("traversal must return 403");
        assert_eq!(trav_resp.status, 403);
        assert!(!trav_resp.body_text().contains("TOP_SECRET_DO_NOT_LEAK"));

        #[cfg(unix)]
        {
            let sym_resp = client
                .execute(RunnerHttpRequest::new(
                    "GET",
                    format!("http://127.0.0.1:{}/assets/symlink", handle.port()),
                ))
                .await
                .expect("symlink escape must return 403");
            assert_eq!(sym_resp.status, 403);
            assert!(!sym_resp.body_text().contains("TOP_SECRET_DO_NOT_LEAK"));
        }

        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&temp_base);
    }

    #[tokio::test]
    async fn upstream_proxy_passthrough_records_on_miss_and_blocks_self_loop_and_ssrf() {
        // 1. Start an upstream target server.
        let upstream_project = base_project(vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/upstream/items",
            vec![base_stub("upstream-ok", 200, r#"{"source":"upstream"}"#)],
        )]);
        let desktop_policy = Arc::new(DesktopLocalPolicy::new());
        let upstream = MockServerHandle::start(MockServerConfig::new(
            upstream_project,
            desktop_policy.clone(),
        ))
        .await
        .expect("start upstream server");

        // 2. Start front mock server proxying misses to upstream with record_on_miss=true.
        let mut front_project = base_project(Vec::new());
        front_project.environments = vec![EnvironmentSpec {
            slug: "upstream-env".to_owned(),
            name: "Upstream".to_owned(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_owned(),
                default_value: Some(format!("http://127.0.0.1:{}", upstream.port())),
                is_secret: false,
                description: String::new(),
            }],
        }];
        front_project.project.upstream_proxy = Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "upstream-env".to_owned(),
            record_on_miss: true,
        });

        let (tx, mut rx) = mpsc::channel(16);
        let front = MockServerHandle::start(
            MockServerConfig::new(front_project.clone(), desktop_policy.clone())
                .with_traffic_tx(tx),
        )
        .await
        .expect("start front server");

        let client = RunnerHttpClient::new(desktop_policy.clone(), OutboundCaller::RunnerStep)
            .with_local_mock_port(front.port());

        let proxied = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/upstream/items", front.port()),
            ))
            .await
            .expect("proxy passthrough succeeds");
        assert_eq!(proxied.status, 200);
        assert_eq!(proxied.json(), Some(json!({"source": "upstream"})));

        let recorded = front.recorded_stubs().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].protocol, ProtocolKind::Http);
        assert_eq!(recorded[0].api_key, "GET:/upstream/items");
        assert!(recorded[0].example.is_recorded);
        assert_eq!(recorded[0].example.status_code, 200);

        let proxy_evt = rx.recv().await.expect("proxy traffic event");
        assert_eq!(proxy_evt.match_source, MockMatchSource::Proxy);
        assert_eq!(proxy_evt.status_code, 200);

        // 3. Hop limit >= 5 must be blocked with 502.
        let mut hop_req = RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{}/upstream/items", front.port()),
        );
        hop_req
            .headers
            .insert("X-SimMock-Hop".to_owned(), "5".to_owned());
        let hop_resp = client.execute(hop_req).await.expect("hop limit returns 502");
        assert_eq!(hop_resp.status, 502);
        let hop_json = hop_resp.json().expect("minimal error json");
        let hop_err = hop_json["error"].as_object().expect("error object");
        assert_eq!(hop_err.len(), 2);
        assert_eq!(hop_err["code"], json!(502));
        assert!(hop_err["message"].as_str().is_some_and(|m| !m.trim().is_empty()));
        let hop_hdr = hop_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
            .map(|(_, v)| v.as_str());
        assert_eq!(hop_hdr, Some("outbound.self_loop"));

        // 4. Reload front server to proxy back to ITSELF -> must be blocked with 502 self_loop.
        let mut self_loop_project = front_project.clone();
        self_loop_project.environments[0].variables[0].default_value =
            Some(format!("http://127.0.0.1:{}", front.port()));
        front
            .reload_project(self_loop_project, BTreeMap::new())
            .await
            .expect("reload to self-loop");

        let loop_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/anything", front.port()),
            ))
            .await
            .expect("self-loop returns 502");
        assert_eq!(loop_resp.status, 502);
        let loop_json = loop_resp.json().expect("json");
        assert_eq!(loop_json["error"]["code"], json!(502));
        assert_eq!(
            loop_resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
                .map(|(_, v)| v.as_str()),
            Some("outbound.self_loop")
        );

        // 5. ServerStrictPolicy blocks loopback upstream proxy with 502 ssrf_blocked.
        let strict_server = MockServerHandle::start(MockServerConfig::new(
            front_project,
            Arc::new(ServerStrictPolicy::new()),
        ))
        .await
        .expect("start strict server");
        let ssrf_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/upstream/items", strict_server.port()),
            ))
            .await
            .expect("strict policy returns 502");
        assert_eq!(ssrf_resp.status, 502);
        let ssrf_json = ssrf_resp.json().expect("json");
        assert_eq!(ssrf_json["error"]["code"], json!(502));
        assert_eq!(
            ssrf_resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
                .map(|(_, v)| v.as_str()),
            Some("outbound.ssrf_blocked")
        );

        strict_server.shutdown().await;
        front.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn single_port_serves_http_websocket_sse_graphql_and_grpc_simultaneously() {
        // 1. HTTP API
        let http_api = base_api(
            ProtocolKind::Http,
            "GET",
            "/health",
            vec![base_stub("ok", 200, r#"{"ok":true}"#)],
        );

        // 2. WebSocket API (with subprotocol negotiation, on_connect, on_message, interval_push)
        let mut ws_stub = base_stub("ticker", 101, "");
        ws_stub
            .match_headers
            .insert("sec-websocket-protocol".to_owned(), json!("simmock.chat"));
        ws_stub.ws_rules = Some(WsRulesSpec {
            on_connect: vec![WsFrameSpec {
                frame_type: WsFrameType::Text,
                payload: r#"{"welcome":"${env.GREETING}"}"#.to_owned(),
            }],
            on_message: vec![WsOnMessageRule {
                match_operator: MatchOperator::Contains,
                match_value: "ping".to_owned(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Text,
                    payload: r#"{"pong":true}"#.to_owned(),
                }],
            }],
            interval_push: Some(WsIntervalPushSpec {
                enabled: true,
                interval_ms: 35,
                frame_type: WsFrameType::Text,
                payload: r#"{"tick":true}"#.to_owned(),
            }),
        });
        let ws_api = base_api(ProtocolKind::Websocket, "GET", "/ws/chat", vec![ws_stub]);

        // 3. SSE API
        let mut sse_stub = base_stub("events", 200, "");
        sse_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "start".to_owned(),
                id: Some("1".to_owned()),
                delay_ms: 5,
                data: r#"{"step":1,"env":"${env.GREETING}"}"#.to_owned(),
            },
            SseEventSpec {
                event: "done".to_owned(),
                id: Some("2".to_owned()),
                delay_ms: 10,
                data: r#"{"step":2}"#.to_owned(),
            },
        ]);
        let sse_api = base_api(ProtocolKind::Sse, "GET", "/streams/updates", vec![sse_stub]);

        // 4. GraphQL API
        let mut gql_stub = base_stub(
            "get-user",
            200,
            r#"{"data":{"user":{"id":"${graphql.variables.id}","op":"${graphql.operationName}"}}}"#,
        );
        gql_stub
            .match_body
            .insert("operationName".to_owned(), json!("GetUser"));
        gql_stub
            .match_body
            .insert("$.variables.id".to_owned(), json!("u_42"));
        let gql_api = base_api(ProtocolKind::Graphql, "POST", "/graphql", vec![gql_stub]);

        // 5. gRPC APIs (all 4 call types)
        let mut grpc_unary = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Greeter/SayHello",
            vec![base_stub(
                "hello",
                200,
                r#"{"message":"hi ${request.body.name}"}"#,
            )],
        );
        grpc_unary.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "demo.proto".to_owned(),
            service: "demo.Greeter".to_owned(),
            method_name: "SayHello".to_owned(),
            call_type: GrpcCallType::Unary,
            use_reflection: false,
        });

        let mut grpc_server_stream = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Greeter/StreamHello",
            vec![base_stub(
                "stream",
                200,
                r#"[{"message":"first-${request.body.name}"},{"message":"second-${request.body.name}"}]"#,
            )],
        );
        grpc_server_stream.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "demo.proto".to_owned(),
            service: "demo.Greeter".to_owned(),
            method_name: "StreamHello".to_owned(),
            call_type: GrpcCallType::ServerStreaming,
            use_reflection: false,
        });

        let mut grpc_client_stream = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Greeter/CollectHello",
            vec![base_stub("collect", 200, r#"{"message":"collected"}"#)],
        );
        grpc_client_stream.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "demo.proto".to_owned(),
            service: "demo.Greeter".to_owned(),
            method_name: "CollectHello".to_owned(),
            call_type: GrpcCallType::ClientStreaming,
            use_reflection: false,
        });

        let mut grpc_bidi_stream = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Greeter/ChatHello",
            vec![base_stub(
                "bidi",
                200,
                r#"{"message":"echo:${request.body.name}"}"#,
            )],
        );
        grpc_bidi_stream.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "demo.proto".to_owned(),
            service: "demo.Greeter".to_owned(),
            method_name: "ChatHello".to_owned(),
            call_type: GrpcCallType::BidiStreaming,
            use_reflection: false,
        });

        let project = base_project(vec![
            http_api,
            ws_api,
            sse_api,
            gql_api,
            grpc_unary,
            grpc_server_stream,
            grpc_client_stream,
            grpc_bidi_stream,
        ]);

        let mut proto_sources = BTreeMap::new();
        proto_sources.insert("demo.proto".to_owned(), DEMO_PROTO.to_owned());
        let registry = DynamicProtoRegistry::from_proto_sources(&["demo.proto"], &proto_sources)
            .expect("compile demo.proto");

        let (tx, mut rx) = mpsc::channel(64);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(project, policy.clone())
                .with_proto_sources(proto_sources)
                .with_traffic_tx(tx),
        )
        .await
        .expect("start multi-protocol mock server");
        let port = handle.port();

        // A. HTTP check
        let http_client = RunnerHttpClient::new(policy.clone(), OutboundCaller::RunnerStep)
            .with_local_mock_port(port);
        let http_resp = http_client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{port}/health"),
            ))
            .await
            .expect("HTTP /health");
        assert_eq!(http_resp.status, 200);
        assert_eq!(http_resp.json(), Some(json!({"ok": true})));

        // B. WebSocket check (on_connect + on_message + interval_push + subprotocol)
        let ws_client =
            WsClient::new(policy.clone(), OutboundCaller::RunnerStep).with_local_mock_port(port);
        let mut ws_req = WsClientRequest::new(format!("ws://127.0.0.1:{port}/ws/chat"));
        ws_req.subprotocols = vec!["simmock.chat".to_owned()];
        ws_req.outbound_frames = vec![WsFrameMessage {
            frame_type: "text".to_owned(),
            payload: "ping-now".to_owned(),
        }];
        ws_req.expected_receive_count = Some(3);
        ws_req.timeout_ms = Some(2_000);
        let ws_res = ws_client.execute(ws_req).await.expect("WS /ws/chat");
        assert_eq!(ws_res.status_code, 101);
        assert_eq!(
            ws_res.negotiated_subprotocol.as_deref(),
            Some("simmock.chat")
        );
        assert_eq!(ws_res.received_frames.len(), 3);
        assert!(ws_res
            .received_frames
            .iter()
            .any(|f| f.payload.contains("hello-env")));
        assert!(ws_res
            .received_frames
            .iter()
            .any(|f| f.payload.contains("pong")));
        assert!(ws_res
            .received_frames
            .iter()
            .any(|f| f.payload.contains("tick")));

        // B2. WebSocket handshake with wrong subprotocol rejected cleanly (400).
        let mut bad_ws_req = WsClientRequest::new(format!("ws://127.0.0.1:{port}/ws/chat"));
        bad_ws_req.subprotocols = vec!["wrong.proto".to_owned()];
        let bad_ws_err = ws_client
            .execute(bad_ws_req)
            .await
            .expect_err("wrong subprotocol must be rejected");
        assert_eq!(bad_ws_err.code, "runner.protocol_error");

        // C. SSE check
        let sse_client =
            SseClient::new(policy.clone(), OutboundCaller::RunnerStep).with_local_mock_port(port);
        let sse_res = sse_client
            .execute(SseClientRequest::new(format!(
                "http://127.0.0.1:{port}/streams/updates"
            )))
            .await
            .expect("SSE /streams/updates");
        assert_eq!(sse_res.status, 200);
        assert_eq!(sse_res.events.len(), 2);
        assert_eq!(sse_res.events[0].event.as_deref(), Some("start"));
        assert_eq!(sse_res.events[0].id.as_deref(), Some("1"));
        assert!(sse_res.events[0].data.contains("hello-env"));
        assert_eq!(sse_res.events[1].event.as_deref(), Some("done"));

        // D. GraphQL check
        let gql_client = GraphQlClient::new(policy.clone(), OutboundCaller::RunnerStep)
            .with_local_mock_port(port);
        let gql_res = gql_client
            .execute(GraphQlClientRequest {
                url: format!("http://127.0.0.1:{port}/graphql"),
                query: "query GetUser($id: ID!) { user(id: $id) { id op } }".to_owned(),
                operation_name: Some("GetUser".to_owned()),
                variables: Some(json!({"id": "u_42"})),
                headers: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .await
            .expect("GraphQL /graphql");
        assert_eq!(gql_res.status, 200);
        assert_eq!(
            gql_res.data,
            Some(json!({"user": {"id": "u_42", "op": "GetUser"}}))
        );

        // E. gRPC check (Unary, ServerStreaming, ClientStreaming, BidiStreaming + NOT_FOUND)
        let grpc_client =
            GrpcClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let endpoint = format!("http://127.0.0.1:{port}");

        let unary = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "Alice"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC Unary");
        assert_eq!(unary.grpc_status, 0);
        assert_eq!(unary.response_messages, vec![json!({"message": "hi Alice"})]);

        let server_stream = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "StreamHello".to_owned(),
                    call_type: GrpcCallType::ServerStreaming,
                    request_messages: vec![json!({"name": "Bob"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC ServerStreaming");
        assert_eq!(server_stream.grpc_status, 0);
        assert_eq!(
            server_stream.response_messages,
            vec![
                json!({"message": "first-Bob"}),
                json!({"message": "second-Bob"})
            ]
        );

        let client_stream = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "CollectHello".to_owned(),
                    call_type: GrpcCallType::ClientStreaming,
                    request_messages: vec![json!({"name": "A"}), json!({"name": "B"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC ClientStreaming");
        assert_eq!(client_stream.grpc_status, 0);
        assert_eq!(
            client_stream.response_messages,
            vec![json!({"message": "collected"})]
        );

        let bidi_stream = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "ChatHello".to_owned(),
                    call_type: GrpcCallType::BidiStreaming,
                    request_messages: vec![json!({"name": "One"}), json!({"name": "Two"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC BidiStreaming");
        assert_eq!(bidi_stream.grpc_status, 0);
        assert_eq!(
            bidi_stream.response_messages,
            vec![
                json!({"message": "echo:One"}),
                json!({"message": "echo:Two"})
            ]
        );

        let missing_grpc = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint,
                    service: "demo.Greeter".to_owned(),
                    method_name: "MissingStub".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "Nobody"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC unmatched method returns NOT_FOUND trailer without panic");
        assert_eq!(missing_grpc.grpc_status, 5);
        assert_eq!(missing_grpc.grpc_status_name, "NOT_FOUND");
        assert!(missing_grpc.grpc_message.is_some());

        // Collect emitted traffic events across all 5 protocols.
        let mut observed_protocols = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            observed_protocols.push(evt.protocol);
        }
        assert!(observed_protocols.contains(&ProtocolKind::Http));
        assert!(observed_protocols.contains(&ProtocolKind::Websocket));
        assert!(observed_protocols.contains(&ProtocolKind::Sse));
        assert!(observed_protocols.contains(&ProtocolKind::Graphql));
        assert!(observed_protocols.contains(&ProtocolKind::Grpc));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn template_http_builtin_calls_back_via_guarded_http_client_without_deadlock() {
        let helper_api = base_api(
            ProtocolKind::Http,
            "GET",
            "/inner/value",
            vec![base_stub("inner", 200, r#"{"token":"from-inner"}"#)],
        );
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![helper_api.clone()]),
            policy.clone(),
        ))
        .await
        .expect("start server");
        let port = handle.port();

        // Reload with an endpoint whose template calls `${http_get(...)}` to `/inner/value`.
        let caller_api = base_api(
            ProtocolKind::Http,
            "GET",
            "/outer",
            vec![base_stub(
                "outer",
                200,
                &format!(
                    r#"{{"fetched":"${{http_get('http://127.0.0.1:{port}/inner/value').json.token}}"}}"#
                ),
            )],
        );
        handle
            .reload_project(base_project(vec![helper_api, caller_api]), BTreeMap::new())
            .await
            .expect("reload with http_get template");

        let client =
            RunnerHttpClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{port}/outer"),
            ))
            .await
            .expect("GET /outer with template http_get succeeds without deadlock");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.json(), Some(json!({"fetched": "from-inner"})));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_interval_push_cancels_cleanly_on_server_shutdown() {
        let mut ws_stub = base_stub("heartbeat", 101, "");
        ws_stub.ws_rules = Some(WsRulesSpec {
            on_connect: Vec::new(),
            on_message: Vec::new(),
            interval_push: Some(WsIntervalPushSpec {
                enabled: true,
                interval_ms: 20,
                frame_type: WsFrameType::Text,
                payload: r#"{"hb":true}"#.to_owned(),
            }),
        });
        let ws_api = base_api(ProtocolKind::Websocket, "GET", "/ws/hb", vec![ws_stub]);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![ws_api]),
            policy,
        ))
        .await
        .expect("start server");
        let port = handle.port();

        let (mut ws_stream, resp) =
            tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/ws/hb"))
                .await
                .expect("connect raw ws");
        assert_eq!(resp.status().as_u16(), 101);

        let first = tokio::time::timeout(Duration::from_millis(500), ws_stream.next())
            .await
            .expect("receive heartbeat within 500ms")
            .expect("stream item")
            .expect("ws frame");
        assert!(first.to_text().unwrap_or_default().contains("hb"));

        let shutdown_start = Instant::now();
        handle.shutdown().await;
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "shutdown should drain active WS interval_push promptly"
        );
    }

    #[tokio::test]
    async fn websocket_interval_push_supports_binary_frames() {
        let mut ws_stub = base_stub("binary-heartbeat", 101, "");
        ws_stub.ws_rules = Some(WsRulesSpec {
            on_connect: Vec::new(),
            on_message: Vec::new(),
            interval_push: Some(WsIntervalPushSpec {
                enabled: true,
                interval_ms: 20,
                frame_type: WsFrameType::Binary,
                payload: "base64:AQID".to_owned(),
            }),
        });
        let ws_api = base_api(ProtocolKind::Websocket, "GET", "/ws/bin-hb", vec![ws_stub]);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![ws_api]),
            policy,
        ))
        .await
        .expect("start server");
        let port = handle.port();

        let (mut ws_stream, resp) =
            tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/ws/bin-hb"))
                .await
                .expect("connect raw ws");
        assert_eq!(resp.status().as_u16(), 101);

        let first = tokio::time::timeout(Duration::from_millis(500), ws_stream.next())
            .await
            .expect("receive binary heartbeat within 500ms")
            .expect("stream item")
            .expect("ws frame");
        match first {
            Message::Binary(bytes) => assert_eq!(bytes.as_ref(), &[1, 2, 3]),
            other => panic!("expected binary heartbeat frame, got {other:?}"),
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn grpc_custom_error_status_and_invalid_frame_return_trailers_without_panic() {
        let mut denied_stub = base_stub("denied", 200, "");
        denied_stub
            .response_headers
            .insert("grpc-status".to_owned(), "PERMISSION_DENIED".to_owned());
        denied_stub
            .response_headers
            .insert("grpc-message".to_owned(), "access denied 100%".to_owned());

        let mut grpc_api = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Greeter/SayHello",
            vec![denied_stub],
        );
        grpc_api.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "demo.proto".to_owned(),
            service: "demo.Greeter".to_owned(),
            method_name: "SayHello".to_owned(),
            call_type: GrpcCallType::Unary,
            use_reflection: false,
        });

        let mut proto_sources = BTreeMap::new();
        proto_sources.insert("demo.proto".to_owned(), DEMO_PROTO.to_owned());
        let registry = DynamicProtoRegistry::from_proto_sources(&["demo.proto"], &proto_sources)
            .expect("compile proto");

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(base_project(vec![grpc_api]), policy.clone())
                .with_proto_sources(proto_sources),
        )
        .await
        .expect("start server");
        let port = handle.port();

        let grpc_client =
            GrpcClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let denied = grpc_client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: format!("http://127.0.0.1:{port}"),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "Mallory"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("gRPC custom status succeeds as valid response");
        assert_eq!(denied.grpc_status, 7);
        assert_eq!(denied.grpc_status_name, "PERMISSION_DENIED");
        assert_eq!(denied.grpc_message.as_deref(), Some("access denied 100%"));
        assert!(denied.response_messages.is_empty());

        // Send a compressed (invalid flag=1) gRPC frame directly over HTTP/2 to verify
        // INTERNAL (13) trailer is returned without panicking.
        let tcp = tokio::net::TcpStream::connect(handle.local_addr())
            .await
            .expect("connect tcp");
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let malformed_req = Request::builder()
            .method("POST")
            .uri(format!("http://127.0.0.1:{port}/demo.Greeter/SayHello"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(Bytes::from_static(&[1, 0, 0, 0, 0])))
            .expect("build malformed h2 req");
        let raw_resp = sender.send_request(malformed_req).await.expect("send h2");
        assert_eq!(raw_resp.status().as_u16(), 200);
        let collected = raw_resp.into_body().collect().await.expect("collect h2");
        let trailers = collected.trailers().expect("grpc trailers present");
        assert_eq!(
            trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("13")
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn sse_post_body_matching_template_preview_and_match_mode_any_fallback() {
        let mut pro_stub = base_stub("pro-stream", 200, "");
        pro_stub.is_default = false;
        pro_stub.match_mode = MatchMode::Any;
        pro_stub
            .match_headers
            .insert("x-tier".to_owned(), json!("pro"));
        pro_stub
            .match_query
            .insert("mode".to_owned(), json!("fast"));
        pro_stub
            .match_body
            .insert("$.model".to_owned(), json!("gpt-pro"));
        pro_stub.sse_events = Some(vec![SseEventSpec {
            event: "delta".to_owned(),
            id: Some("1".to_owned()),
            delay_ms: 0,
            data: r#"{"stub":"pro","prompt":"${request.body.prompt}"}"#.to_owned(),
        }]);

        let mut default_stub = base_stub("fallback-stream", 200, "");
        default_stub.is_default = true;
        default_stub.sse_events = Some(vec![SseEventSpec {
            event: "delta".to_owned(),
            id: Some("1".to_owned()),
            delay_ms: 0,
            data: r#"{"stub":"fallback","prompt":"${req.body.prompt}"}"#.to_owned(),
        }]);

        let sse_api = base_api(
            ProtocolKind::Sse,
            "POST",
            "/chat/completions",
            vec![pro_stub, default_stub],
        );

        let (tx, mut rx) = mpsc::channel(16);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(base_project(vec![sse_api]), policy.clone())
                .with_traffic_tx(tx),
        )
        .await
        .expect("start sse server");
        let port = handle.port();

        let sse_client =
            SseClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);

        // 1. Matches via POST JSON body under MatchMode::Any (header & query absent).
        let mut req_body = SseClientRequest::new(format!("http://127.0.0.1:{port}/chat/completions"));
        req_body.method = "POST".to_owned();
        req_body
            .headers
            .insert("content-type".to_owned(), "application/json".to_owned());
        req_body.body = Some(br#"{"model":"gpt-pro","prompt":"hello-body"}"#.to_vec());
        let res_body = sse_client.execute(req_body).await.expect("POST SSE via body");
        assert_eq!(res_body.status, 200);
        assert_eq!(res_body.events.len(), 1);
        assert!(res_body.events[0].data.contains(r#""stub":"pro""#));
        assert!(res_body.events[0].data.contains("hello-body"));

        let evt = rx.recv().await.expect("sse traffic event");
        assert_eq!(evt.protocol, ProtocolKind::Sse);
        assert_eq!(evt.matched_example_name.as_deref(), Some("pro-stream"));
        assert!(
            evt.request_preview.contains("gpt-pro"),
            "SSE traffic event must capture request body preview, got `{}`",
            evt.request_preview
        );

        // 2. Matches via query under MatchMode::Any even though match_headers does not match.
        let mut req_query =
            SseClientRequest::new(format!("http://127.0.0.1:{port}/chat/completions?mode=fast"));
        req_query.method = "POST".to_owned();
        req_query.body = Some(br#"{"model":"other","prompt":"via-query"}"#.to_vec());
        let res_query = sse_client
            .execute(req_query)
            .await
            .expect("POST SSE via query under MatchMode::Any");
        assert_eq!(res_query.status, 200);
        assert!(res_query.events[0].data.contains(r#""stub":"pro""#));
        assert!(res_query.events[0].data.contains("via-query"));

        // 3. Neither header/query/body matches pro_stub -> falls back to default_stub.
        let mut req_fb = SseClientRequest::new(format!("http://127.0.0.1:{port}/chat/completions"));
        req_fb.method = "POST".to_owned();
        req_fb.body = Some(br#"{"model":"other","prompt":"fallback-msg"}"#.to_vec());
        let res_fb = sse_client
            .execute(req_fb)
            .await
            .expect("POST SSE falls back to default stub");
        assert_eq!(res_fb.status, 200);
        assert!(res_fb.events[0].data.contains(r#""stub":"fallback""#));
        assert!(res_fb.events[0].data.contains("fallback-msg"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn sse_client_early_disconnect_cancels_long_delay_immediately() {
        // Direct unit verification: dropping the channel receiver wakes `sleep_or_sse_cancel`
        // immediately without signaling `shutdown_rx`.
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (tx, rx) = mpsc::channel::<()>(1);
        let cancel_start = Instant::now();
        let dropper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(rx);
        });
        let completed =
            sleep_or_sse_cancel(Duration::from_secs(10), &mut shutdown_rx, &tx).await;
        dropper.await.expect("dropper finished");
        assert!(!completed, "dropping receiver must cancel SSE sleep");
        assert!(
            cancel_start.elapsed() < Duration::from_millis(500),
            "SSE sleep must wake immediately on client disconnect, took {:?}",
            cancel_start.elapsed()
        );

        // End-to-end verification: client disconnects after event 1 while event 2 sleeps 10s.
        let mut sse_stub = base_stub("long-tail", 200, "");
        sse_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "first".to_owned(),
                id: Some("1".to_owned()),
                delay_ms: 0,
                data: r#"{"n":1}"#.to_owned(),
            },
            SseEventSpec {
                event: "second".to_owned(),
                id: Some("2".to_owned()),
                delay_ms: 10_000,
                data: r#"{"n":2}"#.to_owned(),
            },
        ]);
        let sse_api = base_api(ProtocolKind::Sse, "GET", "/streams/long", vec![sse_stub]);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![sse_api]),
            policy.clone(),
        ))
        .await
        .expect("start server");
        let port = handle.port();

        let sse_client =
            SseClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let mut req = SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/long"));
        req.max_events = Some(1);
        req.timeout_ms = Some(2_000);
        let t0 = Instant::now();
        let res = sse_client.execute(req).await.expect("SSE truncated at 1 event");
        assert_eq!(res.events.len(), 1);
        assert!(res.truncated_by_max_events);

        handle.shutdown().await;
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "early SSE disconnect + shutdown must not wait for 10s delay"
        );
    }

    #[tokio::test]
    async fn sse_last_event_id_resumes_skips_delay_handles_tail_unknown_and_duplicates() {
        let mut main_stub = base_stub("resume-stream", 200, "");
        main_stub.is_default = true;
        main_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "one".to_owned(),
                id: Some("1".to_owned()),
                delay_ms: 5_000,
                data: r#"{"n":1}"#.to_owned(),
            },
            SseEventSpec {
                event: "two".to_owned(),
                id: Some("2".to_owned()),
                delay_ms: 0,
                data: r#"{"n":2}"#.to_owned(),
            },
            SseEventSpec {
                event: "three".to_owned(),
                id: Some("3".to_owned()),
                delay_ms: 0,
                data: r#"{"n":3}"#.to_owned(),
            },
        ]);
        let mut routed_stub = base_stub("manual-resume-branch", 200, "");
        routed_stub
            .match_headers
            .insert("Last-Event-ID".to_owned(), json!("manual-2"));
        routed_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "after-2".to_owned(),
                id: Some("3".to_owned()),
                delay_ms: 0,
                data: r#"{"n":3}"#.to_owned(),
            },
            SseEventSpec {
                event: "after-3".to_owned(),
                id: Some("4".to_owned()),
                delay_ms: 0,
                data: r#"{"n":4}"#.to_owned(),
            },
        ]);

        let mut dup_stub = base_stub("dup-stream", 200, "");
        dup_stub.is_default = true;
        dup_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "a".to_owned(),
                id: Some("1".to_owned()),
                delay_ms: 0,
                data: "a".to_owned(),
            },
            SseEventSpec {
                event: "b".to_owned(),
                id: Some("2".to_owned()),
                delay_ms: 0,
                data: "b".to_owned(),
            },
            SseEventSpec {
                event: "b-dup".to_owned(),
                id: Some("2".to_owned()),
                delay_ms: 0,
                data: "b-dup".to_owned(),
            },
            SseEventSpec {
                event: "c".to_owned(),
                id: Some("3".to_owned()),
                delay_ms: 0,
                data: "c".to_owned(),
            },
        ]);

        let project = base_project(vec![
            base_api(
                ProtocolKind::Sse,
                "GET",
                "/streams/resume",
                vec![routed_stub, main_stub],
            ),
            base_api(ProtocolKind::Sse, "GET", "/streams/dup", vec![dup_stub]),
        ]);
        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(project, policy.clone()))
            .await
            .expect("start server");
        let port = handle.port();
        let sse_client =
            SseClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);

        // 1. Resume after id=1 skips frame 1 and its 5000ms delay.
        let t0 = Instant::now();
        let mut req = SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/resume"));
        req.headers
            .insert("Last-Event-ID".to_owned(), "1".to_owned());
        req.timeout_ms = Some(2_000);
        let res = sse_client.execute(req).await.expect("resume after 1");
        assert_eq!(res.status, 200);
        assert_eq!(res.events.len(), 2);
        assert_eq!(res.events[0].id.as_deref(), Some("2"));
        assert_eq!(res.events[1].id.as_deref(), Some("3"));
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "skipped SSE frame delay_ms must not be awaited, took {:?}",
            t0.elapsed()
        );

        // 2. Resume at final frame id=3 returns 200 text/event-stream with empty body.
        let mut tail_req = SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/resume"));
        tail_req
            .headers
            .insert("last-event-id".to_owned(), "3".to_owned());
        tail_req.timeout_ms = Some(2_000);
        let tail_res = sse_client.execute(tail_req).await.expect("resume at tail");
        assert_eq!(tail_res.status, 200);
        assert!(tail_res
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.contains("text/event-stream")));
        assert!(tail_res.events.is_empty());

        // 3. Unknown Last-Event-ID falls back to full replay (waiting frame 1 delay_ms).
        let mut unknown_req =
            SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/resume"));
        unknown_req
            .headers
            .insert("Last-Event-ID".to_owned(), "999".to_owned());
        unknown_req.timeout_ms = Some(6_500);
        let unknown_res = sse_client
            .execute(unknown_req)
            .await
            .expect("unknown fallback");
        assert_eq!(unknown_res.events.len(), 3);
        assert_eq!(unknown_res.events[0].id.as_deref(), Some("1"));

        // 4. Manual match_headers stub with non-overlapping IDs still emits all its frames.
        let mut manual_req =
            SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/resume"));
        manual_req
            .headers
            .insert("Last-Event-ID".to_owned(), "manual-2".to_owned());
        manual_req.timeout_ms = Some(2_000);
        let manual_res = sse_client
            .execute(manual_req)
            .await
            .expect("manual branch stub");
        assert_eq!(manual_res.events.len(), 2);
        assert_eq!(manual_res.events[0].id.as_deref(), Some("3"));
        assert_eq!(manual_res.events[1].id.as_deref(), Some("4"));

        // 5. Duplicate IDs resume after the last occurrence.
        let mut dup_req = SseClientRequest::new(format!("http://127.0.0.1:{port}/streams/dup"));
        dup_req
            .headers
            .insert("Last-Event-ID".to_owned(), "2".to_owned());
        dup_req.timeout_ms = Some(2_000);
        let dup_res = sse_client.execute(dup_req).await.expect("dup resume");
        assert_eq!(dup_res.events.len(), 1);
        assert_eq!(dup_res.events[0].id.as_deref(), Some("3"));
        assert_eq!(dup_res.events[0].event.as_deref(), Some("c"));

        // Wire formatter strips CR/LF from event and id fields.
        assert_eq!(
            format_sse_wire_frame("tick\r\n", Some("1\n2"), "line1\nline2"),
            "event: tick\nid: 12\ndata: line1\ndata: line2\n\n"
        );
        assert_eq!(format_sse_wire_frame("\r\n", Some("\n"), "ok"), "data: ok\n\n");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_proxy_malformed_and_overflowing_simmock_hop_fail_closed() {
        let upstream = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![base_api(
                ProtocolKind::Http,
                "GET",
                "/items",
                vec![base_stub("ok", 200, r#"{"ok":true}"#)],
            )]),
            Arc::new(DesktopLocalPolicy::new()),
        ))
        .await
        .expect("start upstream");

        let mut front_project = base_project(Vec::new());
        front_project.environments = vec![EnvironmentSpec {
            slug: "up".to_owned(),
            name: "Up".to_owned(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_owned(),
                default_value: Some(format!("http://127.0.0.1:{}", upstream.port())),
                is_secret: false,
                description: String::new(),
            }],
        }];
        front_project.project.upstream_proxy = Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "up".to_owned(),
            record_on_miss: false,
        });

        let policy = Arc::new(DesktopLocalPolicy::new());
        let front = MockServerHandle::start(MockServerConfig::new(front_project, policy.clone()))
            .await
            .expect("start front");
        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(front.port());

        for bad_hop in ["abc", "99999999999999999999", "-1", ""] {
            let mut req = RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/items", front.port()),
            );
            req.headers
                .insert("X-SimMock-Hop".to_owned(), bad_hop.to_owned());
            let resp = client
                .execute(req)
                .await
                .expect("malformed hop must return 502");
            assert_eq!(resp.status, 502, "bad X-SimMock-Hop `{bad_hop}` must fail closed");
            let resp_json = resp.json().expect("json");
            assert_eq!(resp_json["error"]["code"], json!(502));
            assert_eq!(
                resp.headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
                    .map(|(_, v)| v.as_str()),
                Some("outbound.self_loop"),
                "bad X-SimMock-Hop `{bad_hop}` must trigger outbound.self_loop"
            );
        }

        front.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn ws_and_graphql_match_mode_any_and_graphql_operation_name_scoring() {
        // 1. WebSocket with MatchMode::Any across header + query while preserving mandatory subprotocol.
        let mut ws_any = base_stub("ws-any", 101, "");
        ws_any.is_default = false;
        ws_any.match_mode = MatchMode::Any;
        ws_any
            .match_headers
            .insert("sec-websocket-protocol".to_owned(), json!("simmock.chat"));
        ws_any
            .match_headers
            .insert("x-role".to_owned(), json!("admin"));
        ws_any
            .match_query
            .insert("ticket".to_owned(), json!("vip"));
        ws_any.ws_rules = Some(WsRulesSpec {
            on_connect: vec![WsFrameSpec {
                frame_type: WsFrameType::Text,
                payload: r#"{"matched":"ws-any"}"#.to_owned(),
            }],
            on_message: Vec::new(),
            interval_push: None,
        });
        let ws_api = base_api(ProtocolKind::Websocket, "GET", "/ws/any", vec![ws_any]);

        // 2. GraphQL: unconditional non-default stub vs operationName stub vs MatchMode::Any stubs.
        let mut gql_unconditional = base_stub("a-unconditional", 200, r#"{"data":{"stub":"unconditional"}}"#);
        gql_unconditional.is_default = false;
        gql_unconditional.sort_order = 0;

        let mut gql_op_only = base_stub("z-op-only", 200, r#"{"data":{"stub":"op-only"}}"#);
        gql_op_only.is_default = false;
        gql_op_only.sort_order = 99;
        gql_op_only
            .match_body
            .insert("operationName".to_owned(), json!("GetOrder"));

        let mut gql_any_query = base_stub("m-any-query", 200, r#"{"data":{"stub":"any-query"}}"#);
        gql_any_query.is_default = false;
        gql_any_query.match_mode = MatchMode::Any;
        gql_any_query
            .match_body
            .insert("operationName".to_owned(), json!("NeverMatches"));
        gql_any_query
            .match_body
            .insert("$.variables.id".to_owned(), json!("nope"));
        gql_any_query
            .match_query
            .insert("debug".to_owned(), json!("1"));

        let mut gql_any_doc = base_stub("n-any-doc", 200, r#"{"data":{"stub":"any-doc"}}"#);
        gql_any_doc.is_default = false;
        gql_any_doc.match_mode = MatchMode::Any;
        gql_any_doc
            .match_body
            .insert("operationName".to_owned(), json!("NeverMatchesEither"));
        gql_any_doc
            .match_body
            .insert("$.query".to_owned(), json!({"contains": "specialField"}));

        let gql_api = base_api(
            ProtocolKind::Graphql,
            "POST",
            "/graphql",
            vec![gql_unconditional, gql_op_only, gql_any_query, gql_any_doc],
        );

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![ws_api, gql_api]),
            policy.clone(),
        ))
        .await
        .expect("start server");
        let port = handle.port();

        // WS MatchMode::Any: subprotocol matches + query matches (x-role header absent) => 101.
        let ws_client =
            WsClient::new(policy.clone(), OutboundCaller::RunnerStep).with_local_mock_port(port);
        let mut ws_ok = WsClientRequest::new(format!("ws://127.0.0.1:{port}/ws/any?ticket=vip"));
        ws_ok.subprotocols = vec!["simmock.chat".to_owned()];
        ws_ok.expected_receive_count = Some(1);
        ws_ok.timeout_ms = Some(2_000);
        let ws_res = ws_client
            .execute(ws_ok)
            .await
            .expect("WS MatchMode::Any should match via query");
        assert_eq!(ws_res.status_code, 101);
        assert_eq!(
            ws_res.negotiated_subprotocol.as_deref(),
            Some("simmock.chat")
        );
        assert!(ws_res.received_frames[0].payload.contains("ws-any"));

        // WS mandatory subprotocol still enforced even when query matches.
        let mut ws_bad_sub =
            WsClientRequest::new(format!("ws://127.0.0.1:{port}/ws/any?ticket=vip"));
        ws_bad_sub.subprotocols = vec!["wrong.proto".to_owned()];
        assert!(ws_client.execute(ws_bad_sub).await.is_err());

        // GraphQL: operationName-only stub must beat unconditional non-default stub despite higher sort_order/name.
        let gql_client =
            GraphQlClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let op_res = gql_client
            .execute(GraphQlClientRequest {
                url: format!("http://127.0.0.1:{port}/graphql"),
                query: "query GetOrder { order { id } }".to_owned(),
                operation_name: Some("GetOrder".to_owned()),
                variables: None,
                headers: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .await
            .expect("GraphQL operationName stub wins");
        assert_eq!(op_res.data, Some(json!({"stub": "op-only"})));

        // GraphQL MatchMode::Any via match_query even when operationName & variables do not match.
        let any_query_res = gql_client
            .execute(GraphQlClientRequest {
                url: format!("http://127.0.0.1:{port}/graphql?debug=1"),
                query: "query OtherOp { ping }".to_owned(),
                operation_name: Some("OtherOp".to_owned()),
                variables: Some(json!({"id": "different"})),
                headers: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .await
            .expect("GraphQL MatchMode::Any via match_query");
        assert_eq!(any_query_res.data, Some(json!({"stub": "any-query"})));

        // GraphQL MatchMode::Any via $.query predicate even when operationName does not match.
        let any_doc_res = gql_client
            .execute(GraphQlClientRequest {
                url: format!("http://127.0.0.1:{port}/graphql"),
                query: "query AnotherOp { specialField }".to_owned(),
                operation_name: Some("AnotherOp".to_owned()),
                variables: None,
                headers: BTreeMap::new(),
                timeout_ms: Some(2_000),
            })
            .await
            .expect("GraphQL MatchMode::Any via $.query");
        assert_eq!(any_doc_res.data, Some(json!({"stub": "any-doc"})));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn graphql_get_query_params_match_and_render_variables() {
        let mut gql_stub = base_stub(
            "get-user-via-query",
            200,
            r#"{"data":{"user":{"id":"${graphql.variables.id}","op":"${graphql.operationName}"}}}"#,
        );
        gql_stub
            .match_body
            .insert("operationName".to_owned(), json!("GetUser"));
        gql_stub
            .match_body
            .insert("jsonpath:$.variables.id".to_owned(), json!("99"));
        let gql_api = base_api(ProtocolKind::Graphql, "GET", "/graphql", vec![gql_stub]);

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![gql_api]),
            policy.clone(),
        ))
        .await
        .expect("start server");
        let port = handle.port();

        let http_client =
            RunnerHttpClient::new(policy, OutboundCaller::RunnerStep).with_local_mock_port(port);
        let res = http_client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!(
                    "http://127.0.0.1:{port}/graphql?operationName=GetUser&query=query%20GetUser(%24id%3AID!)%7Buser(id%3A%24id)%7Bid%7D%7D&variables=%7B%22id%22%3A%2299%22%7D"
                ),
            ))
            .await
            .expect("GraphQL GET should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(
            res.json(),
            Some(json!({"data":{"user":{"id":"99","op":"GetUser"}}})),
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn static_asset_exceeding_max_response_bytes_returns_413() {
        let unique = format!(
            "simmock-large-asset-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let temp_base = std::env::temp_dir().join(unique);
        let asset_root = temp_base.join("assets");
        std::fs::create_dir_all(&asset_root).expect("create asset dir");

        let large_path = asset_root.join("huge.bin");
        let file = std::fs::File::create(&large_path).expect("create huge file");
        file.set_len((DEFAULT_MAX_RESPONSE_BYTES as u64) + 1)
            .expect("set sparse file length");
        drop(file);

        let mut large_stub = base_stub("huge-asset", 200, "huge.bin");
        large_stub.asset_delivery = "file".to_owned();
        let project = base_project(vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/assets/huge",
            vec![large_stub],
        )]);

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(
            MockServerConfig::new(project, policy.clone()).with_asset_root(&asset_root),
        )
        .await
        .expect("start mock server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());
        let resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/assets/huge", handle.port()),
            ))
            .await
            .expect("oversized asset returns 413 response");
        assert_eq!(resp.status, 413);
        let body: Value = serde_json::from_slice(&resp.body).expect("valid error JSON");
        assert_eq!(body["error"]["code"], json!(413));
        assert_eq!(
            resp.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
                .map(|(_, v)| v.as_str()),
            Some("runner.body_too_large")
        );

        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&temp_base);
    }

    #[tokio::test]
    async fn manifest_proto_asset_errors_propagate_on_start_and_reload() {
        let unique = format!(
            "simmock-proto-err-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let temp_base = std::env::temp_dir().join(unique);
        let asset_root = temp_base.join("assets");
        std::fs::create_dir_all(&asset_root).expect("create asset dir");

        let policy = Arc::new(DesktopLocalPolicy::new());

        // 1. Missing manifest proto file on start -> runner.proto_compile_failed.
        let mut missing_project = base_project(vec![]);
        missing_project.assets_manifest = vec![AssetManifestEntry {
            asset_key: "missing-proto".to_owned(),
            kind: AssetKind::Proto,
            relative_path: "protos/missing.proto".to_owned(),
            sha256: String::new(),
            size_bytes: 0,
            mime_type: "text/plain".to_owned(),
        }];
        let err = MockServerHandle::start(
            MockServerConfig::new(missing_project.clone(), policy.clone())
                .with_asset_root(&asset_root),
        )
        .await
        .expect_err("missing manifest proto must fail start");
        assert_eq!(err.code, "runner.proto_compile_failed");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());

        // 2. Path traversal in manifest proto on start -> runner.proto_compile_failed.
        let mut traversal_project = base_project(vec![]);
        traversal_project.assets_manifest = vec![AssetManifestEntry {
            asset_key: "escape-proto".to_owned(),
            kind: AssetKind::Proto,
            relative_path: "../escape.proto".to_owned(),
            sha256: String::new(),
            size_bytes: 0,
            mime_type: "text/plain".to_owned(),
        }];
        let trav_err = MockServerHandle::start(
            MockServerConfig::new(traversal_project, policy.clone()).with_asset_root(&asset_root),
        )
        .await
        .expect_err("path traversal manifest proto must fail start");
        assert_eq!(trav_err.code, "runner.proto_compile_failed");
        assert!(trav_err.en.is_ascii());
        assert!(!trav_err.zh.is_ascii());

        // 3. Reloading with a missing manifest proto fails cleanly without disrupting the live server.
        let ok_stub = base_stub("ok", 200, r#"{"alive":true}"#);
        let ok_project = base_project(vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/health",
            vec![ok_stub],
        )]);
        let handle = MockServerHandle::start(
            MockServerConfig::new(ok_project, policy.clone()).with_asset_root(&asset_root),
        )
        .await
        .expect("start healthy server");

        let reload_err = handle
            .reload_project(missing_project, BTreeMap::new())
            .await
            .expect_err("missing manifest proto must fail reload_project");
        assert_eq!(reload_err.code, "runner.proto_compile_failed");
        assert!(reload_err.en.is_ascii());
        assert!(!reload_err.zh.is_ascii());

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());
        let health = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/health", handle.port()),
            ))
            .await
            .expect("live server stays healthy after failed reload");
        assert_eq!(health.status, 200);

        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&temp_base);
    }

    #[tokio::test]
    async fn duplicate_name_example_stubs_select_exact_matching_stub() {
        let mut first_stub = base_stub("200 OK", 200, r#"{"tier":"basic"}"#);
        first_stub.is_default = false;
        first_stub
            .match_headers
            .insert("x-tier".to_owned(), json!("basic"));

        let mut second_stub = base_stub("200 OK", 200, r#"{"tier":"pro"}"#);
        second_stub.is_default = false;
        second_stub
            .match_headers
            .insert("x-tier".to_owned(), json!("pro"));

        let api = base_api(
            ProtocolKind::Http,
            "GET",
            "/tiers",
            vec![first_stub, second_stub],
        );

        let policy = Arc::new(DesktopLocalPolicy::new());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![api]),
            policy.clone(),
        ))
        .await
        .expect("start server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());

        let mut pro_req = RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{}/tiers", handle.port()),
        );
        pro_req
            .headers
            .insert("x-tier".to_owned(), "pro".to_owned());
        let pro_resp = client.execute(pro_req).await.expect("pro tier request");
        assert_eq!(pro_resp.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&pro_resp.body).expect("json"),
            json!({"tier": "pro"})
        );

        let mut basic_req = RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{}/tiers", handle.port()),
        );
        basic_req
            .headers
            .insert("x-tier".to_owned(), "basic".to_owned());
        let basic_resp = client
            .execute(basic_req)
            .await
            .expect("basic tier request");
        assert_eq!(basic_resp.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&basic_resp.body).expect("json"),
            json!({"tier": "basic"})
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn multiformat_body_matching_and_406_stub_miss_on_local_mock_server() {
        let mut form_stub = base_stub(
            "form-match",
            200,
            r#"{"hit":"form","no":"${request.form.requisitionNo}"}"#,
        );
        form_stub.is_default = false;
        form_stub.match_body.insert(
            "requisitionNo".to_owned(),
            json!({"operator": "equalTo", "value": "RK202405000"}),
        );
        let mut api = base_api(
            ProtocolKind::Http,
            "POST",
            "/wms/physical-id/query",
            vec![form_stub],
        );
        api.name = "Physical ID Query".to_owned();

        let mut xml_stub = base_stub("xml-match", 200, r#"{"hit":"xml"}"#);
        xml_stub.is_default = false;
        xml_stub.match_body.insert(
            "order.id".to_owned(),
            json!({"operator": "equalTo", "value": "42"}),
        );
        let xml_api = base_api(ProtocolKind::Http, "POST", "/wms/xml", vec![xml_stub]);

        let mut raw_stub = base_stub("raw-match", 200, r#"{"hit":"raw"}"#);
        raw_stub.is_default = false;
        raw_stub.match_body.insert(
            "$raw".to_owned(),
            json!({"operator": "contains", "value": "ERROR"}),
        );
        let text_api = base_api(ProtocolKind::Http, "POST", "/wms/raw", vec![raw_stub]);

        let project = base_project(vec![api, xml_api, text_api]);
        let policy = Arc::new(DesktopLocalPolicy::default());
        let (tx, mut rx) = mpsc::channel(32);
        let handle = MockServerHandle::start(
            MockServerConfig::new(project, policy.clone()).with_traffic_tx(tx),
        )
        .await
        .expect("start mock server");
        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());

        // 1. urlencoded form hit + request.form echo
        let mut form_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/wms/physical-id/query", handle.port()),
        );
        form_req.headers.insert(
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        );
        form_req.body = Some(b"requisitionNo=RK202405000".to_vec());
        let form_resp = client.execute(form_req).await.expect("form request");
        assert_eq!(form_resp.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&form_resp.body).expect("json"),
            json!({"hit": "form", "no": "RK202405000"})
        );

        // 2. multipart/form-data hit + request.form echo
        let mut mp_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/wms/physical-id/query", handle.port()),
        );
        mp_req.headers.insert(
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=smB".to_owned(),
        );
        mp_req.body = Some(b"--smB\r\nContent-Disposition: form-data; name=\"requisitionNo\"\r\n\r\nRK202405000\r\n--smB--\r\n".to_vec());
        let mp_resp = client.execute(mp_req).await.expect("multipart request");
        assert_eq!(mp_resp.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&mp_resp.body).expect("json"),
            json!({"hit": "form", "no": "RK202405000"})
        );

        // 3. XML shorthand path hit
        let mut xml_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/wms/xml", handle.port()),
        );
        xml_req
            .headers
            .insert("Content-Type".to_owned(), "application/xml".to_owned());
        xml_req.body = Some(b"<order><id>42</id></order>".to_vec());
        let xml_resp = client.execute(xml_req).await.expect("xml request");
        assert_eq!(xml_resp.status, 200);

        // 4. Plain text $raw hit
        let mut raw_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/wms/raw", handle.port()),
        );
        raw_req
            .headers
            .insert("Content-Type".to_owned(), "text/plain".to_owned());
        raw_req.body = Some(b"ERROR happened".to_vec());
        let raw_resp = client.execute(raw_req).await.expect("raw request");
        assert_eq!(raw_resp.status, 200);

        // 5. Route matched but stub missed -> HTTP 406 with matched_api_key preserved
        let mut miss_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/wms/physical-id/query", handle.port()),
        );
        miss_req.headers.insert(
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        );
        miss_req.body = Some(b"requisitionNo=OTHER".to_vec());
        let miss_resp = client.execute(miss_req).await.expect("stub miss request");
        assert_eq!(miss_resp.status, 406);
        let miss_json: Value = serde_json::from_slice(&miss_resp.body).expect("miss json");
        let miss_err = miss_json["error"].as_object().expect("error object");
        assert_eq!(miss_err.len(), 2);
        assert_eq!(miss_err["code"], json!(406));
        assert!(miss_err["message"].as_str().is_some_and(|m| !m.trim().is_empty()));
        assert_eq!(
            miss_resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
                .map(|(_, v)| v.as_str()),
            Some("mock.stub_not_matched")
        );

        let mut saw_406_with_key = false;
        while let Ok(evt) = rx.try_recv() {
            if evt.status_code == 406 && evt.matched_api_key.is_some() {
                saw_406_with_key = true;
            }
        }
        assert!(saw_406_with_key, "406 traffic event must preserve matched_api_key");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn render_response_headers_async_expands_vars_and_renders_dynamic_keys() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "X-${vars.global.hdr_name}".to_owned(),
            "Bearer ${vars.global.token}".to_owned(),
        );
        let ctx = json!({
            "vars": {
                "global": {
                    "hdr_name": "Trace",
                    "prefix": "tok",
                    "token": "${vars.global.prefix}-123"
                }
            }
        });
        let rendered = render_response_headers_async(
            headers,
            ctx,
            None,
            Arc::new(DesktopLocalPolicy::default()),
            0,
        )
        .await;
        assert_eq!(
            rendered.get("X-Trace").map(String::as_str),
            Some("Bearer tok-123")
        );
    }

    #[tokio::test]
    async fn inline_http_and_graphql_stubs_strip_stale_content_encoding_header() {
        let http_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/plain-html".to_owned(),
            match_type: MatchType::Exact,
            priority: 10,
            name: "Plain HTML".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ExampleStub {
                name: "Recorded 200".to_owned(),
                match_headers: BTreeMap::new(),
                match_query: BTreeMap::new(),
                match_body: BTreeMap::new(),
                match_mode: MatchMode::All,
                match_path_params: BTreeMap::new(),
                pre_steps: Vec::new(),
                status_code: 200,
                response_headers: BTreeMap::from([
                    ("content-encoding".to_owned(), "gzip".to_owned()),
                    ("content-length".to_owned(), "9999".to_owned()),
                    ("content-type".to_owned(), "text/html; charset=utf-8".to_owned()),
                ]),
                response_body: "<html>ok</html>".to_owned(),
                response_format: "text".to_owned(),
                response_delay: 0,
                delay_strategy: "fixed".to_owned(),
                delay_min: 0,
                delay_max: 0,
                asset_delivery: "inline".to_owned(),
                is_recorded: true,
                sort_order: 0,
                is_default: true,
                sse_events: None,
                ws_rules: None,
            }],
        };

        let gql_api = ApiSpec {
            protocol: ProtocolKind::Graphql,
            directory_path: String::new(),
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            match_type: MatchType::Exact,
            priority: 10,
            name: "GraphQL".to_owned(),
            description: String::new(),
            sort_order: 1,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ExampleStub {
                name: "GQL 200".to_owned(),
                match_headers: BTreeMap::new(),
                match_query: BTreeMap::new(),
                match_body: BTreeMap::new(),
                match_mode: MatchMode::All,
                match_path_params: BTreeMap::new(),
                pre_steps: Vec::new(),
                status_code: 200,
                response_headers: BTreeMap::from([
                    ("Content-Encoding".to_owned(), "gzip".to_owned()),
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                ]),
                response_body: r#"{"data":{"ok":true}}"#.to_owned(),
                response_format: "json".to_owned(),
                response_delay: 0,
                delay_strategy: "fixed".to_owned(),
                delay_min: 0,
                delay_max: 0,
                asset_delivery: "inline".to_owned(),
                is_recorded: true,
                sort_order: 0,
                is_default: true,
                sse_events: None,
                ws_rules: None,
            }],
        };

        let policy = Arc::new(DesktopLocalPolicy::default());
        let handle = MockServerHandle::start(MockServerConfig::new(
            base_project(vec![http_api, gql_api]),
            policy.clone(),
        ))
        .await
        .expect("start mock server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(handle.port());

        let http_resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/plain-html", handle.port()),
            ))
            .await
            .expect("inline HTTP stub with stale gzip header succeeds");
        assert_eq!(http_resp.status, 200);
        assert_eq!(http_resp.body_text(), "<html>ok</html>");
        assert!(
            !http_resp
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-encoding")),
            "inline HTTP stub must strip content-encoding"
        );

        let mut gql_req = RunnerHttpRequest::new(
            "POST",
            format!("http://127.0.0.1:{}/graphql", handle.port()),
        );
        gql_req
            .headers
            .insert("content-type".to_owned(), "application/json".to_owned());
        gql_req.body = Some(br#"{"query":"{ ok }"}"#.to_vec());
        let gql_resp = client
            .execute(gql_req)
            .await
            .expect("inline GraphQL stub with stale gzip header succeeds");
        assert_eq!(gql_resp.status, 200);
        assert_eq!(gql_resp.json(), Some(json!({"data": {"ok": true}})));
        assert!(
            !gql_resp
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-encoding")),
            "inline GraphQL stub must strip content-encoding"
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn upstream_proxy_strips_content_encoding_after_auto_decompress() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake gzip upstream");
        let upstream_port = listener.local_addr().expect("local addr").port();

        let payload = br#"{"source":"gzip-upstream"}"#;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).expect("gzip write");
        let gz_bytes = encoder.finish().expect("gzip finish");

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gz_bytes.len()
            );
            sock.write_all(head.as_bytes()).await.expect("write head");
            sock.write_all(&gz_bytes).await.expect("write body");
            sock.shutdown().await.expect("shutdown");
        });

        let mut front_project = base_project(Vec::new());
        front_project.environments = vec![EnvironmentSpec {
            slug: "gzip-upstream".to_owned(),
            name: "Gzip Upstream".to_owned(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_owned(),
                default_value: Some(format!("http://127.0.0.1:{upstream_port}")),
                is_secret: false,
                description: String::new(),
            }],
        }];
        front_project.project.upstream_proxy = Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "gzip-upstream".to_owned(),
            record_on_miss: true,
        });

        let policy = Arc::new(DesktopLocalPolicy::default());
        let front = MockServerHandle::start(MockServerConfig::new(front_project, policy.clone()))
            .await
            .expect("start front server");

        let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
            .with_local_mock_port(front.port());
        let resp = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/gz-item", front.port()),
            ))
            .await
            .expect("proxied gzip upstream succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.json(), Some(json!({"source": "gzip-upstream"})));
        assert!(
            !resp
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-encoding")),
            "proxied response must strip content-encoding after auto-decompress"
        );

        let recorded = front.recorded_stubs().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].example.response_body, r#"{"source":"gzip-upstream"}"#);
        assert!(
            !recorded[0]
                .example
                .response_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-encoding")),
            "recorded stub must strip content-encoding after auto-decompress"
        );

        front.shutdown().await;
        server_task.await.expect("upstream task");
    }

    #[tokio::test]
    async fn w10_mock_pre_post_steps_isolation_write_guard_and_secret_toggle() {
        use simmock_protocol::{
            BankOperationSpec, BankOperationType, BankSpec, BankVariableSetSpec, DataSourceSpec,
            DataSourceType, EnvVariableSpec, EnvironmentScope, EnvironmentSpec,
        };

        struct FixedSecrets;

        #[async_trait::async_trait]
        impl SecretProvider for FixedSecrets {
            async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
                if secret_ref == "project/w10-mock/env/dev/API_SECRET" {
                    Ok(Some("mock-resolved-secret-777".to_owned()))
                } else {
                    Ok(None)
                }
            }
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "simmock-w10-mock-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");
        let db_path = tmp_dir.join("guard.sqlite");

        // Initialize SQLite table for write guard check.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}?mode=rwc", db_path.display()))
            .await
            .expect("sqlite open");
        sqlx::query("CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT)")
            .execute(&pool)
            .await
            .expect("create table");
        pool.close().await;

        let mk_project = || SimMockProjectEnvelope {
            format: simmock_protocol::PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "w10-mock".to_owned(),
                name: "W10 Mock".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 0,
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
            apis: vec![ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: "/".to_owned(),
                method: "GET".to_owned(),
                path: "/echo".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Echo".to_owned(),
                description: String::new(),
                sort_order: 0,
                pre_steps: vec![
                    ScenarioStepSpec {
                        id: "pre-write".to_owned(),
                        kind: ScenarioStepKind::BankOp,
                        api_key: None,
                        operation_key: Some("insert_hit".to_owned()),
                        operation_set_slug: None,
                        override_body: None,
                        var_name: None,
                        value: None,
                        target_set_slug: None,
                        delay_ms: None,
                        extract: Vec::new(),
                        assertions: Vec::new(),
                    },
                    ScenarioStepSpec {
                        id: "pre-var".to_owned(),
                        kind: ScenarioStepKind::SetVar,
                        api_key: None,
                        operation_key: None,
                        operation_set_slug: None,
                        override_body: None,
                        var_name: Some("req_tag".to_owned()),
                        value: Some(json!("${request.query.tag}")),
                        target_set_slug: None,
                        delay_ms: None,
                        extract: Vec::new(),
                        assertions: Vec::new(),
                    },
                ],
                post_steps: vec![ScenarioStepSpec {
                    id: "post-var".to_owned(),
                    kind: ScenarioStepKind::SetVar,
                    api_key: None,
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: Some("req_tag".to_owned()),
                    value: Some(json!("mutated_post")),
                    target_set_slug: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                }],
                grpc: None,
                assertions: Vec::new(),
                examples: vec![ExampleStub {
                    name: "ok".to_owned(),
                    match_headers: BTreeMap::new(),
                    match_query: BTreeMap::new(),
                    match_body: BTreeMap::new(),
                    match_mode: MatchMode::All,
                    match_path_params: BTreeMap::new(),
                    pre_steps: Vec::new(),
                    status_code: 200,
                    response_headers: BTreeMap::new(),
                    response_body: r#"{"tag":"${vars.global.req_tag}","secret":"${env.API_SECRET | default('')}"}"#.to_owned(),
                    response_format: "json".to_owned(),
                    response_delay: 0,
                    delay_strategy: "fixed".to_owned(),
                    delay_min: 0,
                    delay_max: 0,
                    asset_delivery: "inline".to_owned(),
                    is_recorded: false,
                    sort_order: 0,
                    is_default: true,
                    sse_events: None,
                    ws_rules: None,
                }],
            }],
            bank: BankSpec {
                datasources: vec![DataSourceSpec {
                    key: "ds_local".to_owned(),
                    name: "Local".to_owned(),
                    scope: EnvironmentScope::Local,
                    managed_by_server: false,
                    db_type: DataSourceType::Sqlite,
                    host: String::new(),
                    port: None,
                    database_name: "guard.sqlite".to_owned(),
                    username: String::new(),
                    secret_ref: None,
                    is_enabled: true,
                }],
                sets: vec![BankVariableSetSpec {
                    slug: "global".to_owned(),
                    name: "Global".to_owned(),
                    description: String::new(),
                    is_builtin: true,
                    variables: Vec::new(),
                    operations: vec![BankOperationSpec {
                        key: "insert_hit".to_owned(),
                        name: "Insert Hit".to_owned(),
                        op_type: BankOperationType::DbQuery,
                        datasource_key: "ds_local".to_owned(),
                        sql_text: Some("INSERT INTO hits (note) VALUES ('x')".to_owned()),
                        redis_command: None,
                        redis_args: None,
                        http_config: None,
                        timeout_ms: 2_000,
                        max_rows: None,
                        is_write: true,
                        capture_rules: Vec::new(),
                    }],
                }],
            },
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        // 1. Default mode: resolve_mock_secrets=false, allow_write_steps=false.
        let safe_server = MockServerHandle::start(
            MockServerConfig::new(mk_project(), Arc::new(DesktopLocalPolicy::new()))
                .with_asset_root(tmp_dir.clone())
                .with_secrets(Arc::new(FixedSecrets)),
        )
        .await
        .expect("start safe mock");

        let r1 = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/echo?tag=alpha", safe_server.port()),
            ))
            .await
            .expect("req 1");
        let r2 = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/echo?tag=beta", safe_server.port()),
            ))
            .await
            .expect("req 2");
        assert_eq!(r1.json().unwrap()["tag"], json!("alpha"));
        assert_eq!(r1.json().unwrap()["secret"], json!(""));
        assert_eq!(r2.json().unwrap()["tag"], json!("beta"));
        assert_eq!(r2.json().unwrap()["secret"], json!(""));
        assert!(
            r1.headers
                .get("x-simmock-step-trace")
                .is_some_and(|v| v.contains("skipped_write_guard:pre-write")),
            "expected skipped_write_guard trace, got {:?}",
            r1.headers
        );
        safe_server.shutdown().await;

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}", db_path.display()))
            .await
            .expect("reopen sqlite");
        let count_after_safe: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hits")
            .fetch_one(&pool)
            .await
            .expect("count hits");
        assert_eq!(count_after_safe, 0, "write guard must block INSERT by default");
        pool.close().await;

        // 2. Opt-in mode: resolve_mock_secrets=true, allow_write_steps=true.
        let opt_in_server = MockServerHandle::start(
            MockServerConfig::new(mk_project(), Arc::new(DesktopLocalPolicy::new()))
                .with_asset_root(tmp_dir.clone())
                .with_secrets(Arc::new(FixedSecrets))
                .with_resolve_mock_secrets(true)
                .with_allow_write_steps(true),
        )
        .await
        .expect("start opt-in mock");
        let r3 = client
            .execute(RunnerHttpRequest::new(
                "GET",
                format!("http://127.0.0.1:{}/echo?tag=gamma", opt_in_server.port()),
            ))
            .await
            .expect("req 3");
        assert_eq!(r3.json().unwrap()["tag"], json!("gamma"));
        assert_eq!(r3.json().unwrap()["secret"], json!("mock-resolved-secret-777"));
        assert!(!r3.headers.contains_key("x-simmock-step-trace"));
        opt_in_server.shutdown().await;

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect(&format!("sqlite://{}", db_path.display()))
            .await
            .expect("reopen sqlite");
        let count_after_opt_in: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hits")
            .fetch_one(&pool)
            .await
            .expect("count hits");
        assert_eq!(count_after_opt_in, 1, "allow_write_steps=true executes INSERT");
        pool.close().await;

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
