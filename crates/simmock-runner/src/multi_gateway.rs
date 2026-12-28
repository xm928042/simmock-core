//! Single-port multi-project dynamic mock gateway with atomic per-project hot-swap.
//!
//! Routes HTTP, GraphQL, SSE, and WebSocket traffic via `/mock/{project_code}/{base_path}/{path}`
//! and routes gRPC traffic via the `x-simmock-project` metadata header (or
//! `<project_code>.grpc.<domain>` authority fallback), matching `simmock-server` gateway routing.
//!
//! Persistent variable set writeback is always disabled (`allow_persistent_writeback = false`)
//! so concurrent requests can never mutate shared bank state.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::HOST;
use http::{HeaderName, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use percent_encoding::percent_decode_str;
use simmock_protocol::SimMockProjectEnvelope;
use simmock_template::{
    extract_client_ip_from_headers, mock_error_json, resolve_error_locale_from_headers,
    BilingualError, OutboundPolicy,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::error::{self, sanitize_ascii};
use crate::http_client::collect_headers;
use crate::mock_server::{
    build_full_response, build_grpc_http2_response, compile_snapshot_blocking,
    handle_grpc_request_with_snapshot, handle_snapshot_request, is_grpc_request,
    mock_error_headers, normalize_base_path, parse_query_params, strip_base_path, BoxBody,
    MockServerState, SHUTDOWN_DRAIN_TIMEOUT,
};
use crate::secrets::SecretProvider;

static X_SIMMOCK_PROJECT_HEADER: HeaderName = HeaderName::from_static("x-simmock-project");

/// Uncompiled runtime snapshot mounted for a project in [`MultiProjectMockGateway`].
#[derive(Clone)]
pub struct ProjectRuntimeSnapshot {
    /// Project contract envelope (APIs, stubs, environments, bank sets, global headers).
    pub project: SimMockProjectEnvelope,
    /// Optional in-memory `.proto` sources compiled for dynamic gRPC mock serving.
    pub proto_sources: BTreeMap<String, String>,
    /// Optional workspace root directory for external static assets.
    pub asset_root: Option<PathBuf>,
    /// Optional in-memory static assets keyed by `asset_key` or `relative_path`.
    pub inline_assets: BTreeMap<String, Vec<u8>>,
    /// Optional active environment slug overriding the default environment.
    pub active_env_slug: Option<String>,
    /// Optional per-project secret provider override (falls back to gateway's shared provider).
    pub secrets: Option<Arc<dyn SecretProvider>>,
    /// Enables resolving secret variables during Mock requests (default `false`).
    pub resolve_mock_secrets: bool,
    /// Enables executing `is_write = true` DB/Redis steps during Mock requests (default `false`).
    pub allow_write_steps: bool,
}

impl fmt::Debug for ProjectRuntimeSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectRuntimeSnapshot")
            .field("project_code", &self.project.project.code)
            .field("proto_sources_count", &self.proto_sources.len())
            .field("asset_root", &self.asset_root)
            .field("inline_assets_count", &self.inline_assets.len())
            .field("active_env_slug", &self.active_env_slug)
            .field("has_secrets", &self.secrets.is_some())
            .field("resolve_mock_secrets", &self.resolve_mock_secrets)
            .field("allow_write_steps", &self.allow_write_steps)
            .finish_non_exhaustive()
    }
}

impl ProjectRuntimeSnapshot {
    /// Creates a new [`ProjectRuntimeSnapshot`] with default options.
    #[must_use]
    pub fn new(project: SimMockProjectEnvelope) -> Self {
        Self {
            project,
            proto_sources: BTreeMap::new(),
            asset_root: None,
            inline_assets: BTreeMap::new(),
            active_env_slug: None,
            secrets: None,
            resolve_mock_secrets: false,
            allow_write_steps: false,
        }
    }

    /// Supplies a per-project [`SecretProvider`] override.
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

    /// Selects the active environment slug used for `${env.*}` template resolution.
    #[must_use]
    pub fn with_active_env(mut self, slug: impl Into<String>) -> Self {
        self.active_env_slug = Some(slug.into());
        self
    }
}

struct MountedProject {
    state: Arc<MockServerState>,
}

struct GatewayState {
    port: u16,
    projects: RwLock<HashMap<String, Arc<MountedProject>>>,
    outbound_policy: Arc<dyn OutboundPolicy>,
    secrets: Arc<dyn SecretProvider>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Entrypoint for starting a shared single-port multi-project dynamic mock gateway.
pub struct MultiProjectMockGateway;

impl MultiProjectMockGateway {
    /// Binds `bind_addr` and starts serving multiple hot-swappable project snapshots.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if TCP socket binding fails.
    pub async fn start(
        bind_addr: SocketAddr,
        policy: Arc<dyn OutboundPolicy>,
        secrets: Arc<dyn SecretProvider>,
    ) -> Result<MultiProjectGatewayHandle, BilingualError> {
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
            let detail = e.to_string();
            error::mock_bind_failed(
                format!("无法绑定多项目 Mock 网关地址 `{bind_addr}`: {detail}"),
                format!(
                    "failed to bind multi-project mock gateway `{bind_addr}`: {}",
                    sanitize_ascii(&detail)
                ),
            )
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            let detail = e.to_string();
            error::mock_bind_failed(
                format!("无法读取多项目 Mock 网关本地地址: {detail}"),
                format!(
                    "failed to read multi-project mock gateway local address: {}",
                    sanitize_ascii(&detail)
                ),
            )
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (drain_tx, drain_rx) = mpsc::channel::<()>(1);

        let state = Arc::new(GatewayState {
            port: local_addr.port(),
            projects: RwLock::new(HashMap::new()),
            outbound_policy: policy,
            secrets,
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
                                handle_gateway_request(req_state, req, req_drain, req_peer_ip)
                                    .await,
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

        Ok(MultiProjectGatewayHandle {
            local_addr,
            state,
            shutdown_tx,
            accept_task,
            drain_rx,
        })
    }
}

/// Live handle to a running [`MultiProjectMockGateway`].
pub struct MultiProjectGatewayHandle {
    local_addr: SocketAddr,
    state: Arc<GatewayState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    drain_rx: mpsc::Receiver<()>,
}

impl fmt::Debug for MultiProjectGatewayHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiProjectGatewayHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl MultiProjectGatewayHandle {
    /// Returns the actual bound socket address of the gateway.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the actual bound TCP port of the gateway.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Compiles and atomically mounts or replaces `project_code` without disrupting other projects.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `project_code` is invalid or `.proto` compilation fails.
    /// On failure, any previously mounted snapshot for `project_code` remains active.
    pub async fn upsert_project(
        &self,
        project_code: String,
        base_path: String,
        snapshot: ProjectRuntimeSnapshot,
    ) -> Result<(), BilingualError> {
        let trimmed_code = project_code.trim();
        if trimmed_code.is_empty()
            || trimmed_code == "."
            || trimmed_code == ".."
            || trimmed_code.contains('/')
            || trimmed_code.contains('\0')
        {
            return Err(error::protocol_error(
                format!("非法的项目编码 `{project_code}`"),
                format!(
                    "invalid project code `{}`",
                    sanitize_ascii(&project_code)
                ),
            ));
        }

        let inline_assets = Arc::new(snapshot.inline_assets);
        let mut project = snapshot.project;
        project.project.base_path = base_path.clone();
        let mut compiled = compile_snapshot_blocking(
            project,
            snapshot.proto_sources,
            snapshot.asset_root.clone(),
            Arc::clone(&inline_assets),
            snapshot.active_env_slug.clone(),
        )
        .await?;
        compiled.normalized_base_path = normalize_base_path(&base_path);

        let mounted = Arc::new(MountedProject {
            state: Arc::new(MockServerState {
                port: self.state.port,
                snapshot: RwLock::new(Arc::new(compiled)),
                outbound_policy: Arc::clone(&self.state.outbound_policy),
                secrets: Some(
                    snapshot
                        .secrets
                        .unwrap_or_else(|| Arc::clone(&self.state.secrets)),
                ),
                allow_persistent_writeback: false,
                resolve_mock_secrets: snapshot.resolve_mock_secrets,
                allow_write_steps: snapshot.allow_write_steps,
                asset_root: snapshot.asset_root,
                inline_assets,
                traffic_tx: None,
                active_env_slug: snapshot.active_env_slug,
                recorded_stubs: Mutex::new(Vec::new()),
                shutdown_rx: self.state.shutdown_rx.clone(),
            }),
        });

        let mut guard = self.state.projects.write().await;
        guard.insert(trimmed_code.to_owned(), mounted);
        Ok(())
    }

    /// Removes `project_code` from the gateway without affecting other mounted projects.
    ///
    /// In-flight requests already holding the previous `Arc` snapshot complete cleanly.
    pub async fn remove_project(&self, project_code: &str) -> bool {
        let mut guard = self.state.projects.write().await;
        guard.remove(project_code.trim()).is_some()
    }

    /// Returns a sorted list of currently mounted project codes.
    pub async fn mounted_project_codes(&self) -> Vec<String> {
        let guard = self.state.projects.read().await;
        let mut codes: Vec<String> = guard.keys().cloned().collect();
        codes.sort();
        codes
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

fn decode_path_segment(raw_seg: &str) -> Result<String, BilingualError> {
    let decoded = percent_decode_str(raw_seg)
        .decode_utf8()
        .map_err(|_| {
            error::protocol_error(
                "请求路径包含无效 UTF-8 编码",
                "request path contains invalid UTF-8 percent-encoding",
            )
        })?
        .into_owned();
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains('/')
        || decoded.contains('\0')
    {
        return Err(error::protocol_error(
            "请求路径包含非法片段",
            "request path contains invalid segment",
        ));
    }
    Ok(decoded)
}

fn parse_mock_path(raw_path: &str) -> Result<(String, String), (u16, BilingualError)> {
    if raw_path == "/mock" || raw_path == "/mock/" {
        return Err((
            404,
            BilingualError::new(
                "mock.missing_project_code",
                "Mock 网关路径缺少项目编码",
                "Mock gateway path is missing a project code",
            ),
        ));
    }
    let Some(rest) = raw_path.strip_prefix("/mock/") else {
        return Err((
            404,
            BilingualError::new(
                "mock.route_not_found",
                "路由不存在",
                "Route not found",
            ),
        ));
    };
    let (raw_code, raw_tail) = match rest.split_once('/') {
        Some((c, t)) => (c, Some(t)),
        None => (rest, None),
    };
    let project_code = decode_path_segment(raw_code).map_err(|e| (400, e))?;

    let sub_path = match raw_tail {
        None | Some("") => "/".to_owned(),
        Some(tail) => {
            let has_trailing_slash = tail.ends_with('/');
            let trimmed_tail = if has_trailing_slash {
                &tail[..tail.len() - 1]
            } else {
                tail
            };
            if trimmed_tail.is_empty() {
                "/".to_owned()
            } else {
                let mut segs = Vec::new();
                for raw_seg in trimmed_tail.split('/') {
                    let decoded = decode_path_segment(raw_seg).map_err(|e| (400, e))?;
                    // Re-encode `?`, `#`, and `%` so downstream URL parsers never truncate sub_path.
                    let reencoded = decoded
                        .replace('%', "%25")
                        .replace('?', "%3F")
                        .replace('#', "%23");
                    segs.push(reencoded);
                }
                let mut out = format!("/{}", segs.join("/"));
                if has_trailing_slash && out != "/" {
                    out.push('/');
                }
                out
            }
        }
    };

    Ok((project_code, sub_path))
}

fn looks_like_grpc_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim().trim_start_matches('/');
    let Some((service, method)) = trimmed.split_once('/') else {
        return false;
    };
    !service.is_empty()
        && service.contains('.')
        && !method.is_empty()
        && !method.contains('/')
        && !service.contains("..")
        && !method.contains("..")
}

fn extract_grpc_project_code(req: &Request<Incoming>) -> Option<String> {
    if let Some(raw) = req
        .headers()
        .get(&X_SIMMOCK_PROJECT_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    let authority_str = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| req.headers().get(HOST).and_then(|v| v.to_str().ok()));

    if let Some(raw_host) = authority_str {
        let trimmed = raw_host.trim();
        if !trimmed.starts_with('[') {
            let host_only = trimmed.split(':').next().unwrap_or_default().trim();
            let labels: Vec<&str> = host_only.split('.').collect();
            if labels.len() >= 3
                && labels[1].eq_ignore_ascii_case("grpc")
                && !labels[0].trim().is_empty()
            {
                return Some(labels[0].trim().to_ascii_lowercase());
            }
        }
    }

    None
}

fn grpc_error_response(grpc_status: u32, message: &str) -> Response<BoxBody> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/grpc".to_owned());
    build_grpc_http2_response(Vec::new(), &headers, grpc_status, Some(message))
}

fn gateway_error_response(
    status: u16,
    err: &BilingualError,
    headers: &BTreeMap<String, String>,
) -> Response<BoxBody> {
    let err_locale = resolve_error_locale_from_headers(headers);
    let body = mock_error_json(status, err, err_locale);
    let resp_headers = mock_error_headers(&err.code);
    let _ = StatusCode::from_u16(status);
    build_full_response(status, &resp_headers, Bytes::from(body))
}

async fn handle_gateway_request(
    gateway: Arc<GatewayState>,
    req: Request<Incoming>,
    drain_tx: mpsc::Sender<()>,
    peer_ip: String,
) -> Response<BoxBody> {
    let start_instant = Instant::now();
    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);
    let headers = collect_headers(req.headers());
    let query = parse_query_params(raw_query.as_deref());
    let client_ip = extract_client_ip_from_headers(&headers, Some(&peer_ip));

    // 1. Direct HTTP/2 gRPC routing via `x-simmock-project` metadata header (or `<code >.grpc.<domain>`).
    let is_direct_grpc = method == "POST"
        && is_grpc_request(&headers)
        && raw_path != "/mock"
        && !raw_path.starts_with("/mock/")
        && looks_like_grpc_path(&raw_path);
    if is_direct_grpc {
        let Some(project_code) = extract_grpc_project_code(&req) else {
            return grpc_error_response(
                5,
                "Missing x-simmock-project header or <project_code>.grpc.<domain> authority",
            );
        };
        let mounted = {
            let guard = gateway.projects.read().await;
            guard.get(&project_code).cloned()
        };
        let Some(mounted) = mounted else {
            return grpc_error_response(5, "Mock project not found or disabled");
        };
        let snapshot = Arc::clone(&*mounted.state.snapshot.read().await);
        return handle_grpc_request_with_snapshot(
            Arc::clone(&mounted.state),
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

    // 2. Prefix routing via `/mock/{project_code}/{base_path}/{path}` for HTTP/GQL/SSE/WS/gRPC.
    let (project_code, sub_path) = match parse_mock_path(&raw_path) {
        Ok(pair) => pair,
        Err((status, err)) => return gateway_error_response(status, &err, &headers),
    };
    let mounted = {
        let guard = gateway.projects.read().await;
        guard.get(&project_code).cloned()
    };
    let Some(mounted) = mounted else {
        let err = BilingualError::new(
            "mock.project_not_found",
            format!("Mock 项目 `{project_code}` 不存在或未挂载"),
            format!(
                "Mock project `{}` not found or not mounted",
                sanitize_ascii(&project_code)
            ),
        );
        return gateway_error_response(404, &err, &headers);
    };

    let snapshot = Arc::clone(&*mounted.state.snapshot.read().await);

    if method == "POST" && is_grpc_request(&headers) {
        let Some(effective_path) = strip_base_path(&snapshot.normalized_base_path, &sub_path)
            .filter(|p| looks_like_grpc_path(p))
        else {
            return grpc_error_response(5, "gRPC method not found (outside base_path)");
        };
        return handle_grpc_request_with_snapshot(
            Arc::clone(&mounted.state),
            snapshot,
            req,
            method,
            effective_path,
            headers,
            client_ip,
            start_instant,
        )
        .await;
    }

    handle_snapshot_request(
        Arc::clone(&mounted.state),
        snapshot,
        req,
        method,
        sub_path,
        raw_query,
        headers,
        query,
        client_ip,
        start_instant,
        drain_tx,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mock_path_reencodes_query_and_fragment_delimiters() {
        let (code, sub) =
            parse_mock_path("/mock/orders/items/a%3Fb%23c").expect("valid encoded path");
        assert_eq!(code, "orders");
        assert_eq!(sub, "/items/a%3Fb%23c");
    }
}
