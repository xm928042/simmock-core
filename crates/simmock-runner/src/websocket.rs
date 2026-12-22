//! Policy-guarded full-duplex WebSocket (`ws://` / `wss://`) client.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_matcher::WsFrameMessage;
use simmock_template::{BilingualError, OutboundCaller, OutboundContext, OutboundPolicy};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::Connector;
use url::Url;

use crate::error;
use crate::http_client::collect_headers;

/// Default WebSocket handshake and session timeout in milliseconds.
pub const DEFAULT_WS_TIMEOUT_MS: u64 = 30_000;

/// Outbound WebSocket session specification executed by [`WsClient`].
///
/// Binary frame convention:
/// - Outbound `"binary"` frames decode `"base64:<encoded>"` payloads as base64; all other
///   payloads are transmitted as raw UTF-8 bytes.
/// - Inbound binary frames decode as UTF-8 when valid and not starting with `"base64:"`,
///   or `"base64:<encoded>"` otherwise (eliminating prefix ambiguity on roundtrip).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsClientRequest {
    /// Target WebSocket URL (`ws://` or `wss://`).
    pub url: String,
    /// Optional custom HTTP upgrade request headers.
    pub headers: BTreeMap<String, String>,
    /// Optional `Sec-WebSocket-Protocol` subprotocols offered during handshake.
    pub subprotocols: Vec<String>,
    /// Ordered frames sent after handshake succeeds.
    pub outbound_frames: Vec<WsFrameMessage>,
    /// Optional target count of received data frames before closing cleanly.
    pub expected_receive_count: Option<usize>,
    /// Optional end-to-end handshake + session timeout in milliseconds (default `30_000`).
    pub timeout_ms: Option<u64>,
}

impl WsClientRequest {
    /// Creates a [`WsClientRequest`] targeting `url` with default options.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }
}

/// Summary and collected frames from a [`WsClient`] session.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsSessionResult {
    /// HTTP upgrade response status code (`101` on successful upgrade).
    pub status_code: u16,
    /// Negotiated `Sec-WebSocket-Protocol` header returned by the server, if any.
    pub negotiated_subprotocol: Option<String>,
    /// Lowercased HTTP upgrade response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Ordered data frames received from the peer (`"text"` or `"binary"`).
    pub received_frames: Vec<WsFrameMessage>,
    /// Whether the WebSocket session completed with a clean Close handshake.
    pub closed_cleanly: bool,
    /// Whether the session stopped due to `timeout_ms` elapsing during frame exchange.
    pub timed_out: bool,
    /// Total elapsed wall-clock session duration in milliseconds.
    pub total_ms: f64,
}

/// Interactive WebSocket connection request used by [`WsClient::connect`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsConnectRequest {
    /// Target WebSocket URL (`ws://` or `wss://`).
    pub url: String,
    /// Optional custom HTTP upgrade request headers.
    pub headers: BTreeMap<String, String>,
    /// Optional `Sec-WebSocket-Protocol` subprotocols offered during handshake.
    pub subprotocols: Vec<String>,
    /// Optional handshake timeout in milliseconds (default `30_000`).
    pub handshake_timeout_ms: Option<u64>,
}

impl WsConnectRequest {
    /// Creates a [`WsConnectRequest`] targeting `url` with default options.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }
}

/// HTTP upgrade handshake metadata returned by [`WsClient::connect`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsHandshakeInfo {
    /// HTTP upgrade response status code (`101` on successful upgrade).
    pub status_code: u16,
    /// Negotiated `Sec-WebSocket-Protocol` header returned by the server, if any.
    pub negotiated_subprotocol: Option<String>,
    /// Lowercased HTTP upgrade response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Elapsed wall-clock handshake duration in milliseconds.
    pub handshake_ms: f64,
}

/// Real-time event emitted by an active interactive WebSocket session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WsLiveEvent {
    /// An inbound data frame (`text` or `binary`) received from the peer.
    Frame {
        /// Decoded inbound frame message.
        frame: WsFrameMessage,
    },
    /// The WebSocket session has terminated.
    Closed {
        /// Whether a clean Close handshake completed.
        closed_cleanly: bool,
        /// Optional RFC 6455 close code.
        code: Option<u16>,
        /// Optional close reason text.
        reason: Option<String>,
    },
    /// A transport or protocol error occurred on the live connection.
    Error {
        /// Structured bilingual error description.
        error: BilingualError,
    },
}

enum WsLiveCommand {
    Send {
        message: Message,
        reply: oneshot::Sender<Result<(), BilingualError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), BilingualError>>,
    },
}

/// Cloneable handle to an active full-duplex WebSocket session established by [`WsClient::connect`].
#[derive(Clone)]
pub struct WsLiveHandle {
    handshake: WsHandshakeInfo,
    cmd_tx: mpsc::Sender<WsLiveCommand>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for WsLiveHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsLiveHandle")
            .field("status_code", &self.handshake.status_code)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl WsLiveHandle {
    /// Returns the HTTP upgrade handshake metadata.
    #[must_use]
    pub const fn handshake(&self) -> &WsHandshakeInfo {
        &self.handshake
    }

    /// Returns `true` if the underlying session has closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cmd_tx.is_closed()
    }

    /// Sends a single frame over the active WebSocket connection and awaits write completion.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if frame encoding fails, the session is already closed, or the
    /// underlying socket write fails.
    pub async fn send_frame(&self, frame: &WsFrameMessage) -> Result<(), BilingualError> {
        if self.is_closed() {
            return Err(error::protocol_error(
                "WebSocket 连接已关闭，无法发送帧",
                "WebSocket connection is closed; cannot send frame",
            ));
        }
        let message = encode_outbound_message(frame)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(WsLiveCommand::Send {
                message,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                error::protocol_error(
                    "WebSocket 连接已关闭，无法发送帧",
                    "WebSocket connection is closed; cannot send frame",
                )
            })?;
        reply_rx.await.map_err(|_| {
            error::protocol_error(
                "WebSocket 连接已中断，发送未完成",
                "WebSocket connection closed before frame send completed",
            )
        })?
    }

    /// Initiates a clean WebSocket Close handshake (idempotent if already closed).
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] only if closing fails unexpectedly while still open.
    pub async fn close(&self) -> Result<(), BilingualError> {
        if self.is_closed() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(WsLiveCommand::Close { reply: reply_tx })
            .await
            .is_err()
        {
            return Ok(());
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => Ok(()),
        }
    }
}

type WsClientStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const WS_LIVE_COMMAND_CAPACITY: usize = 64;
const WS_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Builds or returns the cached `rustls::ClientConfig` for `wss://` WebSocket upgrades,
/// explicitly using the `ring` crypto provider, `webpki-roots`, and `http/1.1` ALPN.
#[must_use]
#[allow(deprecated)] // Project explicitly standardizes on the pure-Rust `ring` crypto provider.
pub fn default_ws_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static DEFAULT_WS_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(DEFAULT_WS_TLS_CONFIG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

/// Policy-guarded full-duplex WebSocket client supporting `ws://` and `wss://`.
#[derive(Clone)]
pub struct WsClient {
    policy: Arc<dyn OutboundPolicy>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for WsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .finish_non_exhaustive()
    }
}

impl WsClient {
    /// Creates a new [`WsClient`] bound to `policy` and `caller`.
    #[must_use]
    pub fn new(policy: Arc<dyn OutboundPolicy>, caller: OutboundCaller) -> Self {
        Self {
            policy,
            caller,
            local_mock_port: None,
            tls_config: default_ws_rustls_client_config(),
        }
    }

    /// Configures the local mock listening port forwarded to [`OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Overrides the `rustls` client configuration used for `wss://` connections.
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

    /// Executes a WebSocket session and returns the collected result.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// handshake times out or returns non-101 HTTP status, or transport fails.
    pub async fn execute(&self, req: WsClientRequest) -> Result<WsSessionResult, BilingualError> {
        self.execute_with_channel(req, None).await
    }

    async fn perform_ws_handshake(
        &self,
        raw_url: &str,
        headers: &BTreeMap<String, String>,
        subprotocols: &[String],
        timeout_ms: u64,
        deadline: tokio::time::Instant,
    ) -> Result<(WsClientStream, WsHandshakeInfo), BilingualError> {
        let start_instant = Instant::now();
        let (ws_url, policy_url) = parse_ws_and_policy_url(raw_url)?;

        let ctx = OutboundContext {
            caller: Some(self.caller),
            local_mock_port: self.local_mock_port,
            hop_count: 0,
        };
        let checked_addrs = match tokio::time::timeout_at(
            deadline,
            self.policy.resolve_and_check_url(&policy_url, &ctx),
        )
        .await
        {
            Ok(res) => res.map_err(|blocked| blocked.error)?,
            Err(_) => {
                return Err(error::timeout(
                    format!("WebSocket 出站策略校验在 {timeout_ms} ms 后超时"),
                    format!("WebSocket outbound policy check timed out after {timeout_ms} ms"),
                ));
            }
        };

        let ws_req = build_ws_upgrade_request(ws_url.as_str(), headers, subprotocols)?;

        let (ws_stream, response) = if let Some(addrs) = checked_addrs {
            let tcp_stream = match tokio::time::timeout_at(
                deadline,
                tokio::net::TcpStream::connect(&addrs[..]),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    return Err(error::connect_failed(
                        format!("WebSocket TCP 连接失败: {e}"),
                        format!("WebSocket TCP connect failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Err(error::timeout(
                        format!("WebSocket 握手在 {timeout_ms} ms 后超时"),
                        format!("WebSocket handshake timed out after {timeout_ms} ms"),
                    ));
                }
            };
            match tokio::time::timeout_at(
                deadline,
                tokio_tungstenite::client_async_tls_with_config(
                    ws_req,
                    tcp_stream,
                    None,
                    Some(Connector::Rustls(Arc::clone(&self.tls_config))),
                ),
            )
            .await
            {
                Ok(res) => res.map_err(map_handshake_error)?,
                Err(_) => {
                    return Err(error::timeout(
                        format!("WebSocket 握手在 {timeout_ms} ms 后超时"),
                        format!("WebSocket handshake timed out after {timeout_ms} ms"),
                    ));
                }
            }
        } else {
            match tokio::time::timeout_at(
                deadline,
                tokio_tungstenite::connect_async_tls_with_config(
                    ws_req,
                    None,
                    false,
                    Some(Connector::Rustls(Arc::clone(&self.tls_config))),
                ),
            )
            .await
            {
                Ok(res) => res.map_err(map_handshake_error)?,
                Err(_) => {
                    return Err(error::timeout(
                        format!("WebSocket 握手在 {timeout_ms} ms 后超时"),
                        format!("WebSocket handshake timed out after {timeout_ms} ms"),
                    ));
                }
            }
        };

        let status_code = response.status().as_u16();
        let response_headers = collect_headers(response.headers());
        let negotiated_subprotocol = response_headers
            .get("sec-websocket-protocol")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        Ok((
            ws_stream,
            WsHandshakeInfo {
                status_code,
                negotiated_subprotocol,
                response_headers,
                handshake_ms: start_instant.elapsed().as_secs_f64() * 1000.0,
            },
        ))
    }

    /// Establishes a persistent full-duplex interactive WebSocket session and spawns an async
    /// driver task forwarding inbound frames, close notifications, and errors to `on_event`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// handshake times out or returns a non-101 HTTP status, or transport fails.
    pub async fn connect(
        &self,
        req: WsConnectRequest,
        on_event: mpsc::Sender<WsLiveEvent>,
    ) -> Result<WsLiveHandle, BilingualError> {
        self.connect_cancellable(req, on_event, None).await
    }

    /// Like [`WsClient::connect`], but allows cancelling an in-flight handshake via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if cancelled (`debug.cancelled`), URL is invalid, blocked by
    /// [`OutboundPolicy`], handshake times out or returns non-101 HTTP status, or transport fails.
    pub async fn connect_cancellable(
        &self,
        req: WsConnectRequest,
        on_event: mpsc::Sender<WsLiveEvent>,
        cancel: Option<oneshot::Receiver<()>>,
    ) -> Result<WsLiveHandle, BilingualError> {
        let timeout_ms = req.handshake_timeout_ms.unwrap_or(DEFAULT_WS_TIMEOUT_MS);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

        let handshake_fut = self.perform_ws_handshake(
            &req.url,
            &req.headers,
            &req.subprotocols,
            timeout_ms,
            deadline,
        );
        let (ws_stream, handshake) = match cancel {
            Some(rx) => {
                tokio::select! {
                    biased;
                    _ = rx => {
                        return Err(BilingualError::new(
                            "debug.cancelled",
                            "WebSocket 连接已取消",
                            "WebSocket connection cancelled",
                        ));
                    }
                    res = handshake_fut => res?,
                }
            }
            None => handshake_fut.await?,
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(WS_LIVE_COMMAND_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = Arc::clone(&closed);

        tokio::spawn(run_ws_live_driver(ws_stream, cmd_rx, on_event, closed_bg));

        Ok(WsLiveHandle {
            handshake,
            cmd_tx,
            closed,
        })
    }

    /// Executes a WebSocket session while forwarding each received frame in real time to `on_frame`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the URL is invalid, blocked by [`OutboundPolicy`],
    /// handshake times out or returns non-101 HTTP status, or transport fails.
    pub async fn execute_with_channel(
        &self,
        req: WsClientRequest,
        on_frame: Option<mpsc::Sender<WsFrameMessage>>,
    ) -> Result<WsSessionResult, BilingualError> {
        let start_instant = Instant::now();
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_WS_TIMEOUT_MS);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let outbound_messages = req
            .outbound_frames
            .iter()
            .map(encode_outbound_message)
            .collect::<Result<Vec<_>, _>>()?;

        let (mut ws_stream, handshake) = self
            .perform_ws_handshake(
                &req.url,
                &req.headers,
                &req.subprotocols,
                timeout_ms,
                deadline,
            )
            .await?;

        let status_code = handshake.status_code;
        let response_headers = handshake.response_headers;
        let negotiated_subprotocol = handshake.negotiated_subprotocol;

        let mut sent_close = false;
        let mut timed_out = false;
        for msg in outbound_messages {
            let is_close = matches!(msg, Message::Close(_));
            match tokio::time::timeout_at(deadline, ws_stream.send(msg)).await {
                Ok(Ok(())) => {
                    if is_close {
                        sent_close = true;
                        break;
                    }
                }
                Ok(Err(e)) => {
                    return Err(error::protocol_error(
                        format!("发送 WebSocket 帧失败: {e}"),
                        format!("failed to send WebSocket frame: {e}"),
                    ));
                }
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }

        let mut received_frames = Vec::new();
        let mut closed_cleanly = false;

        if !timed_out && req.expected_receive_count != Some(0) {
            loop {
                if let Some(expected) = req.expected_receive_count {
                    if received_frames.len() >= expected {
                        break;
                    }
                }

                let next_item = match tokio::time::timeout_at(deadline, ws_stream.next()).await {
                    Ok(item) => item,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                };

                match next_item {
                    None => {
                        if sent_close {
                            closed_cleanly = true;
                        }
                        break;
                    }
                    Some(Ok(Message::Close(_))) => {
                        let _ = tokio::time::timeout_at(deadline, ws_stream.flush()).await;
                        closed_cleanly = true;
                        break;
                    }
                    Some(Ok(msg)) => {
                        if let Some(frame) = decode_inbound_message(msg) {
                            received_frames.push(frame.clone());
                            if let Some(tx) = &on_frame {
                                if tokio::time::timeout_at(deadline, tx.send(frame))
                                    .await
                                    .is_err()
                                {
                                    timed_out = true;
                                    break;
                                }
                            }
                        }
                    }
                    Some(Err(
                        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
                    )) => {
                        if sent_close {
                            closed_cleanly = true;
                        }
                        break;
                    }
                    Some(Err(e)) => {
                        return Err(error::protocol_error(
                            format!("接收 WebSocket 帧失败: {e}"),
                            format!("failed to receive WebSocket frame: {e}"),
                        ));
                    }
                }
            }
        }

        if !closed_cleanly && !timed_out {
            if !sent_close {
                match tokio::time::timeout_at(deadline, ws_stream.send(Message::Close(None))).await
                {
                    Ok(Ok(()))
                    | Ok(Err(
                        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
                    )) => {
                        closed_cleanly = true;
                    }
                    Ok(Err(_)) | Err(_) => {}
                }
            } else {
                closed_cleanly = true;
            }
        }

        Ok(WsSessionResult {
            status_code,
            negotiated_subprotocol,
            response_headers,
            received_frames,
            closed_cleanly,
            timed_out,
            total_ms: start_instant.elapsed().as_secs_f64() * 1000.0,
        })
    }
}

async fn run_ws_live_driver(
    mut ws_stream: WsClientStream,
    mut cmd_rx: mpsc::Receiver<WsLiveCommand>,
    on_event: mpsc::Sender<WsLiveEvent>,
    closed: Arc<AtomicBool>,
) {
    let mut closed_cleanly = false;
    let mut close_code: Option<u16> = None;
    let mut close_reason: Option<String> = None;

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(WsLiveCommand::Send { message, reply }) => {
                        let is_close = matches!(message, Message::Close(_));
                        let send_res = ws_stream.send(message).await.map_err(|e| {
                            error::protocol_error(
                                format!("发送 WebSocket 帧失败: {e}"),
                                format!("failed to send WebSocket frame: {e}"),
                            )
                        });
                        if is_close {
                            let ok = send_res.is_ok();
                            let _ = reply.send(send_res);
                            if ok {
                                let _ = tokio::time::timeout(WS_CLOSE_FLUSH_TIMEOUT, ws_stream.flush()).await;
                                closed_cleanly = true;
                                close_code = Some(1000);
                            }
                            break;
                        }
                        let _ = reply.send(send_res);
                    }
                    Some(WsLiveCommand::Close { reply }) => {
                        let _ = tokio::time::timeout(
                            WS_CLOSE_FLUSH_TIMEOUT,
                            ws_stream.send(Message::Close(None)),
                        ).await;
                        let _ = tokio::time::timeout(WS_CLOSE_FLUSH_TIMEOUT, ws_stream.flush()).await;
                        closed_cleanly = true;
                        close_code = Some(1000);
                        let _ = reply.send(Ok(()));
                        break;
                    }
                    None => {
                        let _ = tokio::time::timeout(
                            WS_CLOSE_FLUSH_TIMEOUT,
                            ws_stream.send(Message::Close(None)),
                        ).await;
                        let _ = tokio::time::timeout(WS_CLOSE_FLUSH_TIMEOUT, ws_stream.flush()).await;
                        closed_cleanly = true;
                        close_code = Some(1000);
                        break;
                    }
                }
            }
            next_item = ws_stream.next() => {
                match next_item {
                    None => {
                        break;
                    }
                    Some(Ok(Message::Close(frame))) => {
                        if let Some(cf) = frame {
                            close_code = Some(u16::from(cf.code));
                            let reason = cf.reason.to_string();
                            if !reason.is_empty() {
                                close_reason = Some(reason);
                            }
                        }
                        let _ = tokio::time::timeout(WS_CLOSE_FLUSH_TIMEOUT, ws_stream.flush()).await;
                        closed_cleanly = true;
                        break;
                    }
                    Some(Ok(msg)) => {
                        if let Some(frame) = decode_inbound_message(msg) {
                            if on_event.send(WsLiveEvent::Frame { frame }).await.is_err() {
                                let _ = tokio::time::timeout(
                                    WS_CLOSE_FLUSH_TIMEOUT,
                                    ws_stream.send(Message::Close(None)),
                                ).await;
                                closed_cleanly = true;
                                break;
                            }
                        }
                    }
                    Some(Err(
                        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed,
                    )) => {
                        break;
                    }
                    Some(Err(e)) => {
                        let _ = on_event
                            .send(WsLiveEvent::Error {
                                error: error::protocol_error(
                                    format!("接收 WebSocket 帧失败: {e}"),
                                    format!("failed to receive WebSocket frame: {e}"),
                                ),
                            })
                            .await;
                        break;
                    }
                }
            }
        }
    }

    closed.store(true, Ordering::Release);
    let _ = on_event
        .send(WsLiveEvent::Closed {
            closed_cleanly,
            code: close_code,
            reason: close_reason,
        })
        .await;
}

fn parse_ws_and_policy_url(raw: &str) -> Result<(Url, Url), BilingualError> {
    let parsed = Url::parse(raw).map_err(|e| {
        error::invalid_url(
            format!("无法解析 WebSocket URL `{raw}`: {e}"),
            format!("failed to parse WebSocket URL `{raw}`: {e}"),
        )
    })?;
    let mapped_scheme = match parsed.scheme() {
        "ws" => "http",
        "wss" => "https",
        other => {
            return Err(error::invalid_url(
                format!("仅支持 ws 或 wss 协议，收到 `{other}`"),
                format!("only ws and wss schemes are supported, got `{other}`"),
            ));
        }
    };
    if parsed.host_str().is_none() {
        return Err(error::invalid_url(
            "WebSocket URL 缺少主机名",
            "WebSocket URL is missing a host",
        ));
    }
    if parsed.port_or_known_default().is_none() {
        return Err(error::invalid_url(
            "WebSocket URL 缺少有效端口",
            "WebSocket URL is missing a valid port",
        ));
    }
    let mut policy_url = parsed.clone();
    policy_url.set_scheme(mapped_scheme).map_err(|()| {
        error::invalid_url(
            format!("无法映射 WebSocket URL `{raw}` 的协议"),
            format!("failed to map scheme for WebSocket URL `{raw}`"),
        )
    })?;
    Ok((parsed, policy_url))
}

fn build_ws_upgrade_request(
    url: &str,
    headers: &BTreeMap<String, String>,
    subprotocols: &[String],
) -> Result<http::Request<()>, BilingualError> {
    let mut ws_req = url.into_client_request().map_err(|e| {
        error::invalid_url(
            format!("无法构造 WebSocket 握手请求 `{url}`: {e}"),
            format!("failed to build WebSocket handshake request for `{url}`: {e}"),
        )
    })?;

    let mut has_subprotocol_header = false;
    for (name, value) in headers {
        let trimmed_name = name.trim();
        if trimmed_name.eq_ignore_ascii_case("sec-websocket-protocol") {
            has_subprotocol_header = true;
        }
        let header_name = HeaderName::from_bytes(trimmed_name.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的 WebSocket 请求头名称 `{name}`: {e}"),
                format!("invalid WebSocket header name `{name}`: {e}"),
            )
        })?;
        let header_val = HeaderValue::from_bytes(value.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的 WebSocket 请求头值 `{name}`: {e}"),
                format!("invalid WebSocket header value `{name}`: {e}"),
            )
        })?;
        ws_req.headers_mut().insert(header_name, header_val);
    }

    if !has_subprotocol_header {
        let joined: Vec<&str> = subprotocols
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            let joined_str = joined.join(", ");
            let val = HeaderValue::from_str(&joined_str).map_err(|e| {
                error::protocol_error(
                    format!("无效的 Sec-WebSocket-Protocol 子协议值: {e}"),
                    format!("invalid Sec-WebSocket-Protocol value: {e}"),
                )
            })?;
            ws_req
                .headers_mut()
                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, val);
        }
    }

    Ok(ws_req)
}

fn map_handshake_error(err: tungstenite::Error) -> BilingualError {
    match err {
        tungstenite::Error::Http(resp) => {
            let status = resp.status().as_u16();
            error::protocol_error(
                format!("WebSocket 握手失败，服务端返回 HTTP {status}"),
                format!("WebSocket handshake rejected with HTTP {status}"),
            )
        }
        tungstenite::Error::HttpFormat(e) => error::protocol_error(
            format!("WebSocket 握手 HTTP 格式错误: {e}"),
            format!("WebSocket handshake HTTP format error: {e}"),
        ),
        tungstenite::Error::Protocol(e) => error::protocol_error(
            format!("WebSocket 握手协议错误: {e}"),
            format!("WebSocket handshake protocol error: {e}"),
        ),
        tungstenite::Error::Url(e) => error::invalid_url(
            format!("无效的 WebSocket URL: {e}"),
            format!("invalid WebSocket URL: {e}"),
        ),
        other => error::connect_failed(
            format!("WebSocket 连接失败: {other}"),
            format!("WebSocket connection failed: {other}"),
        ),
    }
}

fn encode_outbound_message(frame: &WsFrameMessage) -> Result<Message, BilingualError> {
    let kind = frame.frame_type.trim().to_ascii_lowercase();
    match kind.as_str() {
        "" | "text" => Ok(Message::Text(frame.payload.clone().into())),
        "binary" => {
            let bytes = if let Some(b64) = frame.payload.strip_prefix("base64:") {
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|e| {
                        error::protocol_error(
                            format!("WebSocket 二进制帧 Base64 解码失败: {e}"),
                            format!("failed to decode base64 WebSocket binary frame: {e}"),
                        )
                    })?
            } else {
                frame.payload.as_bytes().to_vec()
            };
            Ok(Message::Binary(bytes.into()))
        }
        "ping" => Ok(Message::Ping(frame.payload.as_bytes().to_vec().into())),
        "pong" => Ok(Message::Pong(frame.payload.as_bytes().to_vec().into())),
        "close" => Ok(Message::Close(None)),
        other => Err(error::protocol_error(
            format!("不支持的 WebSocket 帧类型 `{other}`"),
            format!("unsupported WebSocket frame type `{other}`"),
        )),
    }
}

fn decode_inbound_message(msg: Message) -> Option<WsFrameMessage> {
    match msg {
        Message::Text(text) => Some(WsFrameMessage {
            frame_type: "text".to_owned(),
            payload: text.to_string(),
        }),
        Message::Binary(bytes) => {
            let payload = match std::str::from_utf8(&bytes) {
                Ok(s) if !s.starts_with("base64:") => s.to_owned(),
                _ => format!(
                    "base64:{}",
                    base64::engine::general_purpose::STANDARD.encode(&bytes)
                ),
            };
            Some(WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload,
            })
        }
        Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use http::HeaderValue;
    use simmock_template::{DesktopLocalPolicy, ServerStrictPolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{
        ErrorResponse, Request as ServerRequest, Response as ServerResponse,
    };
    use tokio_tungstenite::tungstenite::Message;

    use super::*;

    fn assert_bilingual_error_clean(err: &BilingualError) {
        assert!(!err.zh.trim().is_empty(), "zh must not be empty");
        assert!(!err.en.trim().is_empty(), "en must not be empty");
        assert!(
            err.en.is_ascii(),
            "en must not contain non-ASCII/Chinese characters, got `{}`",
            err.en
        );
    }

    #[tokio::test]
    async fn rejects_invalid_scheme_with_invalid_url_error() {
        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let err = client
            .execute(WsClientRequest::new("http://127.0.0.1:9000/ws"))
            .await
            .expect_err("http scheme must be rejected");
        assert_eq!(err.code, "runner.invalid_url");
        assert_bilingual_error_clean(&err);

        let bad = client
            .execute(WsClientRequest::new("not a valid ws url"))
            .await
            .expect_err("malformed url must be rejected");
        assert_eq!(bad.code, "runner.invalid_url");
        assert_bilingual_error_clean(&bad);
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_loopback_ws_before_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);

        let accept_task = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                accepted_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let client = WsClient::new(
            Arc::new(ServerStrictPolicy::default()),
            OutboundCaller::RunnerStep,
        );
        let err = client
            .execute(WsClientRequest::new(format!("ws://{addr}/socket")))
            .await
            .expect_err("server strict policy must block loopback ws://");

        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_bilingual_error_clean(&err);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "TCP dial must not occur when OutboundPolicy rejects ws:// URL"
        );
        accept_task.abort();
    }

    #[tokio::test]
    async fn negotiates_subprotocol_exchanges_text_and_binary_frames_and_closes_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let saw_close = Arc::new(AtomicBool::new(false));
        let saw_close_clone = Arc::clone(&saw_close);
        let saw_custom_header = Arc::new(AtomicBool::new(false));
        let saw_custom_header_clone = Arc::clone(&saw_custom_header);

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let ws_stream = tokio_tungstenite::accept_hdr_async(
                socket,
                move |req: &ServerRequest,
                      mut resp: ServerResponse|
                      -> Result<ServerResponse, ErrorResponse> {
                    if req
                        .headers()
                        .get("x-simmock-client")
                        .and_then(|v| v.to_str().ok())
                        == Some("ws-test")
                    {
                        saw_custom_header_clone.store(true, Ordering::SeqCst);
                    }
                    let offered = req
                        .headers()
                        .get("sec-websocket-protocol")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if offered.split(',').any(|p| p.trim() == "simmock.json") {
                        resp.headers_mut().insert(
                            "sec-websocket-protocol",
                            HeaderValue::from_static("simmock.json"),
                        );
                    }
                    resp.headers_mut()
                        .insert("x-ws-server", HeaderValue::from_static("mock-echo"));
                    Ok(resp)
                },
            )
            .await
            .expect("accept ws handshake");

            let (mut write, mut read) = ws_stream.split();
            write
                .send(Message::Text(r#"{"event":"connected"}"#.into()))
                .await
                .expect("send welcome");

            while let Some(msg_res) = read.next().await {
                match msg_res {
                    Ok(Message::Text(text)) => {
                        write
                            .send(Message::Text(format!("echo:{text}").into()))
                            .await
                            .expect("echo text");
                    }
                    Ok(Message::Binary(bytes)) => {
                        write
                            .send(Message::Binary(bytes))
                            .await
                            .expect("echo binary");
                    }
                    Ok(Message::Close(_)) => {
                        saw_close_clone.store(true, Ordering::SeqCst);
                        let _ = write.send(Message::Close(None)).await;
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        )
        .with_local_mock_port(addr.port());

        let (tx, mut rx) = mpsc::channel(16);
        let mut req = WsClientRequest::new(format!("ws://{addr}/chat"));
        req.headers
            .insert("X-SimMock-Client".to_owned(), "ws-test".to_owned());
        req.subprotocols = vec!["simmock.other".to_owned(), "simmock.json".to_owned()];
        req.outbound_frames = vec![
            WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "hello".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "bin-hello".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "base64:/wD+fw==".to_owned(),
            },
        ];
        req.expected_receive_count = Some(4);
        req.timeout_ms = Some(5_000);

        let result = client
            .execute_with_channel(req, Some(tx))
            .await
            .expect("ws session succeeds");

        let mut streamed = Vec::new();
        while let Some(frame) = rx.recv().await {
            streamed.push(frame);
        }

        let expected = vec![
            WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: r#"{"event":"connected"}"#.to_owned(),
            },
            WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "echo:hello".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "bin-hello".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "base64:/wD+fw==".to_owned(),
            },
        ];

        assert_eq!(result.status_code, 101);
        assert_eq!(
            result.negotiated_subprotocol.as_deref(),
            Some("simmock.json")
        );
        assert_eq!(
            result
                .response_headers
                .get("x-ws-server")
                .map(String::as_str),
            Some("mock-echo")
        );
        assert_eq!(result.received_frames, expected);
        assert_eq!(streamed, expected);
        assert!(result.closed_cleanly);
        assert!(!result.timed_out);
        assert!(result.total_ms >= 0.0);

        server_task.await.expect("server task finishes cleanly");
        assert!(saw_custom_header.load(Ordering::SeqCst));
        assert!(saw_close.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn post_connect_timeout_returns_collected_frames_with_timed_out_flag() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .expect("accept ws");
            ws.send(Message::Text("partial-frame".into()))
                .await
                .expect("send first frame");
            tokio::time::sleep(Duration::from_millis(600)).await;
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = WsClientRequest::new(format!("ws://{addr}/stream"));
        req.expected_receive_count = Some(5);
        req.timeout_ms = Some(120);

        let result = client
            .execute(req)
            .await
            .expect("timeout after connect should preserve received frames");

        assert_eq!(result.status_code, 101);
        assert!(result.timed_out);
        assert!(!result.closed_cleanly);
        assert_eq!(
            result.received_frames,
            vec![WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "partial-frame".to_owned(),
            }]
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn non_101_http_rejection_returns_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = socket.shutdown().await;
            }
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let err = client
            .execute(WsClientRequest::new(format!("ws://{addr}/reject")))
            .await
            .expect_err("400 status should fail with protocol_error");

        assert_eq!(err.code, "runner.protocol_error");
        assert!(
            err.en.contains("400"),
            "expected HTTP 400 in error message, got `{}`",
            err.en
        );
        assert_bilingual_error_clean(&err);
    }

    #[tokio::test]
    async fn handshake_timeout_returns_runner_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = WsClientRequest::new(format!("ws://{addr}/slow-handshake"));
        req.timeout_ms = Some(60);

        let err = client
            .execute(req)
            .await
            .expect_err("slow handshake should return runner.timeout");
        assert_eq!(err.code, "runner.timeout");
        assert_bilingual_error_clean(&err);
        server_task.abort();
    }

    #[tokio::test]
    async fn server_initiated_close_marks_session_closed_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .expect("accept ws");
            ws.send(Message::Text("one-shot".into()))
                .await
                .expect("send text");
            ws.send(Message::Close(None)).await.expect("send close");
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = WsClientRequest::new(format!("ws://{addr}/oneshot"));
        req.timeout_ms = Some(2_000);

        let result = client.execute(req).await.expect("server close succeeds");
        assert_eq!(result.status_code, 101);
        assert!(result.closed_cleanly);
        assert!(!result.timed_out);
        assert_eq!(
            result.received_frames,
            vec![WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "one-shot".to_owned(),
            }]
        );
        server_task.await.expect("server finishes");
    }

    #[test]
    fn binary_frames_starting_with_base64_prefix_roundtrip_without_ambiguity() {
        for raw in [b"base64:literal".as_slice(), b"base64:SGVsbG8=".as_slice()] {
            let decoded = decode_inbound_message(Message::Binary(raw.to_vec().into()))
                .expect("binary frame decodes");
            assert_eq!(decoded.frame_type, "binary");
            assert!(
                decoded.payload.starts_with("base64:") && decoded.payload != String::from_utf8_lossy(raw),
                "literal base64:-prefixed binary bytes must be base64-wrapped, got `{}`",
                decoded.payload
            );

            let reencoded = encode_outbound_message(&decoded).expect("roundtrip re-encode");
            assert_eq!(reencoded, Message::Binary(raw.to_vec().into()));
        }
    }

    #[test]
    fn default_ws_rustls_client_config_is_cached_with_http1_alpn() {
        let cfg1 = default_ws_rustls_client_config();
        let cfg2 = default_ws_rustls_client_config();
        assert!(Arc::ptr_eq(&cfg1, &cfg2));
        assert_eq!(cfg1.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    struct SlowOutboundPolicy(Duration);

    #[async_trait::async_trait]
    impl OutboundPolicy for SlowOutboundPolicy {
        async fn check_url(
            &self,
            _url: &Url,
            _ctx: &OutboundContext,
        ) -> Result<(), simmock_template::OutboundBlockedError> {
            tokio::time::sleep(self.0).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn slow_outbound_policy_check_respects_ws_timeout() {
        let client = WsClient::new(
            Arc::new(SlowOutboundPolicy(Duration::from_millis(500))),
            OutboundCaller::RunnerStep,
        );
        let mut req = WsClientRequest::new("ws://127.0.0.1:9/slow-policy");
        req.timeout_ms = Some(50);

        let err = tokio::time::timeout(Duration::from_secs(2), client.execute(req))
            .await
            .expect("ws policy timeout must complete promptly")
            .expect_err("slow policy check must return runner.timeout");
        assert_eq!(err.code, "runner.timeout");
        assert_bilingual_error_clean(&err);
    }

    #[tokio::test]
    async fn live_handle_connects_sends_multiple_frames_and_closes_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let saw_close = Arc::new(AtomicBool::new(false));
        let saw_close_bg = Arc::clone(&saw_close);

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .expect("accept ws");
            ws.send(Message::Text("welcome".into()))
                .await
                .expect("send welcome");
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Text(text) => {
                        ws.send(Message::Text(format!("echo:{text}").into()))
                            .await
                            .expect("echo text");
                    }
                    Message::Binary(bytes) => {
                        ws.send(Message::Binary(bytes)).await.expect("echo binary");
                    }
                    Message::Close(_) => {
                        saw_close_bg.store(true, Ordering::SeqCst);
                        let _ = ws.send(Message::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let (tx, mut rx) = mpsc::channel(16);
        let handle = client
            .connect(WsConnectRequest::new(format!("ws://{addr}/live")), tx)
            .await
            .expect("live connect succeeds");
        assert_eq!(handle.handshake().status_code, 101);
        assert!(!handle.is_closed());

        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("welcome arrives")
            .expect("channel open");
        assert_eq!(
            first,
            WsLiveEvent::Frame {
                frame: WsFrameMessage {
                    frame_type: "text".to_owned(),
                    payload: "welcome".to_owned(),
                },
            }
        );

        handle
            .send_frame(&WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "msg-1".to_owned(),
            })
            .await
            .expect("send first text frame");
        let reply1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("reply1 arrives")
            .expect("channel open");
        assert_eq!(
            reply1,
            WsLiveEvent::Frame {
                frame: WsFrameMessage {
                    frame_type: "text".to_owned(),
                    payload: "echo:msg-1".to_owned(),
                },
            }
        );

        handle
            .send_frame(&WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "bin-2".to_owned(),
            })
            .await
            .expect("send binary frame");
        let reply2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("reply2 arrives")
            .expect("channel open");
        assert_eq!(
            reply2,
            WsLiveEvent::Frame {
                frame: WsFrameMessage {
                    frame_type: "binary".to_owned(),
                    payload: "bin-2".to_owned(),
                },
            }
        );

        handle.close().await.expect("clean close succeeds");
        let closed_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("closed event arrives")
            .expect("channel open");
        assert_eq!(
            closed_ev,
            WsLiveEvent::Closed {
                closed_cleanly: true,
                code: Some(1000),
                reason: None,
            }
        );
        assert!(handle.is_closed());
        let err = handle
            .send_frame(&WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "after-close".to_owned(),
            })
            .await
            .expect_err("sending after close must fail");
        assert_eq!(err.code, "runner.protocol_error");
        assert_bilingual_error_clean(&err);
        server_task.await.expect("server task finishes");
        assert!(saw_close.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn live_handle_emits_server_close_code_and_reason() {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept client");
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .expect("accept ws");
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "bye".into(),
            })))
            .await
            .expect("send close");
        });

        let client = WsClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let _handle = client
            .connect(WsConnectRequest::new(format!("ws://{addr}/bye")), tx)
            .await
            .expect("connect succeeds");

        let closed_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("close event arrives")
            .expect("channel open");
        assert_eq!(
            closed_ev,
            WsLiveEvent::Closed {
                closed_cleanly: true,
                code: Some(1000),
                reason: Some("bye".to_owned()),
            }
        );
        server_task.await.expect("server finishes");
    }

    #[tokio::test]
    async fn live_connect_enforces_server_strict_policy() {
        let client = WsClient::new(
            Arc::new(ServerStrictPolicy::default()),
            OutboundCaller::RunnerStep,
        );
        let (tx, _rx) = mpsc::channel(4);
        let err = client
            .connect(WsConnectRequest::new("ws://127.0.0.1:9000/ws"), tx)
            .await
            .expect_err("server strict policy must block loopback ws://");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_bilingual_error_clean(&err);
    }
}
