//! Policy-guarded streaming Server-Sent Events (SSE) client and incremental WHATWG EventSource parser.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use std::time::Duration;

use http_body_util::BodyExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::{BilingualError, OutboundCaller, OutboundPolicy};
use tokio::sync::{mpsc, oneshot};

use crate::error;
use crate::http_client::{RunnerHttpClient, RunnerHttpRequest, DEFAULT_MAX_RESPONSE_BYTES};

/// Default SSE connection and stream timeout in milliseconds.
pub const DEFAULT_SSE_TIMEOUT_MS: u64 = 30_000;

/// Default maximum number of SSE events collected per stream.
pub const DEFAULT_SSE_MAX_EVENTS: usize = 1000;

/// Maximum number of SSE events retained in memory when `unlimited_stream` is active without an explicit `max_events`.
pub const MAX_UNLIMITED_SSE_RETAINED_EVENTS: usize = 500;

fn default_sse_method() -> String {
    "GET".to_owned()
}

/// Outbound SSE stream request specification executed by [`SseClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SseClientRequest {
    /// Target SSE endpoint URL (`http://` or `https://`).
    pub url: String,
    /// HTTP method used to open the stream (default `"GET"`).
    #[serde(default = "default_sse_method")]
    pub method: String,
    /// Optional custom HTTP headers.
    pub headers: BTreeMap<String, String>,
    /// Optional raw request body (for POST-based SSE endpoints).
    pub body: Option<Vec<u8>>,
    /// Optional end-to-end stream timeout in milliseconds (default `30_000`).
    pub timeout_ms: Option<u64>,
    /// Optional maximum number of events to collect (default `1000`).
    pub max_events: Option<usize>,
    /// Optional maximum total response bytes read across the stream (default `DEFAULT_MAX_RESPONSE_BYTES`).
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    /// When `true`, keep reading indefinitely after handshake without a total stream timeout
    /// until EOF or manual cancellation; retains at most the latest 500 events in `SseStreamResult`.
    #[serde(default)]
    pub unlimited_stream: bool,
}

impl Default for SseClientRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            method: default_sse_method(),
            headers: BTreeMap::new(),
            body: None,
            timeout_ms: None,
            max_events: None,
            max_response_bytes: None,
            unlimited_stream: false,
        }
    }
}

impl SseClientRequest {
    /// Creates an SSE `GET` request for `url`.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }
}

/// Single Server-Sent Event parsed incrementally according to the WHATWG EventSource spec.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SseReceivedEvent {
    /// Optional `event:` type name.
    #[serde(default)]
    pub event: Option<String>,
    /// Last event ID (`id:` field, ignoring values containing NUL).
    #[serde(default)]
    pub id: Option<String>,
    /// Accumulated `data:` payload joined with `\n`.
    #[serde(default)]
    pub data: String,
    /// Optional reconnection interval in milliseconds parsed from `retry:`.
    #[serde(default)]
    pub retry_ms: Option<u64>,
}

/// Summary and collected events from an [`SseClient`] stream execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SseStreamResult {
    /// HTTP status code of the SSE response.
    pub status: u16,
    /// Lowercased HTTP response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Events collected before EOF, `max_events` cap, or `timeout_ms`.
    #[serde(default)]
    pub events: Vec<SseReceivedEvent>,
    /// Whether the stream terminated due to `timeout_ms` while reading frames.
    #[serde(default)]
    pub timed_out: bool,
    /// Whether the stream stopped due to an explicit cancellation signal.
    #[serde(default)]
    pub cancelled: bool,
    /// Whether the stream stopped because `max_events` was reached.
    #[serde(default)]
    pub truncated_by_max_events: bool,
    /// Total elapsed wall-clock duration in milliseconds.
    #[serde(default)]
    pub total_ms: f64,
}

/// Incremental byte-level WHATWG EventSource parser supporting arbitrary chunk boundaries.
#[derive(Debug)]
pub struct SseEventParser {
    line_buf: Vec<u8>,
    skip_next_lf: bool,
    first_line: bool,
    current_event: Option<String>,
    last_event_id: Option<String>,
    data_buf: String,
    has_data: bool,
    current_retry_ms: Option<u64>,
}

impl Default for SseEventParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseEventParser {
    /// Creates a new incremental SSE parser.
    #[must_use]
    pub fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            skip_next_lf: false,
            first_line: true,
            current_event: None,
            last_event_id: None,
            data_buf: String::new(),
            has_data: false,
            current_retry_ms: None,
        }
    }

    /// Feeds a raw byte chunk into the parser and returns any newly dispatched events.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseReceivedEvent> {
        let mut dispatched = Vec::new();
        for &byte in chunk {
            if self.skip_next_lf {
                self.skip_next_lf = false;
                if byte == b'\n' {
                    continue;
                }
            }

            if byte == b'\r' {
                self.skip_next_lf = true;
                let line = std::mem::take(&mut self.line_buf);
                if let Some(ev) = self.process_line(&line) {
                    dispatched.push(ev);
                }
            } else if byte == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                if let Some(ev) = self.process_line(&line) {
                    dispatched.push(ev);
                }
            } else {
                self.line_buf.push(byte);
            }
        }
        dispatched
    }

    /// Flushes any trailing buffered event when the underlying stream reaches EOF.
    pub fn finish(&mut self) -> Vec<SseReceivedEvent> {
        let mut dispatched = Vec::new();
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            if let Some(ev) = self.process_line(&line) {
                dispatched.push(ev);
            }
        }
        if let Some(ev) = self.dispatch_buffered() {
            dispatched.push(ev);
        }
        dispatched
    }

    fn process_line(&mut self, raw_line: &[u8]) -> Option<SseReceivedEvent> {
        let decoded = String::from_utf8_lossy(raw_line);
        let line = if self.first_line {
            self.first_line = false;
            decoded.strip_prefix('\u{FEFF}').unwrap_or(&decoded)
        } else {
            &decoded
        };

        if line.is_empty() {
            return self.dispatch_buffered();
        }

        if line.starts_with(':') {
            return None;
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "event" => {
                self.current_event = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "data" => {
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(value);
                self.has_data = true;
            }
            "id" if !value.contains('\0') => {
                self.last_event_id = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(ms) = value.parse::<u64>() {
                    self.current_retry_ms = Some(ms);
                }
            }
            _ => {}
        }

        None
    }

    fn dispatch_buffered(&mut self) -> Option<SseReceivedEvent> {
        let event = self.current_event.take();
        let retry_ms = self.current_retry_ms.take();
        let has_data = std::mem::replace(&mut self.has_data, false);
        let data = std::mem::take(&mut self.data_buf);

        if !has_data && event.is_none() {
            return None;
        }

        Some(SseReceivedEvent {
            event,
            id: self.last_event_id.clone(),
            data,
            retry_ms,
        })
    }
}

/// Policy-guarded streaming SSE client backed by [`RunnerHttpClient`].
#[derive(Debug, Clone)]
pub struct SseClient {
    http_client: RunnerHttpClient,
}

impl SseClient {
    /// Creates a new [`SseClient`] bound to `policy` and `caller`.
    #[must_use]
    pub fn new(policy: Arc<dyn OutboundPolicy>, caller: OutboundCaller) -> Self {
        Self {
            http_client: RunnerHttpClient::new(policy, caller),
        }
    }

    /// Configures the local mock listening port forwarded to [`simmock_template::OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.http_client = self.http_client.with_local_mock_port(port);
        self
    }

    /// Wraps an existing [`RunnerHttpClient`].
    #[must_use]
    pub const fn from_http_client(http_client: RunnerHttpClient) -> Self {
        Self { http_client }
    }

    /// Returns a reference to the underlying [`RunnerHttpClient`].
    #[must_use]
    pub const fn http_client(&self) -> &RunnerHttpClient {
        &self.http_client
    }

    /// Opens and collects an SSE stream until EOF, `max_events`, or `timeout_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if blocked by [`OutboundPolicy`], handshake times out,
    /// HTTP status is non-2xx, or stream reading fails.
    pub async fn execute(&self, req: SseClientRequest) -> Result<SseStreamResult, BilingualError> {
        self.execute_streaming(req, None).await
    }

    /// Opens an SSE stream and forwards each parsed [`SseReceivedEvent`] immediately to `on_event`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if blocked by [`OutboundPolicy`], handshake times out,
    /// HTTP status is non-2xx, or stream reading fails.
    pub async fn execute_streaming(
        &self,
        req: SseClientRequest,
        on_event: Option<mpsc::Sender<SseReceivedEvent>>,
    ) -> Result<SseStreamResult, BilingualError> {
        self.execute_streaming_cancellable(req, on_event, None)
            .await
    }

    /// Opens an SSE stream supporting cooperative cancellation via `cancel` and optional
    /// unlimited streaming duration (`req.unlimited_stream`).
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if cancelled before handshake completes (`debug.cancelled`),
    /// blocked by [`OutboundPolicy`], handshake times out, HTTP status is non-2xx, or stream reading fails.
    pub async fn execute_streaming_cancellable(
        &self,
        req: SseClientRequest,
        on_event: Option<mpsc::Sender<SseReceivedEvent>>,
        mut cancel: Option<oneshot::Receiver<()>>,
    ) -> Result<SseStreamResult, BilingualError> {
        let method = if req.method.trim().is_empty() {
            "GET".to_owned()
        } else {
            req.method
        };
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_SSE_TIMEOUT_MS);
        let unlimited_stream = req.unlimited_stream;
        let max_events = if unlimited_stream {
            req.max_events
        } else {
            Some(req.max_events.unwrap_or(DEFAULT_SSE_MAX_EVENTS))
        };
        let max_response_bytes = if unlimited_stream {
            req.max_response_bytes
        } else {
            Some(req.max_response_bytes.unwrap_or(DEFAULT_MAX_RESPONSE_BYTES))
        };

        let mut http_req = RunnerHttpRequest::new(method, req.url);
        http_req.headers = req.headers;
        if !http_req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("accept"))
        {
            http_req
                .headers
                .insert("Accept".to_owned(), "text/event-stream".to_owned());
        }
        if !http_req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("cache-control"))
        {
            http_req
                .headers
                .insert("Cache-Control".to_owned(), "no-cache".to_owned());
        }
        http_req.body = req.body;
        http_req.timeout_ms = Some(timeout_ms);

        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let handshake_fut = tokio::time::timeout_at(
            deadline,
            self.http_client.open_streaming_response(http_req, 0),
        );
        let opened = match cancel.as_mut() {
            Some(rx) => {
                tokio::select! {
                    biased;
                    _ = rx => {
                        return Err(BilingualError::new(
                            "debug.cancelled",
                            "SSE 连接已取消",
                            "SSE connection cancelled",
                        ));
                    }
                    res = handshake_fut => match res {
                        Ok(inner) => inner?,
                        Err(_) => {
                            return Err(error::timeout(
                                format!("SSE 建连在 {timeout_ms} ms 后超时"),
                                format!("SSE connection timed out after {timeout_ms} ms"),
                            ));
                        }
                    }
                }
            }
            None => match handshake_fut.await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(error::timeout(
                        format!("SSE 建连在 {timeout_ms} ms 后超时"),
                        format!("SSE connection timed out after {timeout_ms} ms"),
                    ));
                }
            },
        };

        if !(200..300).contains(&opened.status) {
            return Err(error::protocol_error(
                format!("SSE 端点返回非 2xx 状态码: {}", opened.status),
                format!("SSE endpoint returned non-2xx status: {}", opened.status),
            ));
        }

        let mut incoming = opened.body;
        let mut parser = SseEventParser::new();
        let mut events: VecDeque<SseReceivedEvent> = VecDeque::new();
        let mut seen_events: usize = 0;
        let mut total_bytes: usize = 0;
        let mut timed_out = false;
        let mut cancelled = false;
        let mut truncated_by_max_events = false;
        let mut cancel_active = cancel.is_some();

        if max_events == Some(0) {
            truncated_by_max_events = true;
        } else {
            'stream: loop {
                let next_frame = if unlimited_stream {
                    if cancel_active {
                        if let Some(rx) = cancel.as_mut() {
                            tokio::select! {
                                biased;
                                _ = rx => {
                                    cancelled = true;
                                    break 'stream;
                                }
                                frame_opt = incoming.frame() => frame_opt,
                            }
                        } else {
                            cancel_active = false;
                            incoming.frame().await
                        }
                    } else {
                        incoming.frame().await
                    }
                } else if cancel_active {
                    if let Some(rx) = cancel.as_mut() {
                        tokio::select! {
                            biased;
                            _ = rx => {
                                cancelled = true;
                                break 'stream;
                            }
                            timed = tokio::time::timeout_at(deadline, incoming.frame()) => match timed {
                                Ok(frame_opt) => frame_opt,
                                Err(_) => {
                                    timed_out = true;
                                    break 'stream;
                                }
                            }
                        }
                    } else {
                        cancel_active = false;
                        match tokio::time::timeout_at(deadline, incoming.frame()).await {
                            Ok(frame_opt) => frame_opt,
                            Err(_) => {
                                timed_out = true;
                                break 'stream;
                            }
                        }
                    }
                } else {
                    match tokio::time::timeout_at(deadline, incoming.frame()).await {
                        Ok(frame_opt) => frame_opt,
                        Err(_) => {
                            timed_out = true;
                            break 'stream;
                        }
                    }
                };

                let is_eof = next_frame.is_none();
                let batch = match next_frame {
                    None => parser.finish(),
                    Some(frame_res) => {
                        let frame = frame_res.map_err(|e| {
                            error::protocol_error(
                                format!("读取 SSE 响应流失败: {e}"),
                                format!("failed to read SSE response stream: {e}"),
                            )
                        })?;
                        match frame.data_ref() {
                            Some(chunk) => {
                                total_bytes = total_bytes.saturating_add(chunk.len());
                                if let Some(max_bytes) = max_response_bytes {
                                    if total_bytes > max_bytes {
                                        return Err(error::body_too_large(max_bytes, total_bytes));
                                    }
                                }
                                parser.feed(chunk)
                            }
                            None => continue,
                        }
                    }
                };

                for ev in batch {
                    seen_events = seen_events.saturating_add(1);
                    events.push_back(ev.clone());
                    if unlimited_stream && max_events.is_none() && events.len() > MAX_UNLIMITED_SSE_RETAINED_EVENTS {
                        events.pop_front();
                    }
                    if let Some(tx) = &on_event {
                        if unlimited_stream {
                            if cancel_active {
                                if let Some(rx) = cancel.as_mut() {
                                    tokio::select! {
                                        biased;
                                        _ = rx => {
                                            cancelled = true;
                                            break 'stream;
                                        }
                                        res = tx.send(ev) => {
                                            if res.is_err() {
                                                cancelled = true;
                                                break 'stream;
                                            }
                                        }
                                    }
                                } else {
                                    cancel_active = false;
                                    if tx.send(ev).await.is_err() {
                                        cancelled = true;
                                        break 'stream;
                                    }
                                }
                            } else if tx.send(ev).await.is_err() {
                                cancelled = true;
                                break 'stream;
                            }
                        } else if cancel_active {
                            if let Some(rx) = cancel.as_mut() {
                                tokio::select! {
                                    biased;
                                    _ = rx => {
                                        cancelled = true;
                                        break 'stream;
                                    }
                                    res = tokio::time::timeout_at(deadline, tx.send(ev)) => {
                                        if res.is_err() {
                                            timed_out = true;
                                            break 'stream;
                                        }
                                    }
                                }
                            } else {
                                cancel_active = false;
                                if tokio::time::timeout_at(deadline, tx.send(ev)).await.is_err() {
                                    timed_out = true;
                                    break 'stream;
                                }
                            }
                        } else if tokio::time::timeout_at(deadline, tx.send(ev)).await.is_err() {
                            timed_out = true;
                            break 'stream;
                        }
                    }
                    if let Some(cap) = max_events {
                        if seen_events >= cap {
                            truncated_by_max_events = true;
                            break 'stream;
                        }
                    }
                }

                if is_eof {
                    break 'stream;
                }
            }
        }

        let total_ms = opened.start_instant.elapsed().as_secs_f64() * 1000.0;
        Ok(SseStreamResult {
            status: opened.status,
            headers: opened.headers,
            events: events.into_iter().collect(),
            timed_out,
            cancelled,
            truncated_by_max_events,
            total_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use simmock_template::{DesktopLocalPolicy, DnsResolver, ServerStrictPolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::*;

    struct StaticDnsResolver;

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec!["93.184.216.34".parse().expect("valid ip")])
        }
    }

    #[test]
    fn incremental_parser_handles_chunk_splits_line_endings_comments_and_utf8() {
        let mut parser = SseEventParser::new();

        let stream_bytes = b"\xEF\xBB\xBF: heartbeat comment\r\n\
            event: update\r\
            id: evt-1\r\n\
            id: ignore\0null\n\
            retry: 2500\r\
            retry: not-a-number\n\
            data: \xE4\xBD\xA0\xE5\xA5\xBD\r\n\
            data:  indented\r\n\
            \r\n\
            data: lineA\r\
            data: lineB\r\
            \r\
            event: trailing\n\
            data: final-no-blank";

        let mut events = Vec::new();
        // Feed 3 bytes at a time to split CRLF pairs and multi-byte UTF-8 characters.
        for chunk in stream_bytes.chunks(3) {
            events.extend(parser.feed(chunk));
        }
        events.extend(parser.finish());

        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0],
            SseReceivedEvent {
                event: Some("update".to_owned()),
                id: Some("evt-1".to_owned()),
                data: "你好\n indented".to_owned(),
                retry_ms: Some(2500),
            }
        );
        assert_eq!(
            events[1],
            SseReceivedEvent {
                event: None,
                id: Some("evt-1".to_owned()),
                data: "lineA\nlineB".to_owned(),
                retry_ms: None,
            }
        );
        assert_eq!(
            events[2],
            SseReceivedEvent {
                event: Some("trailing".to_owned()),
                id: Some("evt-1".to_owned()),
                data: "final-no-blank".to_owned(),
                retry_ms: None,
            }
        );
    }

    #[tokio::test]
    async fn streams_events_incrementally_before_server_closes_connection() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (allow_second_tx, allow_second_rx) = oneshot::channel::<()>();
        let (req_tx, req_rx) = oneshot::channel::<String>();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let _ = req_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());

                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: tick\nid: 1\ndata: first\n\n",
                    )
                    .await;
                let _ = socket.flush().await;

                let _ = allow_second_rx.await;
                let _ = socket.write_all(b"data: second\n\n").await;
                let _ = socket.shutdown().await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let (tx, mut rx) = mpsc::channel(16);
        let url = format!("http://{addr}/events");

        let handle = tokio::spawn(async move {
            client
                .execute_streaming(SseClientRequest::new(url), Some(tx))
                .await
        });

        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first event must arrive before stream closes")
            .expect("channel open");
        assert_eq!(first.event.as_deref(), Some("tick"));
        assert_eq!(first.id.as_deref(), Some("1"));
        assert_eq!(first.data, "first");

        let _ = allow_second_tx.send(());
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("second event arrives")
            .expect("channel open");
        assert_eq!(second.data, "second");

        let result = handle
            .await
            .expect("task joins")
            .expect("SSE stream succeeds");
        assert_eq!(result.status, 200);
        assert!(!result.timed_out);
        assert!(!result.truncated_by_max_events);
        assert_eq!(result.events.len(), 2);

        let raw_req = req_rx.await.expect("captured request").to_ascii_lowercase();
        assert!(raw_req.contains("accept: text/event-stream"));
        assert!(raw_req.contains("cache-control: no-cache"));
    }

    #[tokio::test]
    async fn enforces_max_events_cap_on_continuous_stream() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                for idx in 1..=10 {
                    let frame = format!("id: {idx}\ndata: msg-{idx}\n\n");
                    if socket.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = socket.flush().await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = SseClientRequest::new(format!("http://{addr}/events"));
        req.max_events = Some(2);
        req.timeout_ms = Some(5_000);

        let result = client.execute(req).await.expect("stream caps cleanly");
        assert_eq!(result.events.len(), 2);
        assert_eq!(result.events[0].data, "msg-1");
        assert_eq!(result.events[1].data, "msg-2");
        assert!(result.truncated_by_max_events);
        assert!(!result.timed_out);
    }

    #[tokio::test]
    async fn stream_timeout_returns_collected_events_with_timed_out_flag() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: partial-before-stall\n\n",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = SseClientRequest::new(format!("http://{addr}/events"));
        req.timeout_ms = Some(80);

        let result = client
            .execute(req)
            .await
            .expect("connected SSE stream timeout preserves collected events");
        assert!(result.timed_out);
        assert!(!result.truncated_by_max_events);
        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].data, "partial-before-stall");
    }

    #[tokio::test]
    async fn handshake_timeout_returns_runner_timeout_error() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = SseClientRequest::new(format!("http://{addr}/events"));
        req.timeout_ms = Some(40);

        let err = client
            .execute(req)
            .await
            .expect_err("stalled handshake must return runner.timeout");
        assert_eq!(err.code, "runner.timeout");
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_sse_loopback_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr: SocketAddr = listener.local_addr().expect("local addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((_socket, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(StaticDnsResolver)));
        let client = SseClient::new(policy, OutboundCaller::RunnerStep);

        let err = client
            .execute(SseClientRequest::new(format!("http://{addr}/events")))
            .await
            .expect_err("server strict policy must block loopback before dialing");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn non_2xx_sse_status_returns_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = socket.shutdown().await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let err = client
            .execute(SseClientRequest::new(format!("http://{addr}/events")))
            .await
            .expect_err("non-2xx SSE status must fail");
        assert_eq!(err.code, "runner.protocol_error");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }

    #[test]
    fn parser_handles_empty_data_field_and_ignores_comment_only_blocks() {
        let mut parser = SseEventParser::new();
        let mut events = parser.feed(b": comment only\n\ndata:\n\n\n");
        events.extend(parser.finish());

        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0],
            SseReceivedEvent {
                event: None,
                id: None,
                data: String::new(),
                retry_ms: None,
            }
        );
    }

    #[tokio::test]
    async fn slow_event_channel_consumer_respects_stream_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Connection: close\r\n\r\n",
                    "data: first\n\n",
                    "data: second\n\n",
                    "data: third\n\n"
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        // Bounded channel capacity 1 whose receiver is NOT drained while execute_streaming runs.
        let (tx, _rx) = mpsc::channel::<SseReceivedEvent>(1);
        let mut req = SseClientRequest::new(format!("http://{addr}/events"));
        req.timeout_ms = Some(80);

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            client.execute_streaming(req, Some(tx)),
        )
        .await
        .expect("execute_streaming must not hang on full channel")
        .expect("timeout while sending event returns timed_out result");
        assert!(res.timed_out);
    }

    #[tokio::test]
    async fn stream_exceeding_max_response_bytes_returns_body_too_large() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let mut payload = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: ".to_vec();
                payload.extend(std::iter::repeat_n(b'x', 128));
                let _ = socket.write_all(&payload).await;
                let _ = socket.shutdown().await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let mut req = SseClientRequest::new(format!("http://{addr}/events"));
        req.max_response_bytes = Some(32);

        let err = client
            .execute(req)
            .await
            .expect_err("oversized SSE stream must fail with body_too_large");
        assert_eq!(err.code, "runner.body_too_large");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }

    #[tokio::test]
    async fn cancellable_unlimited_stream_survives_timeout_and_cancels_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: tick-1\n\n",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = socket.write_all(b"data: tick-2\n\n").await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let req = SseClientRequest {
            url: format!("http://{addr}/events"),
            timeout_ms: Some(60),
            unlimited_stream: true,
            ..SseClientRequest::default()
        };

        let task = tokio::spawn(async move {
            client
                .execute_streaming_cancellable(req, Some(tx), Some(cancel_rx))
                .await
        });

        let ev1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first event arrives")
            .expect("channel open");
        assert_eq!(ev1.data, "tick-1");

        // tick-2 arrives at 120ms, past the 60ms handshake timeout_ms!
        let ev2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("second event arrives past handshake timeout")
            .expect("channel open");
        assert_eq!(ev2.data, "tick-2");

        let _ = cancel_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancel finishes promptly")
            .expect("task joins")
            .expect("cancelled stream returns Ok");
        assert!(res.cancelled);
        assert!(!res.timed_out);
        assert_eq!(res.events.len(), 2);
        assert_eq!(res.events[0].data, "tick-1");
        assert_eq!(res.events[1].data, "tick-2");
    }

    #[tokio::test]
    async fn cancellable_sse_cancels_during_stalled_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = SseClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let req = SseClientRequest {
            url: format!("http://{addr}/slow"),
            timeout_ms: Some(5_000),
            unlimited_stream: true,
            ..SseClientRequest::default()
        };

        let task = tokio::spawn(async move {
            client
                .execute_streaming_cancellable(req, None, Some(cancel_rx))
                .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = cancel_tx.send(());
        let err = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("handshake cancel finishes promptly")
            .expect("task joins")
            .expect_err("handshake cancel returns error");
        assert_eq!(err.code, "debug.cancelled");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }
}
