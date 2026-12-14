//! Pure-Rust dynamic gRPC codec (`protox` + `prost-reflect`) and HTTP/2 all-mode client.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::percent_decode_str;
use prost::Message as _;
use prost_reflect::{
    DescriptorPool, DeserializeOptions, DynamicMessage, MessageDescriptor, MethodDescriptor,
    SerializeOptions,
};
use protox::file::{File as ProtoxFile, FileResolver, GoogleFileResolver};
use protox::Compiler;
use rustls::pki_types::ServerName;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_protocol::GrpcCallType;
use simmock_template::{BilingualError, OutboundCaller, OutboundContext, OutboundPolicy};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::error;
use crate::http_client::{collect_headers, DEFAULT_MAX_RESPONSE_BYTES};

/// Default gRPC invocation timeout in milliseconds.
pub const DEFAULT_GRPC_TIMEOUT_MS: u64 = 30_000;

/// In-memory [`FileResolver`] that serves `.proto` sources from a map and falls back to
/// [`GoogleFileResolver`] for standard `google/protobuf/*` well-known types.
struct InMemoryProtoResolver {
    sources: BTreeMap<String, String>,
    google: GoogleFileResolver,
}

impl InMemoryProtoResolver {
    fn new(sources: &BTreeMap<String, String>) -> Self {
        let mut normalized = BTreeMap::new();
        for (k, v) in sources {
            normalized.insert(normalize_proto_name(k), v.clone());
        }
        Self {
            sources: normalized,
            google: GoogleFileResolver::new(),
        }
    }
}

impl FileResolver for InMemoryProtoResolver {
    fn resolve_path(&self, path: &Path) -> Option<String> {
        let raw = path.to_str()?;
        let normalized = normalize_proto_name(raw);
        if self.sources.contains_key(&normalized) {
            Some(normalized)
        } else {
            None
        }
    }

    fn open_file(&self, name: &str) -> Result<ProtoxFile, protox::Error> {
        let normalized = normalize_proto_name(name);
        if let Some(source) = self.sources.get(&normalized) {
            ProtoxFile::from_source(&normalized, source)
        } else {
            self.google.open_file(name)
        }
    }
}

fn normalize_proto_name(name: &str) -> String {
    let replaced = name.trim().replace('\\', "/");
    let mut trimmed = replaced.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_owned()
}

fn sanitize_ascii(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

/// Pure-Rust compiled Protobuf descriptor registry backed by `protox` and `prost-reflect`.
#[derive(Debug, Clone)]
pub struct DynamicProtoRegistry {
    pool: DescriptorPool,
}

impl DynamicProtoRegistry {
    /// Compiles `.proto` sources completely in memory without invoking external `protoc`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] (`"runner.proto_compile_failed"`) if compilation or descriptor
    /// decoding fails.
    pub fn from_proto_sources(
        entry_files: &[&str],
        sources: &BTreeMap<String, String>,
    ) -> Result<Self, BilingualError> {
        if entry_files.is_empty() {
            return Err(error::proto_compile_failed(
                "未提供入口 .proto 文件",
                "no entry .proto files provided",
            ));
        }

        let resolver = InMemoryProtoResolver::new(sources);
        let mut compiler = Compiler::with_file_resolver(resolver);
        compiler.include_imports(true);

        compiler.open_files(entry_files).map_err(|err| {
            let detail = err.to_string();
            error::proto_compile_failed(
                format!("编译 .proto 源码失败: {detail}"),
                format!("failed to compile .proto sources: {}", sanitize_ascii(&detail)),
            )
        })?;

        let descriptor_set = compiler.file_descriptor_set();
        let bytes = descriptor_set.encode_to_vec();
        Self::from_descriptor_set_bytes(&bytes)
    }

    /// Decodes a pre-compiled `FileDescriptorSet` byte slice into a [`DynamicProtoRegistry`].
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] (`"runner.proto_compile_failed"`) if descriptor decoding fails.
    pub fn from_descriptor_set_bytes(bytes: &[u8]) -> Result<Self, BilingualError> {
        let pool = DescriptorPool::decode(bytes).map_err(|err| {
            let detail = err.to_string();
            error::proto_compile_failed(
                format!("解析 FileDescriptorSet 失败: {detail}"),
                format!(
                    "failed to decode FileDescriptorSet: {}",
                    sanitize_ascii(&detail)
                ),
            )
        })?;
        Ok(Self { pool })
    }

    /// Returns a reference to the underlying [`prost_reflect::DescriptorPool`].
    #[must_use]
    pub const fn pool(&self) -> &DescriptorPool {
        &self.pool
    }

    /// Resolves a gRPC [`MethodDescriptor`] from `"/pkg.Svc/Method"`, `"pkg.Svc/Method"`,
    /// or `("pkg.Svc", Some("Method"))`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the service or method cannot be found.
    pub fn resolve_method(
        &self,
        service_or_path: &str,
        method_name: Option<&str>,
    ) -> Result<MethodDescriptor, BilingualError> {
        let trimmed_first = service_or_path.trim().trim_start_matches('/');
        let (service, method) = match method_name.map(str::trim).filter(|m| !m.is_empty()) {
            Some(m) => {
                if trimmed_first.contains('/') {
                    return Err(error::protocol_error(
                        format!(
                            "无效的 gRPC 服务名称 `{service_or_path}`（与独立方法名 `{m}` 冲突）"
                        ),
                        format!(
                            "invalid gRPC service `{}` combined with method `{}`",
                            sanitize_ascii(service_or_path),
                            sanitize_ascii(m)
                        ),
                    ));
                }
                (trimmed_first, m.trim_start_matches('/'))
            }
            None => trimmed_first
                .split_once('/')
                .filter(|(svc, m)| !svc.is_empty() && !m.is_empty())
                .ok_or_else(|| {
                    error::protocol_error(
                        format!("无效的 gRPC 方法路径 `{service_or_path}`"),
                        format!(
                            "invalid gRPC method path `{}`",
                            sanitize_ascii(service_or_path)
                        ),
                    )
                })?,
        };

        let svc_desc = self.pool.get_service_by_name(service).ok_or_else(|| {
            error::protocol_error(
                format!("未找到 gRPC 服务 `{service}`"),
                format!("unknown gRPC service `{}`", sanitize_ascii(service)),
            )
        })?;

        let found = svc_desc.methods().find(|m| m.name() == method);
        found.ok_or_else(|| {
            error::protocol_error(
                format!("服务 `{service}` 中未找到方法 `{method}`"),
                format!(
                    "unknown gRPC method `{}` on service `{}`",
                    sanitize_ascii(method),
                    sanitize_ascii(service)
                ),
            )
        })
    }

    /// Encodes a JSON value into Protobuf wire bytes according to `msg_desc`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] (`"runner.grpc_encode_failed"`) if JSON conversion fails.
    pub fn encode_json_to_protobuf(
        &self,
        msg_desc: &MessageDescriptor,
        json: &serde_json::Value,
    ) -> Result<Vec<u8>, BilingualError> {
        let options = DeserializeOptions::new();
        let dynamic_msg =
            DynamicMessage::deserialize_with_options(msg_desc.clone(), json, &options).map_err(
                |err| {
                    let detail = err.to_string();
                    error::grpc_encode_failed(
                        format!("JSON 转 Protobuf 消息 `{}` 失败: {detail}", msg_desc.full_name()),
                        format!(
                            "failed to encode JSON into `{}`: {}",
                            sanitize_ascii(msg_desc.full_name()),
                            sanitize_ascii(&detail)
                        ),
                    )
                },
            )?;
        Ok(dynamic_msg.encode_to_vec())
    }

    /// Decodes Protobuf wire bytes into a JSON value according to `msg_desc`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] (`"runner.grpc_decode_failed"`) if Protobuf decoding fails.
    pub fn decode_protobuf_to_json(
        &self,
        msg_desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<serde_json::Value, BilingualError> {
        let dynamic_msg = DynamicMessage::decode(msg_desc.clone(), bytes).map_err(|err| {
            let detail = err.to_string();
            error::grpc_decode_failed(
                format!("解码 Protobuf 消息 `{}` 失败: {detail}", msg_desc.full_name()),
                format!(
                    "failed to decode Protobuf `{}`: {}",
                    sanitize_ascii(msg_desc.full_name()),
                    sanitize_ascii(&detail)
                ),
            )
        })?;

        let options = SerializeOptions::new().stringify_64_bit_integers(false);
        dynamic_msg
            .serialize_with_options(serde_json::value::Serializer, &options)
            .map_err(|err| {
                let detail = err.to_string();
                error::grpc_decode_failed(
                    format!("Protobuf 消息 `{}` 序列化为 JSON 失败: {detail}", msg_desc.full_name()),
                    format!(
                        "failed to serialize Protobuf `{}` to JSON: {}",
                        sanitize_ascii(msg_desc.full_name()),
                        sanitize_ascii(&detail)
                    ),
                )
            })
    }
}

/// Encodes a single Protobuf payload into a 5-byte length-prefixed gRPC wire frame.
///
/// # Panics
///
/// Panics if `payload.len()` exceeds `u32::MAX`.
#[must_use]
pub fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("gRPC frame payload exceeds u32::MAX");
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Decodes zero or more 5-byte length-prefixed gRPC wire frames, rejecting compressed or
/// truncated frames.
///
/// # Errors
///
/// Returns [`BilingualError`] (`"runner.grpc_decode_failed"`) on compressed or malformed frames.
pub fn decode_grpc_frames(bytes: &[u8]) -> Result<Vec<Vec<u8>>, BilingualError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < 5 {
            return Err(error::grpc_decode_failed(
                format!("gRPC 帧头不完整：仅剩 {remaining} 字节（需要 5 字节）"),
                format!("truncated gRPC frame header: only {remaining} bytes remaining (expected 5)"),
            ));
        }

        let compressed_flag = bytes[offset];
        if compressed_flag != 0 {
            return Err(error::grpc_decode_failed(
                format!("不支持压缩 gRPC 帧（标志位为 {compressed_flag}）"),
                format!("compressed gRPC frames are not supported (flag={compressed_flag})"),
            ));
        }

        let len = u32::from_be_bytes([
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
        ]) as usize;
        offset += 5;

        let body_remaining = bytes.len() - offset;
        if body_remaining < len {
            return Err(error::grpc_decode_failed(
                format!("gRPC 帧载荷不完整：声明 {len} 字节，实际仅剩 {body_remaining} 字节"),
                format!(
                    "truncated gRPC frame payload: expected {len} bytes, got {body_remaining} remaining"
                ),
            ));
        }

        frames.push(bytes[offset..offset + len].to_vec());
        offset += len;
    }

    Ok(frames)
}

/// Maps a standard gRPC status code (`0..=16`) to its canonical status name.
#[must_use]
pub const fn grpc_status_name(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN",
    }
}

/// Parses a numeric or case-insensitive canonical gRPC status name to its `u32` code.
#[must_use]
pub fn grpc_status_code(name: &str) -> u32 {
    let trimmed = name.trim();
    if let Ok(code) = trimmed.parse::<u32>() {
        return code;
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "OK" => 0,
        "CANCELLED" => 1,
        "UNKNOWN" => 2,
        "INVALID_ARGUMENT" => 3,
        "DEADLINE_EXCEEDED" => 4,
        "NOT_FOUND" => 5,
        "ALREADY_EXISTS" => 6,
        "PERMISSION_DENIED" => 7,
        "RESOURCE_EXHAUSTED" => 8,
        "FAILED_PRECONDITION" => 9,
        "ABORTED" => 10,
        "OUT_OF_RANGE" => 11,
        "UNIMPLEMENTED" => 12,
        "INTERNAL" => 13,
        "UNAVAILABLE" => 14,
        "DATA_LOSS" => 15,
        "UNAUTHENTICATED" => 16,
        _ => 2,
    }
}

/// Outbound gRPC invocation specification executed by [`GrpcClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrpcClientRequest {
    /// Target gRPC server endpoint (`http://host:port` or `https://host:port`).
    pub endpoint: String,
    /// Fully-qualified gRPC service name (for example `"demo.Greeter"`).
    pub service: String,
    /// RPC method name within `service` (for example `"SayHello"`).
    pub method_name: String,
    /// gRPC streaming mode (`Unary`, `ServerStreaming`, `ClientStreaming`, `BidiStreaming`).
    pub call_type: GrpcCallType,
    /// Custom request metadata headers.
    pub metadata: BTreeMap<String, String>,
    /// JSON request message payloads (1 item or `{}` for unary/server-streaming; 0..N for client/bidi).
    pub request_messages: Vec<serde_json::Value>,
    /// Optional end-to-end invocation timeout in milliseconds (default `30_000`).
    pub timeout_ms: Option<u64>,
}

impl Default for GrpcClientRequest {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            service: String::new(),
            method_name: String::new(),
            call_type: GrpcCallType::Unary,
            metadata: BTreeMap::new(),
            request_messages: Vec::new(),
            timeout_ms: None,
        }
    }
}

/// Response returned from a [`GrpcClient`] invocation.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrpcClientResponse {
    /// HTTP/2 response status code.
    pub http_status: u16,
    /// Numeric `grpc-status` extracted from trailers or headers.
    pub grpc_status: u32,
    /// Canonical gRPC status name (for example `"OK"`, `"INVALID_ARGUMENT"`).
    pub grpc_status_name: String,
    /// Percent-decoded `grpc-message` trailer/header if present.
    pub grpc_message: Option<String>,
    /// Lowercased HTTP/2 response headers.
    pub response_headers: BTreeMap<String, String>,
    /// Lowercased HTTP/2 response trailers.
    pub response_trailers: BTreeMap<String, String>,
    /// Decoded JSON response messages from all gRPC frames.
    pub response_messages: Vec<serde_json::Value>,
    /// Total elapsed wall-clock invocation duration in milliseconds.
    pub total_ms: f64,
}

/// Builds or returns the cached `rustls::ClientConfig` for `https://` gRPC connections,
/// explicitly using the `ring` crypto provider, `webpki-roots`, and `h2` ALPN.
#[must_use]
#[allow(deprecated)] // Project explicitly standardizes on the pure-Rust `ring` crypto provider.
pub fn default_grpc_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static DEFAULT_GRPC_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(DEFAULT_GRPC_TLS_CONFIG.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }))
}

/// Policy-guarded HTTP/2 gRPC client supporting all 4 gRPC call modes.
#[derive(Clone)]
pub struct GrpcClient {
    policy: Arc<dyn OutboundPolicy>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for GrpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .finish_non_exhaustive()
    }
}

impl GrpcClient {
    /// Creates a new [`GrpcClient`] bound to `policy` and `caller`.
    #[must_use]
    pub fn new(policy: Arc<dyn OutboundPolicy>, caller: OutboundCaller) -> Self {
        Self {
            policy,
            caller,
            local_mock_port: None,
            tls_config: default_grpc_rustls_client_config(),
        }
    }

    /// Configures the local mock listening port forwarded to [`OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Overrides the `rustls` client configuration used for `https://` gRPC endpoints.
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

    /// Invokes a gRPC method using `registry` and `req`.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the endpoint is invalid, blocked by [`OutboundPolicy`],
    /// method resolution or payload encoding/decoding fails, or HTTP/2 transport fails/times out.
    pub async fn invoke(
        &self,
        registry: &DynamicProtoRegistry,
        req: GrpcClientRequest,
    ) -> Result<GrpcClientResponse, BilingualError> {
        let start_instant = Instant::now();
        let mut target_url = parse_grpc_endpoint_url(&req.endpoint)?;

        let service = req.service.trim().trim_start_matches('/');
        let method_name = req.method_name.trim().trim_start_matches('/');
        if service.is_empty() || method_name.is_empty() {
            return Err(error::protocol_error(
                "gRPC 服务名与方法名不能为空",
                "gRPC service and method_name must be non-empty",
            ));
        }

        let rpc_path = format!("/{service}/{method_name}");
        target_url.set_path(&rpc_path);
        target_url.set_query(None);
        target_url.set_fragment(None);

        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_GRPC_TIMEOUT_MS);
        let ctx = OutboundContext {
            caller: Some(self.caller),
            local_mock_port: self.local_mock_port,
            hop_count: 0,
        };
        let fut = async {
            let checked_addrs = self
                .policy
                .resolve_and_check_url(&target_url, &ctx)
                .await
                .map_err(|blocked| blocked.error)?;

            let method_desc = registry.resolve_method(service, Some(method_name))?;
            let input_desc = method_desc.input();
            let output_desc = method_desc.output();

            let encoded_body = encode_request_frames(
                registry,
                &input_desc,
                req.call_type,
                &req.request_messages,
            )?;
            let hyper_req = build_grpc_http2_request(&target_url, &req.metadata, encoded_body)?;

            let host_str = target_url.host_str().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少主机名", "target URL is missing a host")
            })?;
            let port = target_url.port_or_known_default().ok_or_else(|| {
                error::invalid_url("目标 URL 缺少有效端口", "target URL is missing a valid port")
            })?;

            let addrs = match checked_addrs {
                Some(addrs) => addrs,
                None => resolve_socket_addrs(&target_url, host_str, port).await?,
            };
            let tcp_stream = TcpStream::connect(&addrs[..]).await.map_err(|e| {
                error::connect_failed(
                    format!("TCP 连接 `{host_str}:{port}` 失败: {e}"),
                    format!("TCP connect to `{host_str}:{port}` failed: {e}"),
                )
            })?;

            let response = if target_url.scheme() == "https" {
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
                send_grpc_over_http2(tls_stream, hyper_req).await?
            } else {
                send_grpc_over_http2(tcp_stream, hyper_req).await?
            };

            let http_status = response.status().as_u16();
            let response_headers = collect_headers(response.headers());
            let (body_bytes, response_trailers) =
                collect_grpc_body_and_trailers(response.into_body(), DEFAULT_MAX_RESPONSE_BYTES)
                    .await?;

            let is_grpc_content_type = response_headers
                .get("content-type")
                .is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("application/grpc"));
            let non_grpc_http_error = http_status != 200 && !is_grpc_content_type;

            let response_messages = if non_grpc_http_error {
                Vec::new()
            } else {
                let raw_frames = decode_grpc_frames(&body_bytes)?;
                let mut msgs = Vec::with_capacity(raw_frames.len());
                for frame in raw_frames {
                    msgs.push(registry.decode_protobuf_to_json(&output_desc, &frame)?);
                }
                msgs
            };

            let raw_grpc_status = response_trailers
                .get("grpc-status")
                .or_else(|| response_headers.get("grpc-status"));
            let grpc_status = match raw_grpc_status {
                Some(raw) => raw.trim().parse::<u32>().map_err(|e| {
                    error::grpc_decode_failed(
                        format!("无效的 grpc-status 响应值 `{raw}`: {e}"),
                        format!("invalid grpc-status value `{}`: {e}", sanitize_ascii(raw)),
                    )
                })?,
                None => default_grpc_status_from_http(http_status),
            };

            const NON_GRPC_BODY_PREVIEW_MAX_CHARS: usize = 512;
            let mut grpc_message = response_trailers
                .get("grpc-message")
                .or_else(|| response_headers.get("grpc-message"))
                .map(|raw| percent_decode_str(raw).decode_utf8_lossy().into_owned());
            if grpc_message.is_none() && non_grpc_http_error && !body_bytes.is_empty() {
                let bounded =
                    &body_bytes[..body_bytes.len().min(NON_GRPC_BODY_PREVIEW_MAX_CHARS * 4)];
                let text = String::from_utf8_lossy(bounded);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let preview: String = trimmed
                        .chars()
                        .take(NON_GRPC_BODY_PREVIEW_MAX_CHARS)
                        .collect();
                    grpc_message = Some(preview);
                }
            }

            Ok(GrpcClientResponse {
                http_status,
                grpc_status,
                grpc_status_name: grpc_status_name(grpc_status).to_owned(),
                grpc_message,
                response_headers,
                response_trailers,
                response_messages,
                total_ms: start_instant.elapsed().as_secs_f64() * 1000.0,
            })
        };

        match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
            Ok(res) => res,
            Err(_) => Err(error::timeout(
                format!("gRPC 调用在 {timeout_ms} ms 后超时"),
                format!("gRPC invocation exceeded {timeout_ms} ms"),
            )),
        }
    }
}

fn parse_grpc_endpoint_url(raw: &str) -> Result<Url, BilingualError> {
    let parsed = Url::parse(raw).map_err(|e| {
        error::invalid_url(
            format!("无法解析 gRPC 端点 URL `{raw}`: {e}"),
            format!("failed to parse gRPC endpoint URL `{}`: {e}", sanitize_ascii(raw)),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(error::invalid_url(
            format!("gRPC 端点仅支持 http 或 https 协议，收到 `{}`", parsed.scheme()),
            format!(
                "gRPC endpoint only supports http or https schemes, got `{}`",
                sanitize_ascii(parsed.scheme())
            ),
        ));
    }
    Ok(parsed)
}

fn encode_request_frames(
    registry: &DynamicProtoRegistry,
    input_desc: &MessageDescriptor,
    call_type: GrpcCallType,
    messages: &[serde_json::Value],
) -> Result<Vec<u8>, BilingualError> {
    let items: Vec<serde_json::Value> = match call_type {
        GrpcCallType::Unary | GrpcCallType::ServerStreaming => {
            if messages.is_empty() {
                vec![serde_json::json!({})]
            } else if messages.len() == 1 {
                vec![messages[0].clone()]
            } else {
                return Err(error::grpc_encode_failed(
                    format!(
                        "{call_type:?} 模式仅支持 1 条请求消息，收到 {} 条",
                        messages.len()
                    ),
                    format!(
                        "{call_type:?} call only accepts 1 request message, got {}",
                        messages.len()
                    ),
                ));
            }
        }
        GrpcCallType::ClientStreaming | GrpcCallType::BidiStreaming => messages.to_vec(),
    };

    let mut framed_all = Vec::new();
    for item in &items {
        let proto_bytes = registry.encode_json_to_protobuf(input_desc, item)?;
        framed_all.extend_from_slice(&encode_grpc_frame(&proto_bytes));
    }
    Ok(framed_all)
}

fn build_grpc_http2_request(
    target_url: &Url,
    metadata: &BTreeMap<String, String>,
    encoded_body: Vec<u8>,
) -> Result<Request<Full<Bytes>>, BilingualError> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(target_url.as_str());

    for (name, value) in metadata {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-type" | "te" | "host" | "connection" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        let header_name = HeaderName::from_bytes(lower.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的 gRPC 元数据头名称 `{name}`: {e}"),
                format!(
                    "invalid gRPC metadata header name `{}`: {e}",
                    sanitize_ascii(name)
                ),
            )
        })?;
        let header_val = HeaderValue::from_bytes(value.as_bytes()).map_err(|e| {
            error::protocol_error(
                format!("无效的 gRPC 元数据头值 `{name}`: {e}"),
                format!(
                    "invalid gRPC metadata header value for `{}`: {e}",
                    sanitize_ascii(name)
                ),
            )
        })?;
        builder = builder.header(header_name, header_val);
    }

    builder = builder
        .header(http::header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
        .header(http::header::TE, HeaderValue::from_static("trailers"));

    builder.body(Full::new(Bytes::from(encoded_body))).map_err(|e| {
        error::protocol_error(
            format!("构造 gRPC HTTP/2 请求失败: {e}"),
            format!("failed to construct gRPC HTTP/2 request: {e}"),
        )
    })
}

pub(crate) async fn send_grpc_over_http2<IO>(
    stream: IO,
    req: Request<Full<Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, BilingualError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(io)
        .await
        .map_err(|e| {
            error::connect_failed(
                format!("HTTP/2 gRPC 握手失败: {e}"),
                format!("HTTP/2 gRPC handshake failed: {e}"),
            )
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    sender.send_request(req).await.map_err(|e| {
        error::protocol_error(
            format!("HTTP/2 gRPC 请求发送失败: {e}"),
            format!("HTTP/2 gRPC request failed: {e}"),
        )
    })
}

pub(crate) async fn collect_grpc_body_and_trailers(
    mut incoming: hyper::body::Incoming,
    max_response_bytes: usize,
) -> Result<(Vec<u8>, BTreeMap<String, String>), BilingualError> {
    let mut body = Vec::new();
    let mut trailers_map = BTreeMap::new();

    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|e| {
            error::protocol_error(
                format!("读取 gRPC 响应帧失败: {e}"),
                format!("failed to read gRPC response frame: {e}"),
            )
        })?;

        match frame.into_data() {
            Ok(data) => {
                let observed = body.len().saturating_add(data.len());
                if observed > max_response_bytes {
                    return Err(error::body_too_large(max_response_bytes, observed));
                }
                body.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    for (k, v) in collect_headers(&trailers) {
                        trailers_map
                            .entry(k)
                            .and_modify(|existing: &mut String| {
                                existing.push_str(", ");
                                existing.push_str(&v);
                            })
                            .or_insert(v);
                    }
                }
            }
        }
    }

    Ok((body, trailers_map))
}

pub(crate) const fn default_grpc_status_from_http(http_status: u16) -> u32 {
    match http_status {
        200 => 0,
        400 => 3,  // INVALID_ARGUMENT
        401 => 16, // UNAUTHENTICATED
        403 => 7,  // PERMISSION_DENIED
        404 => 12, // UNIMPLEMENTED
        429 | 502 | 503 | 504 => 14, // UNAVAILABLE
        _ => 2,    // UNKNOWN
    }
}

pub(crate) fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) async fn resolve_socket_addrs(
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
            format!("target URL `{}` is missing a host", sanitize_ascii(host_str)),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use futures_util::stream;
    use http::{HeaderMap, HeaderValue, StatusCode};
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use serde_json::json;
    use simmock_template::{DesktopLocalPolicy, DnsResolver, ServerStrictPolicy};
    use tokio::net::TcpListener;

    use super::*;

    struct StaticDnsResolver;

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec!["93.184.216.34".parse().expect("valid ip")])
        }
    }

    fn sample_proto_sources() -> BTreeMap<String, String> {
        let mut sources = BTreeMap::new();
        sources.insert(
            "common.proto".to_owned(),
            r#"
syntax = "proto3";
package demo;

message CommonMeta {
  string trace_id = 1;
  int64 seq = 2;
}
"#
            .to_owned(),
        );
        sources.insert(
            "greeter.proto".to_owned(),
            r#"
syntax = "proto3";
package demo;

import "common.proto";
import "google/protobuf/timestamp.proto";

message HelloRequest {
  string name = 1;
  CommonMeta meta = 2;
  google.protobuf.Timestamp sent_at = 3;
}

message HelloReply {
  string message = 1;
  int64 code = 2;
}

service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
  rpc ServerStreamHello (HelloRequest) returns (stream HelloReply);
  rpc ClientStreamHello (stream HelloRequest) returns (HelloReply);
  rpc BidiHello (stream HelloRequest) returns (stream HelloReply);
}
"#
            .to_owned(),
        );
        sources
    }

    #[test]
    fn compiles_multi_file_proto_sources_without_protoc_and_rejects_malformed_proto() {
        let sources = sample_proto_sources();
        let registry = DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sources)
            .expect("pure-Rust protox compilation succeeds");

        let by_slash = registry
            .resolve_method("/demo.Greeter/SayHello", None)
            .expect("resolve /pkg.Svc/Method");
        let by_no_leading = registry
            .resolve_method("demo.Greeter/ServerStreamHello", None)
            .expect("resolve pkg.Svc/Method");
        let by_pair = registry
            .resolve_method("demo.Greeter", Some("BidiHello"))
            .expect("resolve (pkg.Svc, Method)");

        assert_eq!(by_slash.name(), "SayHello");
        assert_eq!(by_no_leading.name(), "ServerStreamHello");
        assert_eq!(by_pair.name(), "BidiHello");

        let descriptor_bytes = registry.pool().encode_to_vec();
        let rehydrated = DynamicProtoRegistry::from_descriptor_set_bytes(&descriptor_bytes)
            .expect("descriptor set roundtrip succeeds");
        assert!(rehydrated
            .resolve_method("demo.Greeter", Some("ClientStreamHello"))
            .is_ok());

        let unknown_err = registry
            .resolve_method("demo.Greeter", Some("MissingMethod"))
            .expect_err("unknown method must fail");
        assert!(!unknown_err.zh.is_ascii());
        assert!(unknown_err.en.is_ascii());

        let mut bad_sources = BTreeMap::new();
        bad_sources.insert(
            "broken.proto".to_owned(),
            "syntax = \"proto3\"; message Broken { invalid_field = ; }".to_owned(),
        );
        let compile_err = DynamicProtoRegistry::from_proto_sources(&["broken.proto"], &bad_sources)
            .expect_err("malformed proto must fail");
        assert_eq!(compile_err.code, "runner.proto_compile_failed");
        assert!(!compile_err.zh.is_ascii());
        assert!(compile_err.en.is_ascii());
    }

    #[test]
    fn roundtrips_json_protobuf_and_grpc_frames_and_rejects_invalid_frames() {
        let sources = sample_proto_sources();
        let registry = DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sources)
            .expect("compile proto");
        let method = registry
            .resolve_method("/demo.Greeter/SayHello", None)
            .expect("resolve SayHello");

        let input_json = json!({
            "name": "Alice",
            "meta": {
                "traceId": "tr-001",
                "seq": 9007199254740993_i64
            },
            "sentAt": "2026-12-04T12:00:00Z"
        });

        let wire = registry
            .encode_json_to_protobuf(&method.input(), &input_json)
            .expect("encode json to protobuf");
        let framed = encode_grpc_frame(&wire);
        assert_eq!(framed[0], 0);
        assert_eq!(
            u32::from_be_bytes([framed[1], framed[2], framed[3], framed[4]]) as usize,
            wire.len()
        );

        let frames = decode_grpc_frames(&framed).expect("decode grpc frame");
        assert_eq!(frames.len(), 1);
        let decoded = registry
            .decode_protobuf_to_json(&method.input(), &frames[0])
            .expect("decode protobuf to json");
        assert_eq!(decoded["name"], json!("Alice"));
        assert_eq!(decoded["meta"]["traceId"], json!("tr-001"));
        assert_eq!(decoded["meta"]["seq"], json!(9007199254740993_i64));
        assert_eq!(decoded["sentAt"], json!("2026-12-04T12:00:00Z"));

        // Reject compressed flag != 0
        let compressed_err =
            decode_grpc_frames(&[1, 0, 0, 0, 2, b'h', b'i']).expect_err("compressed rejected");
        assert_eq!(compressed_err.code, "runner.grpc_decode_failed");
        assert!(!compressed_err.zh.is_ascii());
        assert!(compressed_err.en.is_ascii());

        // Reject truncated header
        let trunc_hdr = decode_grpc_frames(&[0, 0, 1]).expect_err("truncated header rejected");
        assert_eq!(trunc_hdr.code, "runner.grpc_decode_failed");

        // Reject truncated payload
        let trunc_body =
            decode_grpc_frames(&[0, 0, 0, 0, 5, 1, 2]).expect_err("truncated payload rejected");
        assert_eq!(trunc_body.code, "runner.grpc_decode_failed");

        // Status helpers
        assert_eq!(grpc_status_name(0), "OK");
        assert_eq!(grpc_status_name(3), "INVALID_ARGUMENT");
        assert_eq!(grpc_status_name(16), "UNAUTHENTICATED");
        assert_eq!(grpc_status_name(999), "UNKNOWN");
        assert_eq!(grpc_status_code("0"), 0);
        assert_eq!(grpc_status_code("invalid_argument"), 3);
        assert_eq!(grpc_status_code("UNAUTHENTICATED"), 16);
        assert_eq!(grpc_status_code("nonexistent"), 2);
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_loopback_before_dialing() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_bg = Arc::clone(&accept_count);
        tokio::spawn(async move {
            while let Ok((_socket, _)) = listener.accept().await {
                accept_count_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let registry =
            DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sample_proto_sources())
                .expect("compile proto");
        let client = GrpcClient::new(
            Arc::new(ServerStrictPolicy::with_resolver(Arc::new(StaticDnsResolver))),
            OutboundCaller::RunnerStep,
        );

        let err = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: format!("http://{addr}"),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    metadata: BTreeMap::new(),
                    request_messages: vec![json!({"name": "Bob"})],
                    timeout_ms: Some(2_000),
                },
            )
            .await
            .expect_err("server strict policy must block loopback before dialing");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert_eq!(accept_count.load(Ordering::SeqCst), 0);
    }

    async fn spawn_h2c_grpc_test_server(registry: DynamicProtoRegistry) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let registry = Arc::new(registry);

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    let io = TokioIo::new(socket);
                    let service = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let registry = Arc::clone(&registry);
                        async move {
                            let path = req.uri().path().to_owned();
                            let trace_id = req
                                .headers()
                                .get("x-trace-id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none")
                                .to_owned();
                            let force_error = req
                                .headers()
                                .get("x-force-error")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let content_type = req
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            assert_eq!(content_type, "application/grpc");

                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .expect("collect request body")
                                .to_bytes();

                            if force_error.as_deref() == Some("trailers-only") {
                                let mut resp = http::Response::new(StreamBody::new(stream::iter(
                                    Vec::<Result<Frame<Bytes>, Infallible>>::new(),
                                )));
                                *resp.status_mut() = StatusCode::OK;
                                resp.headers_mut().insert(
                                    "content-type",
                                    HeaderValue::from_static("application/grpc"),
                                );
                                resp.headers_mut()
                                    .insert("grpc-status", HeaderValue::from_static("16"));
                                resp.headers_mut().insert(
                                    "grpc-message",
                                    HeaderValue::from_static("missing%20token"),
                                );
                                return Ok::<_, Infallible>(resp);
                            }

                            let frames = decode_grpc_frames(&body_bytes).expect("decode req frames");
                            let method = registry
                                .resolve_method(&path, None)
                                .expect("resolve server method");

                            let mut decoded_reqs = Vec::new();
                            for frame in frames {
                                decoded_reqs.push(
                                    registry
                                        .decode_protobuf_to_json(&method.input(), &frame)
                                        .expect("decode req message"),
                                );
                            }

                            let mut out_frames: Vec<Result<Frame<Bytes>, Infallible>> = Vec::new();
                            let mut trailers = HeaderMap::new();

                            if force_error.as_deref() == Some("trailer") {
                                trailers.insert("grpc-status", HeaderValue::from_static("3"));
                                trailers.insert(
                                    "grpc-message",
                                    HeaderValue::from_static("invalid%20user%20name%21"),
                                );
                            } else {
                                let reply_jsons = match method.name() {
                                    "SayHello" => {
                                        let name = decoded_reqs
                                            .first()
                                            .and_then(|v| v.get("name"))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("anon");
                                        vec![json!({
                                            "message": format!("hello {name} ({trace_id})"),
                                            "code": 200
                                        })]
                                    }
                                    "ServerStreamHello" => {
                                        let name = decoded_reqs
                                            .first()
                                            .and_then(|v| v.get("name"))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("anon");
                                        (1..=3)
                                            .map(|i| {
                                                json!({
                                                    "message": format!("chunk-{i}:{name}"),
                                                    "code": i
                                                })
                                            })
                                            .collect()
                                    }
                                    "ClientStreamHello" => {
                                        let joined = decoded_reqs
                                            .iter()
                                            .filter_map(|v| v.get("name").and_then(|n| n.as_str()))
                                            .collect::<Vec<_>>()
                                            .join(",");
                                        vec![json!({
                                            "message": format!("collected:[{joined}]"),
                                            "code": decoded_reqs.len() as i64
                                        })]
                                    }
                                    "BidiHello" => decoded_reqs
                                        .iter()
                                        .enumerate()
                                        .map(|(idx, item)| {
                                            let name = item
                                                .get("name")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("anon");
                                            json!({
                                                "message": format!("echo-{idx}:{name}"),
                                                "code": (idx + 1) as i64
                                            })
                                        })
                                        .collect(),
                                    other => panic!("unexpected method {other}"),
                                };

                                for reply in reply_jsons {
                                    let pb = registry
                                        .encode_json_to_protobuf(&method.output(), &reply)
                                        .expect("encode reply");
                                    let framed = encode_grpc_frame(&pb);
                                    out_frames.push(Ok(Frame::data(Bytes::from(framed))));
                                }
                                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                                trailers.insert("grpc-message", HeaderValue::from_static("ok"));
                            }

                            out_frames.push(Ok(Frame::trailers(trailers)));
                            let mut resp = http::Response::new(StreamBody::new(stream::iter(out_frames)));
                            *resp.status_mut() = StatusCode::OK;
                            resp.headers_mut().insert(
                                "content-type",
                                HeaderValue::from_static("application/grpc"),
                            );
                            resp.headers_mut()
                                .insert("x-server-trace", HeaderValue::from_str(&trace_id).expect("header"));
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        addr
    }

    #[tokio::test]
    async fn invokes_all_four_grpc_call_modes_over_h2c_with_metadata_and_trailers() {
        let registry =
            DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sample_proto_sources())
                .expect("compile proto");
        let addr = spawn_h2c_grpc_test_server(registry.clone()).await;
        let endpoint = format!("http://{addr}");

        let client = GrpcClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let mut metadata = BTreeMap::new();
        metadata.insert("X-Trace-Id".to_owned(), "trace-grpc-42".to_owned());

        // 1. Unary
        let unary = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    metadata: metadata.clone(),
                    request_messages: vec![json!({"name": "Alice"})],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("unary call succeeds");
        assert_eq!(unary.http_status, 200);
        assert_eq!(unary.grpc_status, 0);
        assert_eq!(unary.grpc_status_name, "OK");
        assert_eq!(unary.grpc_message.as_deref(), Some("ok"));
        assert_eq!(
            unary.response_headers.get("x-server-trace").map(String::as_str),
            Some("trace-grpc-42")
        );
        assert_eq!(
            unary.response_messages,
            vec![json!({"message": "hello Alice (trace-grpc-42)", "code": 200})]
        );

        // 1b. Unary with empty request_messages defaults to `{}`
        let unary_default = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    metadata: BTreeMap::new(),
                    request_messages: Vec::new(),
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("unary empty request defaults to {}");
        assert_eq!(unary_default.grpc_status, 0);
        assert_eq!(
            unary_default.response_messages,
            vec![json!({"message": "hello anon (none)", "code": 200})]
        );

        // 2. ServerStreaming
        let server_stream = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "ServerStreamHello".to_owned(),
                    call_type: GrpcCallType::ServerStreaming,
                    metadata: metadata.clone(),
                    request_messages: vec![json!({"name": "Bob"})],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("server streaming call succeeds");
        assert_eq!(server_stream.grpc_status, 0);
        assert_eq!(
            server_stream.response_messages,
            vec![
                json!({"message": "chunk-1:Bob", "code": 1}),
                json!({"message": "chunk-2:Bob", "code": 2}),
                json!({"message": "chunk-3:Bob", "code": 3}),
            ]
        );

        // 3. ClientStreaming
        let client_stream = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "ClientStreamHello".to_owned(),
                    call_type: GrpcCallType::ClientStreaming,
                    metadata: metadata.clone(),
                    request_messages: vec![
                        json!({"name": "u1"}),
                        json!({"name": "u2"}),
                        json!({"name": "u3"}),
                    ],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("client streaming call succeeds");
        assert_eq!(client_stream.grpc_status, 0);
        assert_eq!(
            client_stream.response_messages,
            vec![json!({"message": "collected:[u1,u2,u3]", "code": 3})]
        );

        // 4. BidiStreaming
        let bidi_stream = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "BidiHello".to_owned(),
                    call_type: GrpcCallType::BidiStreaming,
                    metadata: metadata.clone(),
                    request_messages: vec![json!({"name": "x"}), json!({"name": "y"})],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("bidi streaming call succeeds");
        assert_eq!(bidi_stream.grpc_status, 0);
        assert_eq!(
            bidi_stream.response_messages,
            vec![
                json!({"message": "echo-0:x", "code": 1}),
                json!({"message": "echo-1:y", "code": 2}),
            ]
        );

        // 5. Non-zero grpc-status + percent-encoded grpc-message in trailers
        let mut trailer_err_meta = metadata.clone();
        trailer_err_meta.insert("x-force-error".to_owned(), "trailer".to_owned());
        let trailer_err = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: endpoint.clone(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    metadata: trailer_err_meta,
                    request_messages: vec![json!({"name": "Bad"})],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("grpc error trailer still yields GrpcClientResponse");
        assert_eq!(trailer_err.grpc_status, 3);
        assert_eq!(trailer_err.grpc_status_name, "INVALID_ARGUMENT");
        assert_eq!(
            trailer_err.grpc_message.as_deref(),
            Some("invalid user name!")
        );
        assert!(trailer_err.response_messages.is_empty());

        // 6. Trailers-Only response (grpc-status/grpc-message in response headers)
        let mut trailers_only_meta = metadata;
        trailers_only_meta.insert("x-force-error".to_owned(), "trailers-only".to_owned());
        let trailers_only = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint,
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    metadata: trailers_only_meta,
                    request_messages: vec![json!({"name": "NoAuth"})],
                    timeout_ms: Some(5_000),
                },
            )
            .await
            .expect("trailers-only response succeeds");
        assert_eq!(trailers_only.grpc_status, 16);
        assert_eq!(trailers_only.grpc_status_name, "UNAUTHENTICATED");
        assert_eq!(trailers_only.grpc_message.as_deref(), Some("missing token"));
    }

    #[tokio::test]
    async fn validates_unary_cardinality_endpoint_url_and_timeout() {
        let registry =
            DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sample_proto_sources())
                .expect("compile proto");
        let client = GrpcClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );

        let bad_url = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: "ftp://127.0.0.1:50051".to_owned(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect_err("non-http scheme must fail");
        assert_eq!(bad_url.code, "runner.invalid_url");

        let too_many = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: "http://127.0.0.1:50051".to_owned(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "a"}), json!({"name": "b"})],
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect_err("unary with 2 request messages must fail");
        assert_eq!(too_many.code, "runner.grpc_encode_failed");

        // Stalled server timeout
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let stalled_addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        let timed_out = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: format!("http://{stalled_addr}"),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "slow"})],
                    timeout_ms: Some(40),
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect_err("stalled gRPC server must time out");
        assert_eq!(timed_out.code, "runner.timeout");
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
    async fn slow_outbound_policy_check_respects_grpc_timeout() {
        let registry =
            DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sample_proto_sources())
                .expect("compile proto");
        let client = GrpcClient::new(
            Arc::new(SlowOutboundPolicy(Duration::from_millis(500))),
            OutboundCaller::RunnerStep,
        );

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            client.invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: "http://127.0.0.1:9".to_owned(),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "slow-policy"})],
                    timeout_ms: Some(50),
                    ..GrpcClientRequest::default()
                },
            ),
        )
        .await
        .expect("grpc policy timeout must complete promptly")
        .expect_err("slow outbound policy check must return runner.timeout");
        assert_eq!(err.code, "runner.timeout");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());
    }

    #[tokio::test]
    async fn non_200_non_grpc_http_response_maps_grpc_status_and_body_preview() {
        let registry =
            DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &sample_proto_sources())
                .expect("compile proto");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let io = TokioIo::new(socket);
                let service = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    assert_eq!(req.uri().path(), "/demo.Greeter/SayHello");
                    assert!(req.uri().query().is_none());
                    let _ = req.into_body().collect().await;
                    let mut resp = http::Response::new(Full::new(Bytes::from_static(
                        b"<html>Bad Gateway</html>",
                    )));
                    *resp.status_mut() = StatusCode::BAD_GATEWAY;
                    resp.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    Ok::<_, Infallible>(resp)
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            }
        });

        let client = GrpcClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            OutboundCaller::RunnerStep,
        );
        let resp = client
            .invoke(
                &registry,
                GrpcClientRequest {
                    endpoint: format!("http://{addr}/ignored?foo=bar#frag"),
                    service: "demo.Greeter".to_owned(),
                    method_name: "SayHello".to_owned(),
                    call_type: GrpcCallType::Unary,
                    request_messages: vec![json!({"name": "proxy-502"})],
                    timeout_ms: Some(2_000),
                    ..GrpcClientRequest::default()
                },
            )
            .await
            .expect("non-200 non-gRPC HTTP proxy response should map cleanly");

        assert_eq!(resp.http_status, 502);
        assert_eq!(resp.grpc_status, 14);
        assert_eq!(resp.grpc_status_name, "UNAVAILABLE");
        assert!(resp.response_messages.is_empty());
        assert_eq!(
            resp.grpc_message.as_deref(),
            Some("<html>Bad Gateway</html>")
        );
    }
}
