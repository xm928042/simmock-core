//! Strongly-typed project and load-report contract models for SimMock.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_matcher::{MatchMode, MatchOperator, MatchType};
use simmock_template::BilingualError;

/// System-reserved project codes that conflict with platform API or gateway namespaces.
pub const RESERVED_PROJECT_CODES: &[&str] = &[
    "api",
    "mock",
    "health",
    "admin",
    "auth",
    "assets",
    "static",
    "login",
    "desktop-auth",
    "personal",
    "settings",
    "system",
    "users",
    "projects",
    "audit-logs",
    "sync",
    "ws",
    "sse",
    "grpc",
    "graphql",
    "metrics",
];

/// Canonical format identifier for [`SimMockProjectEnvelope`].
pub const PROJECT_FORMAT: &str = "simmock-project";

/// Canonical format identifier for [`LoadReportEnvelope`].
pub const LOAD_REPORT_FORMAT: &str = "simmock-load-report";

/// Root portable project contract envelope shared across Core, Desktop, and Server.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SimMockProjectEnvelope {
    /// Contract format marker (must equal `"simmock-project"`).
    pub format: String,
    /// ISO-8601 UTC export timestamp.
    pub exported_at: String,
    /// Project-level metadata and proxy settings.
    pub project: ProjectMeta,
    /// Logical directory paths organizing API endpoints.
    #[serde(default)]
    pub directories: Vec<String>,
    /// Dual-track environment definitions (`local` and `server`).
    #[serde(default)]
    pub environments: Vec<EnvironmentSpec>,
    /// Multi-protocol API definitions and their dynamic mock stubs.
    #[serde(default)]
    pub apis: Vec<ApiSpec>,
    /// Shared data bank datasources, variables, and operations.
    #[serde(default)]
    pub bank: BankSpec,
    /// Three-phase (`setup` / `main` / `teardown`) test and load scenarios.
    #[serde(default)]
    pub scenarios: Vec<ScenarioSpec>,
    /// High-QPS load test plans referencing scenarios and SLA rules.
    #[serde(default)]
    pub load_plans: Vec<LoadPlanSpec>,
    /// Content-addressed external asset metadata (`.proto`, CSV datasets, attachments).
    #[serde(default)]
    pub assets_manifest: Vec<AssetManifestEntry>,
}

/// Project-level metadata and default mock runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProjectMeta {
    /// Stable slug code identifying the project.
    pub code: String,
    /// Human-readable project display name.
    pub name: String,
    /// Optional project description.
    #[serde(default)]
    pub description: String,
    /// Default faker locale code (for example `"zh_CN"`).
    pub faker_locale: String,
    /// Optional base URL path prefix for HTTP/SSE/WS endpoints.
    #[serde(default)]
    pub base_path: String,
    /// Default single-port listener for multi-protocol local mock serving.
    pub default_port: u16,
    /// Headers injected globally across mock responses.
    #[serde(default)]
    pub global_headers: BTreeMap<String, String>,
    /// Optional upstream passthrough proxy settings on stub miss.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxySpec>,
}

/// Upstream proxy passthrough configuration when local mock stubs do not match.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct UpstreamProxySpec {
    /// Whether passthrough proxying is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Slug of the target environment supplying the upstream base URL.
    #[serde(default)]
    pub target_env_slug: String,
    /// Whether proxied upstream responses are recorded as new stubs.
    #[serde(default)]
    pub record_on_miss: bool,
}

/// Explicit dual-track environment ownership scope.
///
/// Intentionally does not implement `Default` so callers and JSON payloads
/// must always declare `"local"` or `"server"` explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentScope {
    /// Local developer workspace environment (never auto-overwritten by Server).
    Local,
    /// Team Server-managed environment participating in bidirectional sync.
    Server,
}

/// Named environment configuration binding variables to a `local` or `server` track.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EnvironmentSpec {
    /// Stable slug identifier within the project.
    pub slug: String,
    /// Human-readable environment name.
    pub name: String,
    /// Required dual-track scope (`"local"` or `"server"`).
    pub scope: EnvironmentScope,
    /// Whether this environment is active by default.
    #[serde(default)]
    pub is_default: bool,
    /// Environment variable declarations (secrets must keep `default_value = None`).
    #[serde(default)]
    pub variables: Vec<EnvVariableSpec>,
}

/// Environment variable slot in an [`EnvironmentSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EnvVariableSpec {
    /// Variable lookup key (for example `"BASE_URL"`).
    pub key: String,
    /// Plaintext default value; MUST be `None` (`null`) whenever `is_secret == true`.
    #[serde(default)]
    pub default_value: Option<String>,
    /// Marks the variable as a credential stored only in OS keyring or Server vault.
    #[serde(default)]
    pub is_secret: bool,
    /// Optional variable description.
    #[serde(default)]
    pub description: String,
}

/// Supported API wire protocol variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    /// Standard HTTP/REST endpoint.
    Http,
    /// GraphQL over HTTP endpoint.
    Graphql,
    /// Server-Sent Events stream endpoint.
    Sse,
    /// Full-duplex WebSocket endpoint.
    Websocket,
    /// gRPC unary or streaming RPC endpoint.
    Grpc,
}

/// Unified multi-protocol API endpoint specification and stub collection.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ApiSpec {
    /// Transport/wire protocol for this API.
    pub protocol: ProtocolKind,
    /// Directory path inside the project collection tree.
    #[serde(default)]
    pub directory_path: String,
    /// Protocol method (`GET`, `POST`, etc.).
    pub method: String,
    /// Route path or gRPC full method path (`/pkg.Service/Method`).
    pub path: String,
    /// Route matching strategy (`exact`, `template`, `contains`, `regex`).
    pub match_type: MatchType,
    /// Tie-breaker priority when multiple routes share the same `match_type`.
    #[serde(default)]
    pub priority: i32,
    /// Human-readable API name.
    pub name: String,
    /// Optional API description.
    #[serde(default)]
    pub description: String,
    /// Display ordering within the directory.
    #[serde(default)]
    pub sort_order: i32,
    /// Pre-request pipeline steps (zero-JS native steps).
    #[serde(default)]
    pub pre_steps: Vec<ScenarioStepSpec>,
    /// Post-response pipeline steps (zero-JS native steps).
    #[serde(default)]
    pub post_steps: Vec<ScenarioStepSpec>,
    /// Protocol-specific gRPC metadata when `protocol == ProtocolKind::Grpc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcMethodSpec>,
    /// Declarative response assertions.
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
    /// Mock stub examples for this endpoint.
    #[serde(default)]
    pub examples: Vec<ExampleStub>,
}

/// Declarative assertion checked against a response or extracted variable.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct AssertionSpec {
    /// Target path or metric (e.g. `"status"`, `"jsonpath:$.order_no"`, `"grpc_status"`).
    pub target: String,
    /// Comparison operator.
    pub operator: MatchOperator,
    /// Expected operand value (omitted when operator does not require one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<serde_json::Value>,
}

/// gRPC call pattern supported by [`GrpcMethodSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrpcCallType {
    /// Single request, single response.
    Unary,
    /// Single request, stream of responses.
    ServerStreaming,
    /// Stream of requests, single response.
    ClientStreaming,
    /// Bidirectional stream of requests and responses.
    BidiStreaming,
}

/// gRPC service/method descriptor binding for a gRPC [`ApiSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GrpcMethodSpec {
    /// Asset key referencing a `.proto` file in `assets_manifest`.
    pub proto_asset_key: String,
    /// Fully-qualified protobuf service name.
    pub service: String,
    /// RPC method name within the service.
    pub method_name: String,
    /// gRPC streaming mode.
    pub call_type: GrpcCallType,
    /// Whether server reflection may be used when calling upstream.
    #[serde(default)]
    pub use_reflection: bool,
}

/// Programmable mock stub example attached to an [`ApiSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ExampleStub {
    /// Unique stub name within the API.
    pub name: String,
    /// Header match predicates.
    #[serde(default)]
    pub match_headers: BTreeMap<String, serde_json::Value>,
    /// Query parameter match predicates.
    #[serde(default)]
    pub match_query: BTreeMap<String, serde_json::Value>,
    /// Body / JSONPath match predicates.
    #[serde(default)]
    pub match_body: BTreeMap<String, serde_json::Value>,
    /// Logical combinator across stub predicates (`all` or `any`).
    #[serde(default)]
    pub match_mode: MatchMode,
    /// Route path parameter match predicates.
    #[serde(default)]
    pub match_path_params: BTreeMap<String, serde_json::Value>,
    /// Pre-response pipeline steps executed when this stub matches.
    #[serde(default)]
    pub pre_steps: Vec<ScenarioStepSpec>,
    /// HTTP/WS status code returned by this stub.
    pub status_code: u16,
    /// Response headers template map.
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    /// Response body template string.
    #[serde(default)]
    pub response_body: String,
    /// Response payload format (`"json"`, `"text"`, etc.).
    #[serde(default)]
    pub response_format: String,
    /// Fixed response delay in milliseconds.
    #[serde(default)]
    pub response_delay: u64,
    /// Delay strategy (`"fixed"`, `"random"`, etc.).
    #[serde(default)]
    pub delay_strategy: String,
    /// Minimum delay in milliseconds when using range-based delay.
    #[serde(default)]
    pub delay_min: u64,
    /// Maximum delay in milliseconds when using range-based delay.
    #[serde(default)]
    pub delay_max: u64,
    /// Static asset delivery mode (`"inline"`, `"attachment"`, etc.).
    #[serde(default)]
    pub asset_delivery: String,
    /// Whether this stub was auto-recorded via upstream passthrough.
    #[serde(default)]
    pub is_recorded: bool,
    /// Stub evaluation/display sort order.
    #[serde(default)]
    pub sort_order: i32,
    /// Fallback default stub marker.
    #[serde(default)]
    pub is_default: bool,
    /// Ordered SSE frame sequence when `protocol == ProtocolKind::Sse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_events: Option<Vec<SseEventSpec>>,
    /// WebSocket frame rules when `protocol == ProtocolKind::Websocket`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_rules: Option<WsRulesSpec>,
}

/// Single Server-Sent Event frame emitted by an SSE mock stub.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SseEventSpec {
    /// SSE `event:` field value.
    #[serde(default)]
    pub event: String,
    /// Optional SSE `id:` field value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Delay before emitting this frame in milliseconds.
    #[serde(default)]
    pub delay_ms: u64,
    /// Templated SSE `data:` payload.
    pub data: String,
}

/// Wire frame encoding for WebSocket mock rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WsFrameType {
    /// UTF-8 text WebSocket frame.
    #[default]
    Text,
    /// Binary WebSocket frame.
    Binary,
}

impl WsFrameType {
    /// Returns `true` when the frame type is [`WsFrameType::Text`].
    #[must_use]
    pub const fn is_text(&self) -> bool {
        matches!(self, Self::Text)
    }
}

/// Outbound WebSocket frame template.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WsFrameSpec {
    /// Frame encoding type (`"text"` or `"binary"`).
    pub frame_type: WsFrameType,
    /// Frame payload template string.
    pub payload: String,
}

/// Inbound WebSocket message trigger rule producing zero or more reply frames.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WsOnMessageRule {
    /// Comparison operator applied to the inbound message.
    pub match_operator: MatchOperator,
    /// Expected pattern or literal compared against the inbound frame.
    pub match_value: String,
    /// Optional delay before sending replies in milliseconds.
    #[serde(default)]
    pub reply_delay_ms: u64,
    /// Reply frames dispatched when the inbound frame matches.
    #[serde(default)]
    pub replies: Vec<WsFrameSpec>,
}

/// Periodic server-initiated WebSocket push configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WsIntervalPushSpec {
    /// Whether periodic push frames are enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Push interval in milliseconds.
    #[serde(default)]
    pub interval_ms: u64,
    /// Frame encoding type (`"text"` or `"binary"`). Defaults to `"text"`.
    #[serde(default, skip_serializing_if = "WsFrameType::is_text")]
    pub frame_type: WsFrameType,
    /// Templated payload emitted each interval.
    #[serde(default)]
    pub payload: String,
}

/// Full-duplex WebSocket dynamic mock rules attached to a WebSocket [`ExampleStub`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WsRulesSpec {
    /// Frames sent immediately upon WebSocket handshake completion.
    #[serde(default)]
    pub on_connect: Vec<WsFrameSpec>,
    /// Rules matching inbound client messages.
    #[serde(default)]
    pub on_message: Vec<WsOnMessageRule>,
    /// Optional periodic server-push configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_push: Option<WsIntervalPushSpec>,
}

/// Reserved variable set slugs that collide with top-level template namespaces.
pub const BANK_SET_RESERVED_SLUGS: &[&str] = &[
    "env",
    "scenario",
    "interface",
    "api",
    "mock",
    "auth",
    "request",
    "req",
];

/// Project data bank container for datasources and named variable sets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankSpec {
    /// Registered database and Redis datasources (credentials via `secret_ref` only).
    #[serde(default)]
    pub datasources: Vec<DataSourceSpec>,
    /// Named variable sets owning scoped variables and operations (including built-in `"global"`).
    #[serde(default)]
    pub sets: Vec<BankVariableSetSpec>,
}

/// Named variable set inside a [`BankSpec`] owning variables and operations.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankVariableSetSpec {
    /// Stable slug identifier used in templates (`${vars.<slug>.<name>}`).
    pub slug: String,
    /// Human-readable set display name.
    pub name: String,
    /// Optional variable set description.
    #[serde(default)]
    pub description: String,
    /// Marks the built-in `"global"` set (cannot be deleted or duplicated).
    #[serde(default)]
    pub is_builtin: bool,
    /// Variables owned by this set.
    #[serde(default)]
    pub variables: Vec<BankVariableSpec>,
    /// Named DB, Redis, and HTTP operations owned by this set.
    #[serde(default)]
    pub operations: Vec<BankOperationSpec>,
}

/// Supported external datasource connector engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DataSourceType {
    /// MySQL database.
    Mysql,
    /// PostgreSQL database.
    Postgres,
    /// SQLite database.
    Sqlite,
    /// Redis server.
    Redis,
}

/// External datasource definition.
///
/// Never stores plaintext passwords — authentication credentials are resolved at
/// runtime through `secret_ref` via the host's `SecretProvider`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DataSourceSpec {
    /// Unique datasource key referenced by [`BankOperationSpec`].
    pub key: String,
    /// Human-readable datasource display name.
    pub name: String,
    /// Required dual-track ownership scope (`"local"` or `"server"`).
    pub scope: EnvironmentScope,
    /// Indicates a Server-managed read-only preset placeholder.
    #[serde(default)]
    pub managed_by_server: bool,
    /// Datasource engine type.
    pub db_type: DataSourceType,
    /// Hostname or placeholder (for example `"<server-managed>"`).
    #[serde(default)]
    pub host: String,
    /// TCP port, if applicable.
    #[serde(default)]
    pub port: Option<u16>,
    /// Target database name or Redis DB index.
    #[serde(default)]
    pub database_name: String,
    /// Connection username (non-secret).
    #[serde(default)]
    pub username: String,
    /// Opaque credential reference URI (`keychain://...` or `server-preset://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Whether this datasource is enabled for execution.
    #[serde(default)]
    pub is_enabled: bool,
}

/// Reusable variable owned by a [`BankVariableSetSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankVariableSpec {
    /// Unique bank variable key within its enclosing set.
    pub key: String,
    /// Variable symbol name used in templates (`${vars.<set_slug>.<name>}`).
    pub name: String,
    /// Variable value; MUST be `None` (`null`) whenever `is_secret == true`.
    #[serde(default)]
    pub value: Option<String>,
    /// Marks this bank variable as a secret.
    #[serde(default)]
    pub is_secret: bool,
    /// Origin of this variable (`"manual"`, `"extracted"`, etc.).
    #[serde(default)]
    pub source: String,
    /// Optional human-readable variable description (also preserves legacy display names).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Returns the canonical template symbol for a [`BankVariableSpec`].
#[must_use]
pub fn bank_var_symbol(var: &BankVariableSpec) -> &str {
    let name = var.name.trim();
    if name.is_empty() {
        var.key.trim()
    } else {
        name
    }
}

/// Returns the single canonical built-in `"global"` variable set specification.
#[must_use]
pub fn builtin_global_set_spec() -> BankVariableSetSpec {
    BankVariableSetSpec {
        slug: "global".to_owned(),
        name: "Global".to_owned(),
        description: "Built-in global variable set".to_owned(),
        is_builtin: true,
        variables: Vec::new(),
        operations: Vec::new(),
    }
}

/// Validates a project slug code against `^[a-z0-9][a-z0-9_-]{1,62}$` and reserved namespaces.
pub fn validate_project_code(code: &str) -> Result<(), BilingualError> {
    let bytes = code.as_bytes();
    let len_ok = (2..=63).contains(&bytes.len());
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = bytes
        .iter()
        .skip(1)
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if !len_ok || !first_ok || !rest_ok {
        return Err(BilingualError::new(
            crate::validate::ERR_INVALID_PROJECT_CODE,
            format!(
                "项目编码 `{code}` 非法：长度须为 2..=63，首字符须为小写字母或数字，且仅允许匹配 ^[a-z0-9][a-z0-9_-]{{1,62}}$（禁止包含 ?、#、%、. 或 ..）"
            ),
            format!(
                "Invalid project code `{code}`: must be 2..=63 chars matching ^[a-z0-9][a-z0-9_-]{{1,62}}$ (no ?, #, %, ., or ..)"
            ),
        ));
    }
    if RESERVED_PROJECT_CODES.contains(&code) {
        return Err(BilingualError::new(
            crate::validate::ERR_INVALID_PROJECT_CODE,
            format!("项目编码 `{code}` 属于平台保留字，禁止使用"),
            format!("Project code `{code}` is reserved and cannot be used"),
        ));
    }
    Ok(())
}

/// Kind of operation executed by a [`BankOperationSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BankOperationType {
    /// Parameterized SQL query executed against MySQL/PostgreSQL/SQLite.
    DbQuery,
    /// Redis command execution.
    RedisCmd,
    /// Outbound HTTP request operation returning captured values.
    HttpCall,
}

fn default_true() -> bool {
    true
}

/// Multipart/form-data field definition attached to a [`BankHttpConfigSpec`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankHttpFormFieldSpec {
    /// Form field key.
    pub key: String,
    /// Form field value template (for text fields).
    #[serde(default)]
    pub value: String,
    /// Whether this form field is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether this field represents a local file upload.
    #[serde(default)]
    pub is_file: bool,
    /// Optional local file path (not synced / requires host content at execution time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

/// HTTP request configuration attached to a [`BankOperationSpec`] when `op_type == HttpCall`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankHttpConfigSpec {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Target URL template (may reference `${env.*}` or `${vars.*}`).
    pub url: String,
    /// Query parameter templates appended to `url` without overwriting existing pairs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    /// Request headers template map.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional body encoding format (`"json"`, `"raw"`, `"form"`, `"urlencoded"`, `"multipart"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_format: Option<String>,
    /// Optional request body template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Optional multipart/form-data fields when `body_format` is `"form"` or `"multipart"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub form_data: Vec<BankHttpFormFieldSpec>,
    /// Optional `application/x-www-form-urlencoded` key/value templates when `body_format` is `"urlencoded"`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub urlencoded: BTreeMap<String, String>,
    /// Optional HTTP-specific request timeout override in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Whether HTTP redirects should be followed automatically.
    #[serde(default)]
    pub follow_redirects: bool,
}

/// Variable extraction rule binding a query or HTTP result path to a named variable.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaptureRuleSpec {
    /// Destination variable name.
    pub var: String,
    /// JSONPath / result selector expression (may be empty for regex-only rules).
    #[serde(default)]
    pub path: String,
    /// Optional regex post-extraction pattern applied to the selected value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    /// Optional target variable set slug (defaults to owning set slug when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_set_slug: Option<String>,
}

/// Named database, Redis, or HTTP operation registered inside a [`BankVariableSetSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BankOperationSpec {
    /// Unique operation key referenced by scenario steps.
    pub key: String,
    /// Human-readable operation name.
    pub name: String,
    /// Execution engine kind (`"db_query"`, `"redis_cmd"`, or `"http_call"`).
    pub op_type: BankOperationType,
    /// Target [`DataSourceSpec`] key (unused/empty when `op_type == HttpCall`).
    #[serde(default)]
    pub datasource_key: String,
    /// SQL query template when `op_type == BankOperationType::DbQuery`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_text: Option<String>,
    /// Redis command name when `op_type == BankOperationType::RedisCmd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_command: Option<String>,
    /// Redis command arguments when `op_type == BankOperationType::RedisCmd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_args: Option<Vec<String>>,
    /// HTTP request configuration when `op_type == BankOperationType::HttpCall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_config: Option<BankHttpConfigSpec>,
    /// Execution timeout in milliseconds.
    #[serde(default)]
    pub timeout_ms: u64,
    /// Optional row cap for SQL queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u32>,
    /// Explicit authorization flag required for write queries/commands.
    #[serde(default)]
    pub is_write: bool,
    /// Rules capturing output columns/fields into scenario or bank set variables.
    #[serde(default)]
    pub capture_rules: Vec<CaptureRuleSpec>,
}

/// Three-phase scenario shared by functional testing and high-QPS load generation.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ScenarioSpec {
    /// Unique scenario identifier.
    pub id: String,
    /// Human-readable scenario name.
    pub name: String,
    /// Optional scenario description.
    #[serde(default)]
    pub description: String,
    /// Scenario-scoped default variables.
    #[serde(default)]
    pub variables: BTreeMap<String, serde_json::Value>,
    /// One-time preparation steps executed before `main_steps`.
    #[serde(default)]
    pub setup_steps: Vec<ScenarioStepSpec>,
    /// Core workflow steps executed once in functional mode or in a VU loop under load.
    #[serde(default)]
    pub main_steps: Vec<ScenarioStepSpec>,
    /// Cleanup steps executed after `main_steps`.
    #[serde(default)]
    pub teardown_steps: Vec<ScenarioStepSpec>,
}

/// Kind of step inside a scenario phase or API pre/post pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioStepKind {
    /// Invoke a registered API endpoint.
    ApiCall,
    /// Execute a registered data bank DB/Redis operation.
    BankOp,
    /// Assign a computed variable expression.
    SetVar,
    /// Pause execution for a fixed duration.
    Delay,
}

/// Extraction rule pulling a value from a step response into scenario or bank set state.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExtractRuleSpec {
    /// Destination variable name.
    pub var: String,
    /// Extraction source (`"jsonpath"`, `"header"`, `"regex"`, etc.).
    pub source: String,
    /// Selector expression evaluated against the step output.
    pub expr: String,
    /// Optional target variable set slug (writes to scenario scope when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_set_slug: Option<String>,
}

/// Single step in a scenario phase or pre/post step pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ScenarioStepSpec {
    /// Unique step identifier within the scenario.
    pub id: String,
    /// Step execution kind.
    pub kind: ScenarioStepKind,
    /// Referenced API key when `kind == ScenarioStepKind::ApiCall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Referenced bank operation key when `kind == ScenarioStepKind::BankOp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_key: Option<String>,
    /// Optional bank variable set slug qualifying `operation_key` when `kind == ScenarioStepKind::BankOp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_set_slug: Option<String>,
    /// Optional body template overriding the target API default payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_body: Option<String>,
    /// Target variable name when `kind == ScenarioStepKind::SetVar`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var_name: Option<String>,
    /// Expression or literal value assigned when `kind == ScenarioStepKind::SetVar`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Optional target variable set slug when `kind == ScenarioStepKind::SetVar`.
    /// When `None`, writes to scenario-local runtime scope inside a `Scenario` run
    /// (preventing cross-VU shared-state mutation), and defaults to `"global"` only
    /// in standalone single-request API debugger pre/post steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_set_slug: Option<String>,
    /// Optional delay duration when `kind == ScenarioStepKind::Delay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    /// Variable extractions executed after this step completes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract: Vec<ExtractRuleSpec>,
    /// Assertions verified after this step completes.
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
}

/// Dataset row sharing mode across concurrent virtual users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DatasetSharingMode {
    /// Round-robin sequential cursor shared across workers.
    Sequential,
    /// Uniform random row selection per iteration.
    Random,
    /// Each row consumed at most once across the entire run.
    UniqueOnce,
}

/// CSV dataset binding attached to a [`LoadPlanSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DatasetBindingSpec {
    /// Template namespace variable name (for example `"csv"` -> `${csv.sku}`).
    pub name: String,
    /// Asset key referencing a CSV dataset in `assets_manifest`.
    pub asset_key: String,
    /// Row distribution strategy across VUs.
    pub sharing_mode: DatasetSharingMode,
    /// Whether the first CSV row contains column header names.
    #[serde(default)]
    pub has_header: bool,
}

/// Load generation profile mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoadProfileMode {
    /// Fixed number of closed-loop virtual users.
    FixedVu,
    /// Open-loop constant arrival rate in requests per second.
    ConstantRps,
    /// Multi-stage ramping arrival rate or VU schedule.
    Ramping,
    /// Burst spike load schedule.
    Spike,
}

/// Single stage in a multi-stage load profile.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct LoadStageSpec {
    /// Stage duration in seconds.
    pub duration_sec: u64,
    /// Target RPS at stage end, when using rate-driven scheduling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rps: Option<u64>,
    /// Target virtual user count at stage end, when using VU scheduling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_vus: Option<u32>,
}

/// Load shaping profile for a [`LoadPlanSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct LoadProfileSpec {
    /// Scheduling model (`"fixed_vu"`, `"constant_rps"`, `"ramping"`, `"spike"`).
    pub mode: LoadProfileMode,
    /// Upper bound on concurrent virtual users.
    pub max_vus: u32,
    /// Constant target RPS when `mode == LoadProfileMode::ConstantRps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rps: Option<u64>,
    /// Total duration in seconds for single-stage modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<u64>,
    /// Ordered stage schedule for ramping/spike profiles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<LoadStageSpec>,
}

/// Comparison operator for Service Level Agreement thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SlaOperator {
    /// Strictly less than threshold.
    Lt,
    /// Less than or equal to threshold.
    Lte,
    /// Strictly greater than threshold.
    Gt,
    /// Greater than or equal to threshold.
    Gte,
    /// Equal to threshold.
    Eq,
}

/// SLA threshold rule evaluated during and after a load run.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SlaRuleSpec {
    /// Evaluated metric name (`"p99_ms"`, `"error_rate"`, `"avg_rps"`, etc.).
    pub metric: String,
    /// Comparison operator.
    pub operator: SlaOperator,
    /// Threshold value.
    pub threshold: f64,
    /// Whether breaching this SLA aborts the active load run immediately.
    #[serde(default)]
    pub abort_on_breach: bool,
}

/// Reusable load test plan targeting a [`ScenarioSpec`] and environment.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct LoadPlanSpec {
    /// Unique load plan identifier.
    pub id: String,
    /// Human-readable plan name.
    pub name: String,
    /// Target [`ScenarioSpec`] identifier.
    pub scenario_id: String,
    /// Target [`EnvironmentSpec`] slug supplying endpoints and variables.
    pub target_env_slug: String,
    /// Concurrency / arrival-rate profile.
    pub profile: LoadProfileSpec,
    /// Bound CSV datasets for parameterization.
    #[serde(default)]
    pub datasets: Vec<DatasetBindingSpec>,
    /// SLA pass/fail rules.
    #[serde(default)]
    pub sla_rules: Vec<SlaRuleSpec>,
    /// Whether completed reports should be pushed to Server archive.
    #[serde(default)]
    pub push_report_to_server: bool,
}

/// Kind of external binary/text asset tracked in `assets_manifest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// Protobuf schema file (`.proto`).
    Proto,
    /// Parameterized CSV dataset file.
    DatasetCsv,
    /// Static mock response attachment.
    MockAttachment,
}

/// Content-addressed metadata entry for large external project assets.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AssetManifestEntry {
    /// Logical asset key referenced by gRPC specs or load datasets.
    pub asset_key: String,
    /// Asset category.
    pub kind: AssetKind,
    /// Workspace-relative file path.
    pub relative_path: String,
    /// Hex-encoded SHA-256 content digest.
    pub sha256: String,
    /// Exact byte size.
    pub size_bytes: u64,
    /// MIME media type.
    pub mime_type: String,
}

/// Execution origin that generated a [`LoadReportEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoadReportSource {
    /// Triggered from the desktop workbench (via `simmock-cli worker`).
    Desktop,
    /// Triggered directly from `simmock-cli load`.
    Cli,
    /// Triggered or orchestrated by `simmock-server`.
    Server,
    /// Emitted directly by a remote/local worker node.
    Worker,
}

/// Percentile latency summary in milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct LatencySummaryMs {
    /// Minimum observed latency (ms).
    pub min: f64,
    /// Arithmetic mean latency (ms).
    pub avg: f64,
    /// 50th percentile latency (ms).
    pub p50: f64,
    /// 90th percentile latency (ms).
    pub p90: f64,
    /// 95th percentile latency (ms).
    pub p95: f64,
    /// 99th percentile latency (ms).
    pub p99: f64,
    /// 99.9th percentile latency (ms).
    pub p999: f64,
    /// Maximum observed latency (ms).
    pub max: f64,
}

/// Aggregate throughput, counts, latency, and error breakdown for a load run.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct LoadReportSummary {
    /// Total requests executed.
    pub total_requests: u64,
    /// Count of requests passing status/assertion checks.
    pub success_requests: u64,
    /// Count of failed requests.
    pub failed_requests: u64,
    /// Mean sustained requests per second.
    pub avg_rps: f64,
    /// Peak 1-second window requests per second.
    pub peak_rps: f64,
    /// Latency distribution summary in milliseconds.
    pub latency_ms: LatencySummaryMs,
    /// Failure counts grouped by error category (`http_5xx`, `timeout`, etc.).
    #[serde(default)]
    pub error_breakdown: BTreeMap<String, u64>,
}

/// Evaluation outcome of a single [`SlaRuleSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SlaResultEntry {
    /// Evaluated metric name.
    pub metric: String,
    /// Comparison operator used.
    pub operator: SlaOperator,
    /// Configured threshold value.
    pub threshold: f64,
    /// Observed value at evaluation time.
    pub actual: f64,
    /// Whether the rule passed.
    pub passed: bool,
}

/// One-second time-series bucket recorded during a load run.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct LoadTimeseriesPoint {
    /// Elapsed seconds from run start.
    pub second: u64,
    /// Requests per second in this 1s window.
    pub rps: f64,
    /// Active virtual users in this window.
    pub active_vus: u32,
    /// Error count in this window.
    pub errors: u64,
    /// 99th percentile latency in this window (ms).
    pub p99_ms: f64,
}

/// Portable load test archive report envelope (`format = "simmock-load-report"`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct LoadReportEnvelope {
    /// Contract format marker (must equal `"simmock-load-report"`).
    pub format: String,
    /// Unique report identifier.
    pub report_id: String,
    /// Target project slug code.
    pub project_code: String,
    /// Executed load plan identifier.
    pub plan_id: String,
    /// Executed scenario identifier.
    pub scenario_id: String,
    /// Execution origin (`"desktop"`, `"cli"`, `"server"`, or `"worker"`).
    pub source: LoadReportSource,
    /// ISO-8601 UTC start timestamp.
    pub started_at: String,
    /// ISO-8601 UTC completion timestamp.
    pub ended_at: String,
    /// Aggregate load metrics summary.
    pub summary: LoadReportSummary,
    /// Overall SLA evaluation pass/fail flag.
    pub sla_passed: bool,
    /// Per-rule SLA evaluation outcomes.
    #[serde(default)]
    pub sla_results: Vec<SlaResultEntry>,
    /// One-second resolution time-series buckets.
    #[serde(default)]
    pub timeseries_1s: Vec<LoadTimeseriesPoint>,
    /// Base64-encoded deflate-compressed HdrHistogram snapshot for lossless merging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hdr_histogram_b64: Option<String>,
}

/// Authentication mode for a [`SavedRequestSpec`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestAuthKind {
    /// No authentication attached.
    #[default]
    None,
    /// Bearer token authentication (`Authorization: Bearer <token>`).
    Bearer,
    /// HTTP Basic authentication (`username` + `password`).
    Basic,
    /// API key sent in header or query parameter.
    ApiKey,
}

/// Request authentication specification.
///
/// Credential fields (`token`, `password`, `api_key_value`) MUST remain empty/`None`
/// or reference a secret template (`${env.*}` or `${vars.*}`) in persisted/synced payloads.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RequestAuthSpec {
    /// Authentication scheme.
    #[serde(default)]
    pub kind: RequestAuthKind,
    /// Bearer token template (`${env.*}` / `${vars.*}`) when `kind == RequestAuthKind::Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Basic auth username when `kind == RequestAuthKind::Basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Basic auth password template (`${env.*}` / `${vars.*}`) when `kind == RequestAuthKind::Basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// API key header or query parameter name when `kind == RequestAuthKind::ApiKey`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_name: Option<String>,
    /// API key value template (`${env.*}` / `${vars.*}`) when `kind == RequestAuthKind::ApiKey`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_value: Option<String>,
    /// API key placement (`"header"` or `"query"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_in: Option<String>,
}

/// Saved standalone request in a user's personal workspace.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SavedRequestSpec {
    /// Stable unique request identifier.
    pub id: String,
    /// Logical folder path within the personal workspace.
    #[serde(default)]
    pub folder_path: String,
    /// Transport/wire protocol.
    pub protocol: ProtocolKind,
    /// Protocol method (`GET`, `POST`, etc.).
    pub method: String,
    /// Target URL template (may contain `${env.*}` or `${vars.*}`).
    pub url: String,
    /// Human-readable request name.
    pub name: String,
    /// Optional request description.
    #[serde(default)]
    pub description: String,
    /// Request headers template map.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Query parameters template map.
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    /// Request body mode (`"none"`, `"raw"`, `"json"`, `"form"`, `"multipart"`, `"binary"`).
    #[serde(default)]
    pub body_mode: String,
    /// Optional request body payload template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Local filesystem path for binary upload bodies (cleared before sync).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_file_path: Option<String>,
    /// Optional GraphQL query document for `ProtocolKind::Graphql` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql_query: Option<String>,
    /// Optional GraphQL variables payload for `ProtocolKind::Graphql` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql_variables: Option<serde_json::Value>,
    /// Optional gRPC JSON request message for `ProtocolKind::Grpc` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_message_json: Option<String>,
    /// Optional gRPC metadata headers map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grpc_metadata: BTreeMap<String, String>,
    /// Optional WebSocket outbound payload template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_send_text: Option<String>,
    /// Optional multipart form field entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multipart_fields: Vec<serde_json::Value>,
    /// Optional URL path parameter template values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_params: BTreeMap<String, String>,
    /// Optional standalone extraction rules associated with this saved request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract_rules: Vec<serde_json::Value>,
    /// Optional per-request execution settings payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<serde_json::Value>,
    /// Authentication configuration (credentials must reference `${env.*}` or `${vars.*}`).
    #[serde(default)]
    pub auth: RequestAuthSpec,
    /// Pre-request native step pipeline (zero-JS).
    #[serde(default)]
    pub pre_steps: Vec<ScenarioStepSpec>,
    /// Post-response native step pipeline (zero-JS).
    #[serde(default)]
    pub post_steps: Vec<ScenarioStepSpec>,
    /// Declarative response assertions.
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
    /// Optional display sort order.
    #[serde(default)]
    pub sort_order: i32,
}

/// Personal developer workspace envelope synced independently of team projects.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct PersonalSpaceEnvelope {
    /// Saved standalone requests.
    #[serde(default)]
    pub requests: Vec<SavedRequestSpec>,
    /// Personal environments (secret values must keep `default_value = None`).
    #[serde(default)]
    pub environments: Vec<EnvironmentSpec>,
    /// Personal data bank (datasources and variable sets).
    #[serde(default)]
    pub bank: BankSpec,
    /// ISO-8601 UTC last-updated timestamp.
    #[serde(default)]
    pub updated_at: String,
}
