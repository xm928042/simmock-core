//! JSON-RPC 2.0 and MCP Streamable HTTP wire types with iterative depth preflight checks.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mcp::envelope::McpErrorPayload;
use crate::mcp::{
    DEFAULT_MCP_PROTOCOL_VERSION, MCP_MAX_BATCH_SIZE, MCP_MAX_BODY_BYTES, MCP_MAX_JSON_DEPTH,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
};

/// JSON-RPC 2.0 error code for invalid JSON syntax.
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
/// JSON-RPC 2.0 error code for invalid request structure.
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC 2.0 error code for unknown method.
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC 2.0 error code for invalid method parameters.
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
/// JSON-RPC 2.0 error code for internal errors.
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;
/// Application error code for oversized request payloads (`> 1 MiB`).
pub const JSONRPC_PAYLOAD_TOO_LARGE: i32 = -32001;

/// JSON-RPC 2.0 request identifier (string or integer).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum JsonRpcId {
    /// Numeric request ID.
    Number(i64),
    /// String request ID.
    String(String),
}

/// Incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JsonRpcRequest {
    /// Must strictly equal `"2.0"`.
    pub jsonrpc: String,
    /// Present for Requests; omitted for Notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    /// Target RPC method name.
    pub method: String,
    /// Optional structured parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Returns `true` when this message is a JSON-RPC Notification (no `id`).
    #[must_use]
    pub const fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// Parsed inbound JSON-RPC 2.0 payload (single message or bounded batch).
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcInbound {
    /// Single request or notification object.
    Single(JsonRpcRequest),
    /// Bounded batch array (`1..=MCP_MAX_BATCH_SIZE`).
    Batch(Vec<JsonRpcRequest>),
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JsonRpcError {
    /// Standard or application error code.
    pub code: i32,
    /// Short summary message (safe for clients, never raw stack traces).
    pub message: String,
    /// Optional redacted structured data (typically [`McpErrorPayload`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Constructs a JSON-RPC error object.
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            code,
            message: message.into(),
            data,
        }
    }

    /// Wraps an [`McpErrorPayload`] with the given JSON-RPC code.
    #[must_use]
    pub fn from_payload(code: i32, payload: McpErrorPayload) -> Self {
        let message = format!("{} / {}", payload.message_zh, payload.message_en);
        let data = serde_json::to_value(payload).ok();
        Self::new(code, message, data)
    }
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request identifier (`null` for parse errors before ID is known, per JSON-RPC 2.0 §5).
    pub id: Option<JsonRpcId>,
    /// Result payload on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Creates a success response echoing `id`.
    #[must_use]
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error response echoing `id`.
    #[must_use]
    pub fn err(id: Option<JsonRpcId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Iterative byte-level JSON container nesting preflight check.
///
/// MUST run **before** `serde_json::from_slice` so hostile deeply-nested payloads
/// (`[[[[...`) cannot exhaust parser recursion stacks.
pub fn preflight_json_depth(raw: &[u8], max_depth: usize) -> Result<(), JsonRpcError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &byte in raw {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(JsonRpcError::from_payload(
                        JSONRPC_INVALID_REQUEST,
                        McpErrorPayload::invalid_request(format!(
                            "JSON nesting depth exceeds maximum ({max_depth})"
                        )),
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates byte size, nesting depth, JSON syntax, JSON-RPC 2.0 envelope, and batch bounds.
pub fn parse_jsonrpc_body(raw: &[u8]) -> Result<JsonRpcInbound, JsonRpcError> {
    if raw.len() > MCP_MAX_BODY_BYTES {
        return Err(JsonRpcError::from_payload(
            JSONRPC_PAYLOAD_TOO_LARGE,
            McpErrorPayload::payload_too_large(MCP_MAX_BODY_BYTES),
        ));
    }

    if std::str::from_utf8(raw).is_err() {
        return Err(JsonRpcError::from_payload(
            JSONRPC_PARSE_ERROR,
            McpErrorPayload::parse_error("Request body must be valid UTF-8"),
        ));
    }

    preflight_json_depth(raw, MCP_MAX_JSON_DEPTH)?;

    let value: Value = serde_json::from_slice(raw).map_err(|err| {
        JsonRpcError::from_payload(
            JSONRPC_PARSE_ERROR,
            McpErrorPayload::parse_error(format!("Invalid JSON syntax: {err}")),
        )
    })?;

    match value {
        Value::Object(_) => {
            let req = parse_single_request(value)?;
            Ok(JsonRpcInbound::Single(req))
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(JsonRpcError::from_payload(
                    JSONRPC_INVALID_REQUEST,
                    McpErrorPayload::invalid_request("JSON-RPC batch must not be empty"),
                ));
            }
            if items.len() > MCP_MAX_BATCH_SIZE {
                return Err(JsonRpcError::from_payload(
                    JSONRPC_INVALID_REQUEST,
                    McpErrorPayload::invalid_request(format!(
                        "JSON-RPC batch size exceeds maximum ({MCP_MAX_BATCH_SIZE})"
                    )),
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                parsed.push(parse_single_request(item)?);
            }
            Ok(JsonRpcInbound::Batch(parsed))
        }
        _ => Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("JSON-RPC payload must be an object or batch array"),
        )),
    }
}

fn parse_single_request(value: Value) -> Result<JsonRpcRequest, JsonRpcError> {
    let Some(obj) = value.as_object() else {
        return Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("Each JSON-RPC message must be an object"),
        ));
    };
    if obj.get("id").is_some_and(Value::is_null) {
        return Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("Field 'id' must not be null"),
        ));
    }
    let req: JsonRpcRequest = serde_json::from_value(value).map_err(|err| {
        JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request(format!("Invalid JSON-RPC fields: {err}")),
        )
    })?;
    if req.jsonrpc != "2.0" {
        return Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("Field 'jsonrpc' must equal '2.0'"),
        ));
    }
    let method_trimmed = req.method.trim();
    if method_trimmed.is_empty() {
        return Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("Field 'method' must not be empty"),
        ));
    }
    if method_trimmed.starts_with("notifications/") && req.id.is_some() {
        return Err(JsonRpcError::from_payload(
            JSONRPC_INVALID_REQUEST,
            McpErrorPayload::invalid_request("Notifications must not include an 'id' field"),
        ));
    }
    Ok(req)
}

/// Negotiates the MCP protocol version against [`SUPPORTED_MCP_PROTOCOL_VERSIONS`].
pub fn negotiate_protocol_version(
    requested: Option<&str>,
) -> Result<&'static str, Box<McpErrorPayload>> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(DEFAULT_MCP_PROTOCOL_VERSION),
        Some(ver) => SUPPORTED_MCP_PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|supported| *supported == ver)
            .ok_or_else(|| {
                Box::new(McpErrorPayload::invalid_request(format!(
                    "Unsupported MCP-Protocol-Version '{ver}'; supported: {}",
                    SUPPORTED_MCP_PROTOCOL_VERSIONS.join(", ")
                )))
            }),
    }
}

/// Client identification payload passed in `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InitializeClientInfo {
    /// Client product name.
    pub name: String,
    /// Optional client version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Parameters for MCP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    /// Requested protocol revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Client capability flags.
    #[serde(default)]
    pub capabilities: Value,
    /// Client identity metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_info: Option<InitializeClientInfo>,
}

/// Server identity metadata returned by `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpServerInfo {
    /// Server identifier (e.g. `simmock-server` or `mengdeck`).
    pub name: String,
    /// Build version string.
    pub version: String,
}

/// Advertised server capability buckets returned by `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpServerCapabilities {
    /// Supports `tools/list` and `tools/call`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Value>,
    /// Supports `resources/list` and `resources/read`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Value>,
    /// Supports `prompts/list` and `prompts/get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts: Option<Value>,
}

/// Result returned by MCP `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    /// Negotiated protocol version.
    pub protocol_version: String,
    /// Advertised capability sections.
    pub capabilities: McpServerCapabilities,
    /// Host metadata.
    pub server_info: McpServerInfo,
    /// Concise guidance instructing agents how to discover domains and safety rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
}

/// Behavioral hints exposed on each MCP tool definition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpToolAnnotations {
    /// `true` when the tool does not mutate persistent state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    /// `true` when the tool may delete or overwrite existing resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    /// `true` when repeated calls with identical args have no additional effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    /// `true` when the tool may interact with external networked systems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

/// Wire definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    /// Canonical tool identifier.
    pub name: String,
    /// Concise human/LLM description.
    pub description: String,
    /// JSON Schema describing accepted `arguments`.
    pub input_schema: Value,
    /// Optional risk & behavior hints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpToolAnnotations>,
}

/// Parameters for `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallToolParams {
    /// Target tool name.
    pub name: String,
    /// Tool arguments object.
    #[serde(default)]
    pub arguments: Value,
}

/// Content item carried inside `CallToolResult` or `GetPromptResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpContentBlock {
    /// Content kind (`"text"`).
    #[serde(rename = "type")]
    pub kind: String,
    /// UTF-8 text payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl McpContentBlock {
    /// Constructs a plain text content block.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_owned(),
            text: Some(text.into()),
        }
    }
}

/// Wire response returned by `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    /// Human/LLM-readable content blocks.
    pub content: Vec<McpContentBlock>,
    /// Optional machine-readable structured result payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    /// Whether the invocation resulted in a tool-level error.
    #[serde(default)]
    pub is_error: bool,
}

/// Wire definition returned by `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceDefinition {
    /// Canonical URI (`simmock://...` or `mengdeck://...`).
    pub uri: String,
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type (`text/markdown`, `application/json`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Parameters for `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadResourceParams {
    /// Target resource URI.
    pub uri: String,
}

/// Content entry returned by `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceContent {
    /// Resource URI echoed back.
    pub uri: String,
    /// MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// UTF-8 text contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Wire response returned by `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadResourceResult {
    /// Resource contents list.
    pub contents: Vec<McpResourceContent>,
}

/// Argument descriptor inside [`McpPromptDefinition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpPromptArgument {
    /// Parameter name.
    pub name: String,
    /// Parameter description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether this argument is required.
    #[serde(default)]
    pub required: bool,
}

/// Wire definition returned by `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpPromptDefinition {
    /// Prompt identifier.
    pub name: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional prompt template arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<McpPromptArgument>,
}

/// Parameters for `prompts/get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GetPromptParams {
    /// Prompt identifier.
    pub name: String,
    /// Optional argument map.
    #[serde(default)]
    pub arguments: Value,
}

/// Message item returned by `prompts/get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpPromptMessage {
    /// Message role (`"user"` or `"assistant"`).
    pub role: String,
    /// Content block.
    pub content: McpContentBlock,
}

/// Wire response returned by `prompts/get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GetPromptResult {
    /// Optional prompt description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Ordered prompt messages.
    pub messages: Vec<McpPromptMessage>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_request_and_notification() {
        let single = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let parsed = parse_jsonrpc_body(single).expect("valid single");
        assert!(matches!(
            parsed,
            JsonRpcInbound::Single(ref r) if r.id == Some(JsonRpcId::Number(1)) && !r.is_notification()
        ));

        let notif = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let parsed = parse_jsonrpc_body(notif).expect("valid notification");
        assert!(matches!(parsed, JsonRpcInbound::Single(ref r) if r.is_notification()));

        let bad_notif = br#"{"jsonrpc":"2.0","id":9,"method":"notifications/initialized"}"#;
        let err = parse_jsonrpc_body(bad_notif).unwrap_err();
        assert_eq!(err.code, JSONRPC_INVALID_REQUEST);
    }

    #[test]
    fn preflight_rejects_deep_nesting_and_ignores_brackets_in_strings() {
        let mut deep = Vec::new();
        deep.extend(std::iter::repeat_n(b'[', 65));
        deep.extend(std::iter::repeat_n(b']', 65));
        let err = parse_jsonrpc_body(&deep).unwrap_err();
        assert_eq!(err.code, JSONRPC_INVALID_REQUEST);

        let bracket_string = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"x","arguments":{{"text":"{}"}}}}}}"#,
            "[".repeat(100)
        );
        let parsed = parse_jsonrpc_body(bracket_string.as_bytes()).expect("brackets inside string");
        assert!(matches!(parsed, JsonRpcInbound::Single(_)));
    }

    #[test]
    fn rejects_oversized_batch_invalid_version_and_bad_utf8() {
        let big = vec![b' '; MCP_MAX_BODY_BYTES + 1];
        assert_eq!(parse_jsonrpc_body(&big).unwrap_err().code, JSONRPC_PAYLOAD_TOO_LARGE);

        let items: Vec<String> = (0..17)
            .map(|i| format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"ping"}}"#))
            .collect();
        let batch = format!("[{}]", items.join(","));
        assert_eq!(
            parse_jsonrpc_body(batch.as_bytes()).unwrap_err().code,
            JSONRPC_INVALID_REQUEST
        );

        assert_eq!(
            parse_jsonrpc_body(b"[]").unwrap_err().code,
            JSONRPC_INVALID_REQUEST
        );
        assert_eq!(
            parse_jsonrpc_body(br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
                .unwrap_err()
                .code,
            JSONRPC_INVALID_REQUEST
        );
        assert_eq!(
            parse_jsonrpc_body(&[0xff, 0xfe]).unwrap_err().code,
            JSONRPC_PARSE_ERROR
        );
        assert_eq!(
            parse_jsonrpc_body(b"{bad json").unwrap_err().code,
            JSONRPC_PARSE_ERROR
        );
    }

    #[test]
    fn negotiates_supported_protocol_versions() {
        assert_eq!(negotiate_protocol_version(None).unwrap(), "2025-03-26");
        assert_eq!(
            negotiate_protocol_version(Some("2025-06-18")).unwrap(),
            "2025-06-18"
        );
        assert!(negotiate_protocol_version(Some("2099-01-01")).is_err());
    }
}
