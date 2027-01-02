//! Unified bilingual error payloads, call metadata, and output envelopes for MCP.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::mcp::wire::{CallToolResult, McpContentBlock};

/// Ingress channel executing an MCP capability invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpChannel {
    /// External developer agent over Streamable HTTP (`/mcp`).
    McpHttp,
    /// Server built-in Web AI assistant invoking the in-process capability engine.
    WebAssistant,
}

/// Cross-host tracing and audit metadata attached to every MCP capability invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct McpCallMeta {
    /// Correlated HTTP or internal request identifier.
    pub request_id: String,
    /// Optional MCP session UUID (`Mcp-Session-Id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Execution channel (`mcp_http` vs `web_assistant`).
    pub channel: McpChannel,
    /// Client product name from `initialize.clientInfo.name`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Client version from `initialize.clientInfo.version`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    /// Negotiated MCP protocol version.
    pub protocol_version: String,
}

/// Structured bilingual error payload returned inside `CallToolResult` or HTTP error bodies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct McpErrorPayload {
    /// Stable dot-delimited error identifier (e.g. `mcp.conflict_digest`).
    pub code: String,
    /// Concise Simplified Chinese error message.
    pub message_zh: String,
    /// Concise English error message.
    pub message_en: String,
    /// Whether retrying the same operation after fixing state/timing may succeed.
    pub retryable: bool,
    /// Optional actionable hint guiding the caller or agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Optional redacted structured details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl McpErrorPayload {
    /// Creates a new bilingual error payload.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        message_zh: impl Into<String>,
        message_en: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            message_zh: message_zh.into(),
            message_en: message_en.into(),
            retryable,
            hint: None,
            details: None,
        }
    }

    /// Attaches an actionable recovery hint.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Attaches redacted structured diagnostic details.
    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Renders this error payload into an MCP `CallToolResult` with `is_error = true`.
    #[must_use]
    pub fn into_call_tool_result(&self) -> CallToolResult {
        let text = format!("[{}] {} / {}", self.code, self.message_zh, self.message_en);
        let structured = serde_json::to_value(self).unwrap_or_else(|_| {
            json!({
                "code": self.code,
                "message_zh": self.message_zh,
                "message_en": self.message_en,
                "retryable": self.retryable,
            })
        });
        CallToolResult {
            content: vec![McpContentBlock::text(text)],
            structured_content: Some(structured),
            is_error: true,
        }
    }

    /// `mcp.parse_error`
    #[must_use]
    pub fn parse_error(detail: impl Into<String>) -> Self {
        Self::new(
            "mcp.parse_error",
            "JSON-RPC 请求解析失败",
            "Failed to parse JSON-RPC request",
            false,
        )
        .with_hint(detail)
    }

    /// `mcp.invalid_request`
    #[must_use]
    pub fn invalid_request(detail: impl Into<String>) -> Self {
        Self::new(
            "mcp.invalid_request",
            "无效的 MCP JSON-RPC 2.0 请求",
            "Invalid MCP JSON-RPC 2.0 request",
            false,
        )
        .with_hint(detail)
    }

    /// `mcp.method_not_found`
    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            "mcp.method_not_found",
            format!("不支持的方法：{method}"),
            format!("Method not found: {method}"),
            false,
        )
    }

    /// `mcp.tool_not_available`
    #[must_use]
    pub fn tool_not_available(tool: &str) -> Self {
        Self::new(
            "mcp.tool_not_available",
            format!("工具不可用或已被当前域 Profile 裁剪：{tool}"),
            format!("Tool unavailable or excluded by active domain profile: {tool}"),
            false,
        )
        .with_hint("Call simmock_capabilities to inspect available domains and tools.")
    }

    /// `mcp.payload_too_large`
    #[must_use]
    pub fn payload_too_large(max_bytes: usize) -> Self {
        Self::new(
            "mcp.payload_too_large",
            format!("请求体超过上限（最大 {max_bytes} 字节）"),
            format!("Request payload exceeds maximum size ({max_bytes} bytes)"),
            false,
        )
        .with_hint("Reduce batch size or pagination limit.")
    }

    /// `mcp.unauthorized`
    #[must_use]
    pub fn unauthorized() -> Self {
        Self::new(
            "mcp.unauthorized",
            "鉴权失败：请提供有效的 Bearer Token",
            "Unauthorized: valid Bearer token required",
            false,
        )
    }

    /// `mcp.origin_forbidden`
    #[must_use]
    pub fn origin_forbidden() -> Self {
        Self::new(
            "mcp.origin_forbidden",
            "安全策略拒绝非法 Host 或外部 Origin 请求",
            "Rejected request due to disallowed Host or external Origin header",
            false,
        )
    }

    /// `mcp.forbidden_scope`
    #[must_use]
    pub fn forbidden_scope(detail_zh: impl Into<String>, detail_en: impl Into<String>) -> Self {
        Self::new("mcp.forbidden_scope", detail_zh, detail_en, false)
    }

    /// `mcp.conflict_digest`
    #[must_use]
    pub fn conflict_digest(detail_zh: impl Into<String>, detail_en: impl Into<String>) -> Self {
        Self::new("mcp.conflict_digest", detail_zh, detail_en, true)
            .with_hint("Re-read the latest state and run change_plan again.")
    }

    /// `mcp.confirm_token_invalid`
    #[must_use]
    pub fn confirm_token_invalid() -> Self {
        Self::new(
            "mcp.confirm_token_invalid",
            "确认票据无效、已过期或已被使用",
            "Confirmation token is invalid, expired, or already consumed",
            true,
        )
        .with_hint("Run change_plan again to obtain a fresh ticket.")
    }

    /// `mcp.approval_rejected`
    #[must_use]
    pub fn approval_rejected() -> Self {
        Self::new(
            "mcp.approval_rejected",
            "用户已拒绝本次操作",
            "Operation rejected by user",
            false,
        )
    }

    /// `mcp.approval_timeout`
    #[must_use]
    pub fn approval_timeout() -> Self {
        Self::new(
            "mcp.approval_timeout",
            "等待用户审批超时，操作已自动取消",
            "User approval timed out; operation cancelled",
            true,
        )
    }

    /// `mcp.secret_forbidden`
    #[must_use]
    pub fn secret_forbidden() -> Self {
        Self::new(
            "mcp.secret_forbidden",
            "检测到明文密钥或敏感凭据，已阻止落盘",
            "Plaintext secret or credential detected and blocked",
            false,
        )
        .with_hint("Use ${env.VAR_NAME}, ${vars.set.key}, or OS Keychain references instead.")
    }

    /// `mcp.wait_limit_exceeded`
    #[must_use]
    pub fn wait_limit_exceeded(max_waiters: usize) -> Self {
        Self::new(
            "mcp.wait_limit_exceeded",
            format!("并发等流数量已达上限（最多 {max_waiters} 个）"),
            format!("Maximum concurrent capture_wait_flow waiters reached ({max_waiters})"),
            true,
        )
    }

    /// `mcp.wait_timeout`
    #[must_use]
    pub fn wait_timeout() -> Self {
        Self::new(
            "mcp.wait_timeout",
            "等待匹配抓包记录超时",
            "Timed out waiting for matching captured flow",
            true,
        )
    }

    /// `mcp.outbound_blocked`
    #[must_use]
    pub fn outbound_blocked(detail_zh: impl Into<String>, detail_en: impl Into<String>) -> Self {
        Self::new("mcp.outbound_blocked", detail_zh, detail_en, false)
    }

    /// `mcp.invalid_operation_ref`
    #[must_use]
    pub fn invalid_operation_ref(
        detail_zh: impl Into<String>,
        detail_en: impl Into<String>,
    ) -> Self {
        Self::new("mcp.invalid_operation_ref", detail_zh, detail_en, false)
    }

    /// `mcp.undo_conflict`
    #[must_use]
    pub fn undo_conflict(detail_zh: impl Into<String>, detail_en: impl Into<String>) -> Self {
        Self::new("mcp.undo_conflict", detail_zh, detail_en, false)
    }

    /// `mcp.internal_error`
    #[must_use]
    pub fn internal_error() -> Self {
        Self::new(
            "mcp.internal_error",
            "服务内部错误，请查看脱敏运行日志",
            "Internal error; inspect redacted runtime logs",
            true,
        )
    }
}

/// Standardized structured payload returned by successful MCP tool invocations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct McpToolOutput {
    /// Always `true` on success envelopes.
    pub ok: bool,
    /// Primary JSON payload.
    pub data: Value,
    /// Non-fatal warnings (e.g. broadcast lag, truncation, deprecation notice).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Optional correlation ID for tracing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl McpToolOutput {
    /// Wraps a JSON value into a successful [`CallToolResult`].
    #[must_use]
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data,
            warnings: Vec::new(),
            request_id: None,
        }
    }

    /// Attaches non-fatal warnings to the output envelope.
    #[must_use]
    pub fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    /// Attaches a correlation request ID.
    #[must_use]
    pub fn with_request_id(mut self, request_id: Option<String>) -> Self {
        self.request_id = request_id;
        self
    }

    /// Converts into an MCP `CallToolResult`.
    #[must_use]
    pub fn into_call_tool_result(&self) -> CallToolResult {
        let structured = serde_json::to_value(self).unwrap_or_else(|_| json!({ "ok": true }));
        let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_owned());
        CallToolResult {
            content: vec![McpContentBlock::text(text)],
            structured_content: Some(structured),
            is_error: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_payload_renders_structured_call_tool_result() {
        let err = McpErrorPayload::conflict_digest("摘要不匹配", "Digest mismatch");
        let res = err.into_call_tool_result();
        assert!(res.is_error);
        let structured = res.structured_content.expect("structured error");
        assert_eq!(structured["code"], "mcp.conflict_digest");
        assert_eq!(structured["retryable"], true);
        assert!(res.content[0].text.as_deref().unwrap_or("").contains("mcp.conflict_digest"));
    }

    #[test]
    fn tool_output_includes_warnings_and_request_id() {
        let out = McpToolOutput::ok(json!({ "matched": false }))
            .with_warnings(vec!["lagged 3 events".to_owned()])
            .with_request_id(Some("req-1".to_owned()));
        let res = out.into_call_tool_result();
        assert!(!res.is_error);
        let structured = res.structured_content.expect("structured ok");
        assert_eq!(structured["ok"], true);
        assert_eq!(structured["warnings"][0], "lagged 3 events");
        assert_eq!(structured["request_id"], "req-1");
    }
}
