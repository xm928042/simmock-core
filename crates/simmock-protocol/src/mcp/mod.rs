//! Shared Model Context Protocol (MCP) contracts for SimMock Server and MengDeck.
//!
//! Keeps strictly inside `simmock-protocol` so the workspace preserves its 6-crate topology.

pub mod envelope;
pub mod operations;
pub mod redact;
pub mod registry;
pub mod wire;

pub use envelope::{McpCallMeta, McpChannel, McpErrorPayload, McpToolOutput};
pub use operations::{
    validate_operation_graph, ApiMutationPatch, ApiMutationSpec, AssetTextKind,
    BankOpMutationPatch, BankOpMutationSpec, ChangeApplyRequest, ChangeApplyResult,
    ChangePlanRequest, ChangePlanResult, ChangeUndoRequest, ChangeUndoResult,
    ExampleMutationPatch, ExampleMutationSpec, OperationDiffSummary, OperationSpec,
    PlannedOperation, RewriteRuleMutationSpec, VariableTargetScope, MCP_MAX_OPERATIONS_PER_PLAN,
};
pub use redact::{
    redact_mcp_headers, redact_mcp_text, redact_mcp_value, scan_forbidden_secrets,
    scan_operation_secrets, wrap_untrusted_content, RedactOptions, SecretViolation,
};
pub use registry::{
    canonical_mcp_domains, filter_tools_for_profile, CapabilityManifest, McpDomainProfile,
    McpDomainSpec, McpHostKind, McpHostSupport, McpToolDescriptor, McpToolRisk, McpWritePolicy,
};
pub use wire::{
    negotiate_protocol_version, parse_jsonrpc_body, preflight_json_depth, CallToolParams,
    CallToolResult, GetPromptParams, GetPromptResult, InitializeClientInfo, InitializeParams,
    InitializeResult, JsonRpcError, JsonRpcId, JsonRpcInbound, JsonRpcRequest, JsonRpcResponse,
    McpContentBlock, McpPromptArgument, McpPromptDefinition, McpPromptMessage,
    McpResourceContent, McpResourceDefinition, McpServerCapabilities, McpServerInfo,
    McpToolAnnotations, McpToolDefinition, ReadResourceParams, ReadResourceResult,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_PAYLOAD_TOO_LARGE,
};

/// Unversioned Streamable HTTP endpoint path exposed by both Server and Desktop hosts.
pub const MCP_ENDPOINT_PATH: &str = "/mcp";

/// Default negotiated MCP protocol revision.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Supported MCP protocol revisions ordered from oldest default to newest.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2025-06-18"];

/// Maximum HTTP request body size accepted on `/mcp` (1 MiB).
pub const MCP_MAX_BODY_BYTES: usize = 1_048_576;

/// Maximum JSON container nesting depth permitted before `serde_json` parsing.
pub const MCP_MAX_JSON_DEPTH: usize = 64;

/// Maximum number of entries allowed inside a single JSON-RPC 2.0 batch request.
pub const MCP_MAX_BATCH_SIZE: usize = 16;

/// Default maximum byte length returned per truncated text field in MCP outputs.
pub const MCP_DEFAULT_MAX_TEXT_BYTES: usize = 16_384;
