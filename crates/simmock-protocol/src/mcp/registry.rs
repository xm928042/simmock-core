//! Declarative MCP domain registry, capability manifest, and profile-based tool filtering.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::mcp::wire::{McpToolAnnotations, McpToolDefinition};

/// Host runtime exposing the MCP interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpHostKind {
    /// Team collaboration server (`simmock-server`).
    Server,
    /// Local-first desktop workbench (`mengdeck`).
    Desktop,
}

/// Risk tier governing authentication, approval, and audit persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpToolRisk {
    /// Read-only metadata, logs, or catalog lookups.
    L0Read,
    /// Pure in-memory compute (validation, preview, match diagnosis, diff).
    L1Compute,
    /// Controlled two-phase reversible mutation (`change_plan`/`change_apply`/`change_undo`).
    L2Write,
    /// Side-effecting execution (`debug_send`, `bank_execute`, `load_control`, `sync_execute`, etc.).
    L3Exec,
}

/// Declares which host(s) support a domain or tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpHostSupport {
    /// Symmetric across both Server and Desktop.
    Both,
    /// Available on `simmock-server` only.
    ServerOnly,
    /// Available on `mengdeck` Desktop only.
    DesktopOnly,
}

impl McpHostSupport {
    /// Returns `true` when this support marker includes `host`.
    #[must_use]
    pub const fn supports(self, host: McpHostKind) -> bool {
        matches!(
            (self, host),
            (Self::Both, _) | (Self::ServerOnly, McpHostKind::Server) | (Self::DesktopOnly, McpHostKind::Desktop)
        )
    }
}

/// Active write-approval policy advertised by `simmock_capabilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpWritePolicy {
    /// Write tools disabled.
    Disabled,
    /// Server two-phase plan/ticket + optimistic lock (with destructive writes gated by server config).
    PlanConfirm,
    /// Desktop GUI approval modal required for every write.
    GuiApproval,
    /// Desktop GUI approval modal, with explicit pure-additive session allowlist enabled.
    GuiApprovalSessionNonDestructive,
}

/// Preset domain profile controlling exposed MCP tool subsets to keep context lean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpDomainProfile {
    /// Safe read-only & pure-compute subset (18 core tools).
    Readonly,
    /// Default balanced engineering subset (19 core tools).
    AssistantCore,
    /// Desktop capture-to-mock workflow subset (22 tools).
    CaptureDebug,
    /// All tools supported by the active host (Server: 26, Desktop: 37).
    Full,
    /// Custom comma-separated domain allowlist.
    #[serde(untagged)]
    Custom(Vec<String>),
}

impl McpDomainProfile {
    /// Parses a header or config string into a [`McpDomainProfile`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "" | "assistant-core" | "assistant_core" => Self::AssistantCore,
            "readonly" | "read-only" => Self::Readonly,
            "capture-debug" | "capture_debug" => Self::CaptureDebug,
            "full" => Self::Full,
            _ => {
                let domains = trimmed
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>();
                if domains.is_empty() {
                    Self::AssistantCore
                } else {
                    Self::Custom(domains)
                }
            }
        }
    }
}

/// Declarative descriptor for a single canonical MCP tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct McpToolDescriptor {
    /// Canonical snake_case tool identifier.
    pub name: String,
    /// Owning domain identifier.
    pub domain: String,
    /// Risk tier.
    pub risk: McpToolRisk,
    /// Host support scope.
    pub host_support: McpHostSupport,
    /// Simplified Chinese display title.
    pub title_zh: String,
    /// English display title.
    pub title_en: String,
    /// LLM-facing tool description.
    pub description: String,
    /// JSON Schema for tool arguments.
    pub input_schema: Value,
    /// Marks destructive operations (`destructiveHint: true`).
    #[serde(default)]
    pub destructive: bool,
    /// Marks deprecated tools kept for backwards compatibility.
    #[serde(default)]
    pub deprecated: bool,
}

impl McpToolDescriptor {
    /// Converts this descriptor into the MCP wire [`McpToolDefinition`].
    #[must_use]
    pub fn to_wire_definition(&self) -> McpToolDefinition {
        let read_only = matches!(self.risk, McpToolRisk::L0Read | McpToolRisk::L1Compute);
        McpToolDefinition {
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
            annotations: Some(McpToolAnnotations {
                read_only_hint: Some(read_only),
                destructive_hint: Some(self.destructive),
                idempotent_hint: Some(read_only),
                open_world_hint: Some(matches!(self.risk, McpToolRisk::L3Exec)),
            }),
        }
    }
}

/// Declarative metadata for a logical MCP domain module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct McpDomainSpec {
    /// Domain identifier (e.g. `meta`, `project`, `api`, `template`, `capture`).
    pub id: String,
    /// Simplified Chinese name.
    pub display_name_zh: String,
    /// English name.
    pub display_name_en: String,
    /// Host support scope.
    pub host_support: McpHostSupport,
    /// Tools owned by this domain.
    pub tools: Vec<McpToolDescriptor>,
    /// Resource URIs provided by this domain.
    #[serde(default)]
    pub resource_uris: Vec<String>,
}

/// Runtime manifest returned by `simmock_capabilities`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityManifest {
    /// Host runtime kind.
    pub host_kind: McpHostKind,
    /// Active MCP protocol version.
    pub protocol_version: String,
    /// Domains currently enabled for this caller.
    pub supported_domains: Vec<String>,
    /// `OperationSpec` variant tags currently permitted on this host.
    pub supported_operations: Vec<String>,
    /// Effective write-approval policy.
    pub write_policy: McpWritePolicy,
    /// Summary of caller auth scope (`viewer`, `member`, `smp:read`, `desktop_local`, etc.).
    pub auth_scope: String,
    /// Optional active project or workspace context (never contains secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_context: Option<Value>,
    /// Active body byte limit.
    pub max_body_bytes: usize,
    /// Non-fatal capability warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn tool(
    name: &str,
    domain: &str,
    risk: McpToolRisk,
    host_support: McpHostSupport,
    title_zh: &str,
    title_en: &str,
    description: &str,
    destructive: bool,
) -> McpToolDescriptor {
    McpToolDescriptor {
        name: name.to_owned(),
        domain: domain.to_owned(),
        risk,
        host_support,
        title_zh: title_zh.to_owned(),
        title_en: title_en.to_owned(),
        description: description.to_owned(),
        input_schema: json!({ "type": "object", "additionalProperties": true }),
        destructive,
        deprecated: false,
    }
}

/// Returns the canonical SimMock MCP domain registry (23 shared core + 14 Desktop + 3 Server).
#[must_use]
pub fn canonical_mcp_domains() -> Vec<McpDomainSpec> {
    vec![
        McpDomainSpec {
            id: "meta".to_owned(),
            display_name_zh: "能力元信息".to_owned(),
            display_name_en: "Capabilities".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![tool(
                "simmock_capabilities",
                "meta",
                McpToolRisk::L0Read,
                McpHostSupport::Both,
                "查询 MCP 能力清单",
                "Inspect MCP capabilities",
                "Return host kind, protocol version, enabled domains, supported operations, and write policy.",
                false,
            )],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "project".to_owned(),
            display_name_zh: "项目与工作区".to_owned(),
            display_name_en: "Projects & Workspaces".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("project_list", "project", McpToolRisk::L0Read, McpHostSupport::Both, "列出项目/工作区", "List projects/workspaces", "List accessible projects or local workspaces and personal domain summary.", false),
                tool("project_overview", "project", McpToolRisk::L0Read, McpHostSupport::Both, "项目概览", "Project overview", "Fetch directory tree, API counts, non-secret environment names, and assets summary.", false),
                tool("project_search", "project", McpToolRisk::L0Read, McpHostSupport::Both, "检索项目资产", "Search project assets", "Search APIs, examples, directories, and documentation inside scope.", false),
                tool("project_assets_list", "project", McpToolRisk::L0Read, McpHostSupport::Both, "列出资产元数据", "List asset metadata", "List proto, CSV, and registered asset metadata without binary blobs.", false),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "api".to_owned(),
            display_name_zh: "接口与示例".to_owned(),
            display_name_en: "APIs & Stubs".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("api_get", "api", McpToolRisk::L0Read, McpHostSupport::Both, "查询接口详情", "Get API detail", "Fetch API definition and configured stub examples.", false),
                tool("api_versions_list", "api", McpToolRisk::L0Read, McpHostSupport::Both, "查询示例版本", "List example versions", "List snapshot history for an example stub to support rollback.", false),
                tool("api_import_preview", "api", McpToolRisk::L1Compute, McpHostSupport::Both, "预演导入规范", "Preview spec import", "Parse OpenAPI/Postman/cURL/HAR/Proto/Websocat without writing state.", false),
                tool("api_export", "api", McpToolRisk::L0Read, McpHostSupport::Both, "导出脱敏规范", "Export redacted spec", "Export APIs to OpenAPI/Postman/cURL/Native JSON with secrets redacted.", false),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "template".to_owned(),
            display_name_zh: "模板与匹配诊断".to_owned(),
            display_name_en: "Templates & Match Explain".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("template_validate", "template", McpToolRisk::L1Compute, McpHostSupport::Both, "校验模板语法", "Validate template", "Validate template expressions, duplicate JSON keys, and sandbox rules.", false),
                tool("template_preview", "template", McpToolRisk::L1Compute, McpHostSupport::Both, "预览模板渲染", "Preview template", "Render a template against mock context within sandbox budgets.", false),
                tool("template_explain_match", "template", McpToolRisk::L1Compute, McpHostSupport::Both, "诊断匹配失败", "Explain match failure", "Diagnose route and stub match failures offline with zero value leakage.", false),
                tool("template_templatize", "template", McpToolRisk::L1Compute, McpHostSupport::Both, "样本模板化", "Templatize sample", "Convert a sample payload into a dynamic Faker/conditional template.", false),
                tool("template_schema_diff", "template", McpToolRisk::L1Compute, McpHostSupport::Both, "契约差异检查", "Schema diff", "Compare JSON payloads or schemas for breaking changes.", false),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "bank".to_owned(),
            display_name_zh: "数据银行".to_owned(),
            display_name_en: "Data Bank".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("bank_inspect", "bank", McpToolRisk::L0Read, McpHostSupport::Both, "查看数据银行", "Inspect data bank", "List datasource metadata (no passwords), non-secret variable sets, and operations.", false),
                tool("bank_execute", "bank", McpToolRisk::L3Exec, McpHostSupport::Both, "执行数据银行操作", "Execute bank operation", "Run a saved bank operation subject to OutboundPolicy and host approval.", true),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "logs".to_owned(),
            display_name_zh: "网关日志诊断".to_owned(),
            display_name_en: "Gateway Logs".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("logs_query", "logs", McpToolRisk::L0Read, McpHostSupport::Both, "查询网关日志", "Query gateway logs", "Query redacted mock gateway request logs wrapped as untrusted content.", false),
                tool("logs_inspect_request", "logs", McpToolRisk::L1Compute, McpHostSupport::Both, "复演单条日志", "Inspect request log", "Replay offline matching diagnostics for a single logged request.", false),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "debug".to_owned(),
            display_name_zh: "多协议调试试发".to_owned(),
            display_name_en: "Protocol Debug Send".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![tool(
                "debug_send",
                "debug",
                McpToolRisk::L3Exec,
                McpHostSupport::Both,
                "试发多协议请求",
                "Send debug request",
                "Execute HTTP, GraphQL, SSE, gRPC, or one-shot WS request under host OutboundPolicy.",
                false,
            )],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "change".to_owned(),
            display_name_zh: "统一变更引擎".to_owned(),
            display_name_en: "Change Engine".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![
                tool("change_plan", "change", McpToolRisk::L2Write, McpHostSupport::Both, "预演变更计划", "Plan changes", "Validate OperationSpec batch, scan secrets, compute diff and optimistic digests.", false),
                tool("change_apply", "change", McpToolRisk::L2Write, McpHostSupport::Both, "提交变更计划", "Apply planned changes", "Apply a planned change batch after ticket/GUI verification with atomic audit.", true),
                tool("change_undo", "change", McpToolRisk::L2Write, McpHostSupport::Both, "撤销已提交变更", "Undo applied change", "Revert a previously applied change batch and record compensating audit.", true),
            ],
            resource_uris: vec!["simmock://schema/operations/{domain}".to_owned()],
        },
        McpDomainSpec {
            id: "docs".to_owned(),
            display_name_zh: "手册与语法知识".to_owned(),
            display_name_en: "Docs & Guides".to_owned(),
            host_support: McpHostSupport::Both,
            tools: vec![tool(
                "manual_search",
                "docs",
                McpToolRisk::L0Read,
                McpHostSupport::Both,
                "检索用户手册",
                "Search manual",
                "Search SimMock user manual sections and return citations.",
                false,
            )],
            resource_uris: vec![
                "simmock://guides/llms".to_owned(),
                "simmock://guides/llms-full".to_owned(),
                "simmock://guides/protocol/{kind}".to_owned(),
                "simmock://catalog/template-functions".to_owned(),
                "simmock://catalog/faker-methods".to_owned(),
            ],
        },
        // Desktop-only domains (14 tools)
        McpDomainSpec {
            id: "capture".to_owned(),
            display_name_zh: "抓包代理".to_owned(),
            display_name_en: "Traffic Capture".to_owned(),
            host_support: McpHostSupport::DesktopOnly,
            tools: vec![
                tool("capture_status", "capture", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "抓包状态", "Capture status", "Return proxy port, upstream mode, CA trust state, and entry count.", false),
                tool("capture_list_flows", "capture", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "列出抓包流量", "List captured flows", "List captured flows filtered by host, path, method, status, or app.", false),
                tool("capture_get_flow", "capture", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "查看抓包详情", "Get captured flow", "Inspect redacted flow details fenced as untrusted content; bodies gated by include_bodies.", false),
                tool("capture_wait_flow", "capture", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "阻塞等待新抓包", "Wait for captured flow", "Wait up to 60s for a matching newly captured flow (max 4 concurrent waiters).", false),
                tool("capture_decode_grpc", "capture", McpToolRisk::L1Compute, McpHostSupport::DesktopOnly, "解码 gRPC 抓包", "Decode gRPC flow", "Decode a captured gRPC entry using workspace .proto assets.", false),
                tool("capture_list_rewrite_rules", "capture", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "列出重写规则", "List rewrite rules", "List configured rewrite and MapLocalMock rules.", false),
                tool("capture_replay", "capture", McpToolRisk::L3Exec, McpHostSupport::DesktopOnly, "重放抓包请求", "Replay captured flow", "Replay a captured request under DesktopLocalPolicy.", false),
            ],
            resource_uris: vec!["mengdeck://workspace/current".to_owned()],
        },
        McpDomainSpec {
            id: "gateway".to_owned(),
            display_name_zh: "本地 Mock 网关".to_owned(),
            display_name_en: "Local Mock Gateway".to_owned(),
            host_support: McpHostSupport::DesktopOnly,
            tools: vec![tool("gateway_control", "gateway", McpToolRisk::L3Exec, McpHostSupport::DesktopOnly, "控制本地网关", "Control local gateway", "Start, stop, or toggle project mounting on the local unified mock gateway.", true)],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "scenario".to_owned(),
            display_name_zh: "三段式场景".to_owned(),
            display_name_en: "Scenarios".to_owned(),
            host_support: McpHostSupport::DesktopOnly,
            tools: vec![tool("scenario_run", "scenario", McpToolRisk::L3Exec, McpHostSupport::DesktopOnly, "运行场景回归", "Run scenario", "Execute a setup/main/teardown scenario and return assertion results.", true)],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "load".to_owned(),
            display_name_zh: "本地压测".to_owned(),
            display_name_en: "Load Testing".to_owned(),
            host_support: McpHostSupport::DesktopOnly,
            tools: vec![
                tool("load_control", "load", McpToolRisk::L3Exec, McpHostSupport::DesktopOnly, "启停隔离压测", "Control load test", "Start or stop an isolated simmock-cli worker load test (non-loopback requires GUI approval).", true),
                tool("load_report_query", "load", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "查询压测报告", "Query load reports", "List or inspect local archived load test reports.", false),
                tool("load_report_compare", "load", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "对比压测报告", "Compare load reports", "Compare two load test reports for latency and SLA regressions.", false),
            ],
            resource_uris: Vec::new(),
        },
        McpDomainSpec {
            id: "sync".to_owned(),
            display_name_zh: "双轨双向同步".to_owned(),
            display_name_en: "Dual-Track Sync".to_owned(),
            host_support: McpHostSupport::DesktopOnly,
            tools: vec![
                tool("sync_plan", "sync", McpToolRisk::L0Read, McpHostSupport::DesktopOnly, "查看同步差异", "Compute sync plan", "Run three-way canonical hash diff without uploading local-scope envs.", false),
                tool("sync_execute", "sync", McpToolRisk::L3Exec, McpHostSupport::DesktopOnly, "执行同步拉推", "Execute sync", "Pull or push approved sync changes (never uploads scope='local' environments).", true),
            ],
            resource_uris: Vec::new(),
        },
        // Server-only domain (3 tools)
        McpDomainSpec {
            id: "team".to_owned(),
            display_name_zh: "团队治理与审计".to_owned(),
            display_name_en: "Team Governance".to_owned(),
            host_support: McpHostSupport::ServerOnly,
            tools: vec![
                tool("audit_logs_query", "team", McpToolRisk::L0Read, McpHostSupport::ServerOnly, "查询项目审计日志", "Query project audit logs", "Read-only query of project audit logs (Admin/Owner only; no raw ciphertext or restore/delete).", false),
                tool("comments_list", "team", McpToolRisk::L0Read, McpHostSupport::ServerOnly, "列出项目评论", "List project comments", "List collaborative review comments inside a project.", false),
                tool("comment_create", "team", McpToolRisk::L2Write, McpHostSupport::ServerOnly, "发表项目评论", "Create project comment", "Post a diagnostic or review comment in a project (Member+).", false),
            ],
            resource_uris: Vec::new(),
        },
    ]
}

const READONLY_TOOLS: &[&str] = &[
    "simmock_capabilities",
    "project_list",
    "project_overview",
    "project_search",
    "project_assets_list",
    "api_get",
    "api_versions_list",
    "api_import_preview",
    "api_export",
    "template_validate",
    "template_preview",
    "template_explain_match",
    "template_templatize",
    "template_schema_diff",
    "bank_inspect",
    "logs_query",
    "logs_inspect_request",
    "manual_search",
];

const ASSISTANT_CORE_TOOLS: &[&str] = &[
    "simmock_capabilities",
    "project_list",
    "project_overview",
    "project_search",
    "project_assets_list",
    "api_get",
    "api_versions_list",
    "template_validate",
    "template_preview",
    "template_explain_match",
    "template_templatize",
    "bank_inspect",
    "logs_query",
    "logs_inspect_request",
    "manual_search",
    "change_plan",
    "change_apply",
    "change_undo",
    "debug_send",
];

const CAPTURE_DEBUG_TOOLS: &[&str] = &[
    "simmock_capabilities",
    "project_overview",
    "api_get",
    "template_validate",
    "template_explain_match",
    "template_templatize",
    "template_schema_diff",
    "logs_query",
    "logs_inspect_request",
    "debug_send",
    "change_plan",
    "change_apply",
    "change_undo",
    "capture_status",
    "capture_list_flows",
    "capture_get_flow",
    "capture_wait_flow",
    "capture_decode_grpc",
    "capture_list_rewrite_rules",
    "capture_replay",
    "manual_search",
    "bank_inspect",
];

/// Filters canonical tools for a host, domain profile, and write/exec permission flag.
#[must_use]
pub fn filter_tools_for_profile(
    domains: &[McpDomainSpec],
    host: McpHostKind,
    profile: &McpDomainProfile,
    write_enabled: bool,
) -> Vec<McpToolDescriptor> {
    let custom_domains: Option<BTreeSet<String>> = match profile {
        McpDomainProfile::Custom(list) => Some(list.iter().map(|s| s.to_ascii_lowercase()).collect()),
        _ => None,
    };

    let mut out = Vec::new();
    for domain in domains {
        if !domain.host_support.supports(host) {
            continue;
        }
        if let Some(allowed_domains) = &custom_domains {
            if !allowed_domains.contains(&domain.id.to_ascii_lowercase()) {
                continue;
            }
        }
        for t in &domain.tools {
            if !t.host_support.supports(host) {
                continue;
            }
            if !write_enabled && matches!(t.risk, McpToolRisk::L2Write | McpToolRisk::L3Exec) {
                continue;
            }
            let allowed_by_profile = match profile {
                McpDomainProfile::Readonly => READONLY_TOOLS.contains(&t.name.as_str()),
                McpDomainProfile::AssistantCore => ASSISTANT_CORE_TOOLS.contains(&t.name.as_str()),
                McpDomainProfile::CaptureDebug => CAPTURE_DEBUG_TOOLS.contains(&t.name.as_str()),
                McpDomainProfile::Full | McpDomainProfile::Custom(_) => true,
            };
            if allowed_by_profile {
                out.push(t.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_profile_tool_counts_match_architecture_spec() {
        let domains = canonical_mcp_domains();
        let readonly_server = filter_tools_for_profile(&domains, McpHostKind::Server, &McpDomainProfile::Readonly, true);
        let readonly_desktop = filter_tools_for_profile(&domains, McpHostKind::Desktop, &McpDomainProfile::Readonly, true);
        assert_eq!(readonly_server.len(), 18);
        assert_eq!(readonly_desktop.len(), 18);

        let core_server = filter_tools_for_profile(&domains, McpHostKind::Server, &McpDomainProfile::AssistantCore, true);
        let core_desktop = filter_tools_for_profile(&domains, McpHostKind::Desktop, &McpDomainProfile::AssistantCore, true);
        assert_eq!(core_server.len(), 19);
        assert_eq!(core_desktop.len(), 19);

        let capture_debug = filter_tools_for_profile(&domains, McpHostKind::Desktop, &McpDomainProfile::CaptureDebug, true);
        assert_eq!(capture_debug.len(), 22);

        let full_server = filter_tools_for_profile(&domains, McpHostKind::Server, &McpDomainProfile::Full, true);
        let full_desktop = filter_tools_for_profile(&domains, McpHostKind::Desktop, &McpDomainProfile::Full, true);
        assert_eq!(full_server.len(), 26);
        assert_eq!(full_desktop.len(), 37);

        let ro_no_write = filter_tools_for_profile(&domains, McpHostKind::Server, &McpDomainProfile::Full, false);
        assert!(ro_no_write.iter().all(|t| matches!(t.risk, McpToolRisk::L0Read | McpToolRisk::L1Compute)));
    }
}
