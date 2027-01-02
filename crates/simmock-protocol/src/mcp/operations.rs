//! Unified strongly-typed write operations (`OperationSpec`) and change-plan graph validation.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mcp::envelope::McpErrorPayload;
use crate::model::{BankOperationType, ExtractRuleSpec, LoadPlanSpec, ProtocolKind, ScenarioSpec};

/// Target scope for variable upsert/delete operations (secret keys are always forbidden).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VariableTargetScope {
    /// Non-secret project environment variable slot.
    ProjectEnv { env_slug: String },
    /// Non-secret Data Bank variable set slot.
    BankSet { set_slug: String },
    /// Non-secret Desktop personal environment slot.
    PersonalEnv { env_slug: String },
}

/// Supported text-based or URL asset kinds (`32 MiB` binary blobs are excluded from MCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssetTextKind {
    /// `.proto` schema definition text.
    Proto,
    /// Small CSV parameterization text.
    Csv,
    /// External `http`/`https` URL validated by host `OutboundPolicy`.
    ExternalUrl,
}

/// Creation payload for [`OperationSpec::CreateApi`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiMutationSpec {
    pub name: String,
    pub protocol: ProtocolKind,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql_operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_method: Option<String>,
}

/// Partial update payload for [`OperationSpec::UpdateApi`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApiMutationPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Creation payload for [`OperationSpec::CreateExample`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExampleMutationSpec {
    pub name: String,
    pub status_code: u16,
    pub match_mode: String,
    #[serde(default)]
    pub match_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub match_query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_body: Option<Value>,
    #[serde(default)]
    pub match_path_params: BTreeMap<String, String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    pub response_body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
}

/// Partial update payload for [`OperationSpec::UpdateExample`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExampleMutationPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_headers: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_query: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
}

/// Creation payload for [`OperationSpec::CreateBankOperation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BankOpMutationSpec {
    pub set_slug: String,
    pub key: String,
    pub name: String,
    pub datasource_key: String,
    pub op_type: BankOperationType,
    pub statement: String,
    pub read_only: bool,
    #[serde(default)]
    pub extract_rules: Vec<ExtractRuleSpec>,
}

/// Partial update payload for [`OperationSpec::UpdateBankOperation`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BankOpMutationPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_rules: Option<Vec<ExtractRuleSpec>>,
}

/// Strongly-typed rewrite / MapLocalMock rule mutation for Desktop capture proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RewriteRuleMutationSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub enabled: bool,
    pub host_pattern: String,
    pub path_pattern: String,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mock_project_code: Option<String>,
}

/// Canonical tagged enum of ALL mutable operations exposed through `change_plan` / `change_apply`.
///
/// NOTE: `DeleteProject` is permanently excluded by policy to prevent accidental total loss.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OperationSpec {
    CreateProject {
        code: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    UpdateProject {
        project_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    CreateDirectory {
        project_ref: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_id: Option<String>,
    },
    UpdateDirectory {
        project_ref: String,
        directory_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_id: Option<String>,
    },
    DeleteDirectory {
        project_ref: String,
        directory_id: String,
    },
    CreateApi {
        project_ref: String,
        spec: Box<ApiMutationSpec>,
    },
    UpdateApi {
        project_ref: String,
        api_id: String,
        patch: Box<ApiMutationPatch>,
    },
    DeleteApi {
        project_ref: String,
        api_id: String,
    },
    CreateExample {
        project_ref: String,
        api_id: String,
        spec: Box<ExampleMutationSpec>,
    },
    UpdateExample {
        project_ref: String,
        example_id: String,
        patch: Box<ExampleMutationPatch>,
    },
    DeleteExample {
        project_ref: String,
        example_id: String,
    },
    RollbackExampleVersion {
        project_ref: String,
        example_id: String,
        version_no: i64,
    },
    CreateBankOperation {
        project_ref: String,
        spec: Box<BankOpMutationSpec>,
    },
    UpdateBankOperation {
        project_ref: String,
        operation_id: String,
        patch: Box<BankOpMutationPatch>,
    },
    DeleteBankOperation {
        project_ref: String,
        operation_id: String,
    },
    UpsertVariable {
        project_ref: String,
        scope: VariableTargetScope,
        key: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    DeleteVariable {
        project_ref: String,
        scope: VariableTargetScope,
        key: String,
    },
    RegisterAssetTextOrUrl {
        project_ref: String,
        kind: AssetTextKind,
        name: String,
        content_or_url: String,
    },
    ImportSpec {
        project_ref: String,
        format: String,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_directory: Option<String>,
    },
    LogToExample {
        project_ref: String,
        log_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_id: Option<String>,
        name: String,
        #[serde(default)]
        templatize: bool,
    },
    // Desktop-only extensions
    SaveRewriteRule {
        rule: Box<RewriteRuleMutationSpec>,
    },
    DeleteRewriteRule {
        rule_id: String,
    },
    CaptureToMock {
        workspace_id: String,
        flow_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_id: Option<String>,
        name: String,
        #[serde(default)]
        templatize: bool,
    },
    SaveScenario {
        workspace_id: String,
        scenario: Box<ScenarioSpec>,
    },
    SaveLoadPlan {
        workspace_id: String,
        plan: Box<LoadPlanSpec>,
    },
}

impl OperationSpec {
    /// Explicit allowlist of pure-additive local operations eligible for Desktop session auto-approve.
    ///
    /// Every other variant (updates, overwrites, rollbacks, imports, deletes, variables, rewrites,
    /// assets, capture-to-mock, scenarios, load plans) MUST always prompt the user via GUI modal.
    #[must_use]
    pub const fn is_pure_additive_desktop_op(&self) -> bool {
        matches!(
            self,
            Self::CreateDirectory { .. } | Self::CreateApi { .. } | Self::CreateExample { .. }
        )
    }

    /// Returns `true` when this operation deletes, rolls back, or bulk-overwrites existing state.
    ///
    /// NOTE: Hosts enforcing strict non-overwrite defaults (e.g. Desktop session auto-approve or
    /// Server `mcp.allow_destructive_writes = false`) should gate on `!is_pure_additive_desktop_op()`
    /// rather than only `is_destructive()`, because updates/upserts/rewrites also overwrite state.
    #[must_use]
    pub const fn is_destructive(&self) -> bool {
        matches!(
            self,
            Self::DeleteDirectory { .. }
                | Self::DeleteApi { .. }
                | Self::DeleteExample { .. }
                | Self::DeleteBankOperation { .. }
                | Self::DeleteVariable { .. }
                | Self::DeleteRewriteRule { .. }
                | Self::RollbackExampleVersion { .. }
                | Self::ImportSpec { .. }
        )
    }
}

/// Single keyed step inside a [`ChangePlanRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlannedOperation {
    /// Unique lowercase identifier (`^[a-z][a-z0-9_]{0,31}$`) usable in `$step.<key>.id`.
    pub step_key: String,
    /// Strongly-typed operation payload.
    pub op: OperationSpec,
}

/// Human/LLM-readable diff summary for one planned operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OperationDiffSummary {
    pub step_key: String,
    pub op_name: String,
    pub target_summary: String,
    pub destructive: bool,
    pub pure_additive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_preview: Option<Value>,
}

/// Request payload for `change_plan`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChangePlanRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub operations: Vec<PlannedOperation>,
}

/// Response payload for `change_plan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChangePlanResult {
    pub plan_id: String,
    /// Server-side lock ticket (TOCTOU/optimistic-lock ticket; NOT human Prompt-Injection approval).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
    pub expires_in_secs: u64,
    pub expected_digest: String,
    pub diffs: Vec<OperationDiffSummary>,
    pub requires_gui_approval: bool,
}

/// Request payload for `change_apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeApplyRequest {
    pub plan_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
}

/// Response payload for `change_apply`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeApplyResult {
    pub action_id: String,
    pub plan_id: String,
    pub applied_count: usize,
    pub created_ids: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_ref_id: Option<String>,
}

/// Request payload for `change_undo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeUndoRequest {
    pub action_id: String,
}

/// Response payload for `change_undo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeUndoResult {
    pub action_id: String,
    pub undone: bool,
    pub reverted_count: usize,
}

/// Maximum number of operations allowed inside a single `change_plan` request.
pub const MCP_MAX_OPERATIONS_PER_PLAN: usize = 64;

fn step_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_]{0,31}$").expect("valid step_key regex"))
}

fn step_ref_exact_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\$step\.([A-Za-z0-9_-]+)\.id$").expect("valid step_ref regex"))
}

fn push_step_ref<'a>(val: &'a str, out: &mut Vec<&'a str>) {
    if val.starts_with("$step.") {
        out.push(val);
    }
}

fn push_opt_step_ref<'a>(opt: &'a Option<String>, out: &mut Vec<&'a str>) {
    if let Some(val) = opt.as_deref() {
        push_step_ref(val, out);
    }
}

/// Extracts `$step.<key>.id` references ONLY from dedicated ID-reference fields so literal text
/// inside `description`, `ImportSpec.content`, or `response_body` never causes false positives.
fn collect_id_field_step_refs(op: &OperationSpec) -> Vec<&str> {
    let mut refs: Vec<&str> = Vec::new();
    match op {
        OperationSpec::CreateDirectory { parent_id, .. } => push_opt_step_ref(parent_id, &mut refs),
        OperationSpec::UpdateDirectory {
            directory_id,
            parent_id,
            ..
        } => {
            push_step_ref(directory_id, &mut refs);
            push_opt_step_ref(parent_id, &mut refs);
        }
        OperationSpec::DeleteDirectory { directory_id, .. } => push_step_ref(directory_id, &mut refs),
        OperationSpec::CreateApi { spec, .. } => push_opt_step_ref(&spec.directory_id, &mut refs),
        OperationSpec::UpdateApi { api_id, patch, .. } => {
            push_step_ref(api_id, &mut refs);
            push_opt_step_ref(&patch.directory_id, &mut refs);
        }
        OperationSpec::DeleteApi { api_id, .. } => push_step_ref(api_id, &mut refs),
        OperationSpec::CreateExample { api_id, .. } => push_step_ref(api_id, &mut refs),
        OperationSpec::UpdateExample { example_id, .. }
        | OperationSpec::DeleteExample { example_id, .. }
        | OperationSpec::RollbackExampleVersion { example_id, .. } => {
            push_step_ref(example_id, &mut refs);
        }
        OperationSpec::UpdateBankOperation { operation_id, .. }
        | OperationSpec::DeleteBankOperation { operation_id, .. } => {
            push_step_ref(operation_id, &mut refs);
        }
        OperationSpec::LogToExample { api_id, .. }
        | OperationSpec::CaptureToMock { api_id, .. } => push_opt_step_ref(api_id, &mut refs),
        OperationSpec::ImportSpec {
            target_directory, ..
        } => push_opt_step_ref(target_directory, &mut refs),
        OperationSpec::CreateProject { .. }
        | OperationSpec::UpdateProject { .. }
        | OperationSpec::CreateBankOperation { .. }
        | OperationSpec::UpsertVariable { .. }
        | OperationSpec::DeleteVariable { .. }
        | OperationSpec::RegisterAssetTextOrUrl { .. }
        | OperationSpec::SaveRewriteRule { .. }
        | OperationSpec::DeleteRewriteRule { .. }
        | OperationSpec::SaveScenario { .. }
        | OperationSpec::SaveLoadPlan { .. } => {}
    }
    refs
}

/// Validates step key syntax, uniqueness, plan size bounds, and strictly-prior `$step.<key>.id` references.
///
/// Returns the execution order indices (`0..ops.len()`) when valid.
pub fn validate_operation_graph(
    ops: &[PlannedOperation],
) -> Result<Vec<usize>, Box<McpErrorPayload>> {
    validate_operation_graph_inner(ops).map_err(Box::new)
}

#[allow(clippy::result_large_err)]
fn validate_operation_graph_inner(ops: &[PlannedOperation]) -> Result<Vec<usize>, McpErrorPayload> {
    if ops.is_empty() {
        return Err(McpErrorPayload::invalid_operation_ref(
            "变更计划至少需要包含 1 个操作步骤",
            "Change plan must contain at least one operation",
        ));
    }
    if ops.len() > MCP_MAX_OPERATIONS_PER_PLAN {
        return Err(McpErrorPayload::invalid_operation_ref(
            format!("单次变更计划最多支持 {MCP_MAX_OPERATIONS_PER_PLAN} 个步骤"),
            format!("Change plan exceeds maximum step count ({MCP_MAX_OPERATIONS_PER_PLAN})"),
        ));
    }

    let mut seen: HashMap<&str, usize> = HashMap::with_capacity(ops.len());
    for (idx, item) in ops.iter().enumerate() {
        if !step_key_regex().is_match(&item.step_key) {
            return Err(McpErrorPayload::invalid_operation_ref(
                format!("步骤键 '{}' 格式非法（需匹配 ^[a-z][a-z0-9_]{{0,31}}$）", item.step_key),
                format!("Invalid step_key '{}' (must match ^[a-z][a-z0-9_]{{0,31}}$)", item.step_key),
            ));
        }
        if seen.insert(item.step_key.as_str(), idx).is_some() {
            return Err(McpErrorPayload::invalid_operation_ref(
                format!("重复的步骤键 '{}'", item.step_key),
                format!("Duplicate step_key '{}'", item.step_key),
            ));
        }
    }

    let mut order = Vec::with_capacity(ops.len());
    for (idx, item) in ops.iter().enumerate() {
        for raw_ref in collect_id_field_step_refs(&item.op) {
            let Some(caps) = step_ref_exact_regex().captures(raw_ref) else {
                return Err(McpErrorPayload::invalid_operation_ref(
                    format!("步骤 '{}' 包含非法引用语法 '{raw_ref}'（须严格为 $step.<key>.id）", item.step_key),
                    format!("Step '{}' contains malformed step reference '{raw_ref}' (expected $step.<key>.id)", item.step_key),
                ));
            };
            let target = caps.get(1).map_or("", |m| m.as_str());
            match seen.get(target).copied() {
                Some(ref_idx) if ref_idx < idx => {}
                Some(ref_idx) if ref_idx == idx => {
                    return Err(McpErrorPayload::invalid_operation_ref(
                        format!("步骤 '{}' 不能引用自身", item.step_key),
                        format!("Step '{}' cannot reference itself", item.step_key),
                    ));
                }
                Some(_) => {
                    return Err(McpErrorPayload::invalid_operation_ref(
                        format!("步骤 '{}' 不能前向引用后续步骤 '{}'", item.step_key, target),
                        format!("Step '{}' cannot forward-reference later step '{}'", item.step_key, target),
                    ));
                }
                None => {
                    return Err(McpErrorPayload::invalid_operation_ref(
                        format!("步骤 '{}' 引用了不存在的步骤 '{}'", item.step_key, target),
                        format!("Step '{}' references unknown step '{}'", item.step_key, target),
                    ));
                }
            }
        }
        order.push(idx);
    }

    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_prior_refs_and_rejects_forward_self_and_bad_keys() {
        let good = vec![
            PlannedOperation {
                step_key: "dir".to_owned(),
                op: OperationSpec::CreateDirectory {
                    project_ref: "demo".to_owned(),
                    name: "Orders".to_owned(),
                    parent_id: None,
                },
            },
            PlannedOperation {
                step_key: "api".to_owned(),
                op: OperationSpec::CreateApi {
                    project_ref: "demo".to_owned(),
                    spec: Box::new(ApiMutationSpec {
                        name: "Create Order".to_owned(),
                        protocol: ProtocolKind::Http,
                        method: "POST".to_owned(),
                        path: "/orders".to_owned(),
                        directory_id: Some("$step.dir.id".to_owned()),
                        description: None,
                        graphql_operation: None,
                        grpc_service: None,
                        grpc_method: None,
                    }),
                },
            },
            PlannedOperation {
                step_key: "ex".to_owned(),
                op: OperationSpec::CreateExample {
                    project_ref: "demo".to_owned(),
                    api_id: "$step.api.id".to_owned(),
                    spec: Box::new(ExampleMutationSpec {
                        name: "200 OK".to_owned(),
                        status_code: 200,
                        match_mode: "all".to_owned(),
                        match_headers: BTreeMap::new(),
                        match_query: BTreeMap::new(),
                        match_body: None,
                        match_path_params: BTreeMap::new(),
                        response_headers: BTreeMap::new(),
                        response_body: json!({ "ok": true }),
                        priority: None,
                        delay_ms: None,
                    }),
                },
            },
        ];
        assert_eq!(validate_operation_graph(&good).unwrap(), vec![0, 1, 2]);

        let forward = vec![
            PlannedOperation {
                step_key: "a".to_owned(),
                op: OperationSpec::CreateDirectory {
                    project_ref: "demo".to_owned(),
                    name: "A".to_owned(),
                    parent_id: Some("$step.b.id".to_owned()),
                },
            },
            PlannedOperation {
                step_key: "b".to_owned(),
                op: OperationSpec::CreateDirectory {
                    project_ref: "demo".to_owned(),
                    name: "B".to_owned(),
                    parent_id: None,
                },
            },
        ];
        assert_eq!(
            validate_operation_graph(&forward).unwrap_err().code,
            "mcp.invalid_operation_ref"
        );

        let self_ref = vec![PlannedOperation {
            step_key: "a".to_owned(),
            op: OperationSpec::CreateDirectory {
                project_ref: "demo".to_owned(),
                name: "A".to_owned(),
                parent_id: Some("$step.a.id".to_owned()),
            },
        }];
        assert_eq!(
            validate_operation_graph(&self_ref).unwrap_err().code,
            "mcp.invalid_operation_ref"
        );

        let bad_key = vec![PlannedOperation {
            step_key: "1Bad".to_owned(),
            op: OperationSpec::DeleteApi {
                project_ref: "demo".to_owned(),
                api_id: "x".to_owned(),
            },
        }];
        assert_eq!(
            validate_operation_graph(&bad_key).unwrap_err().code,
            "mcp.invalid_operation_ref"
        );
    }

    #[test]
    fn desktop_additive_allowlist_has_exactly_three_variants() {
        let dir = OperationSpec::CreateDirectory {
            project_ref: "p".to_owned(),
            name: "d".to_owned(),
            parent_id: None,
        };
        let upd = OperationSpec::UpdateApi {
            project_ref: "p".to_owned(),
            api_id: "a".to_owned(),
            patch: Box::default(),
        };
        let imp = OperationSpec::ImportSpec {
            project_ref: "p".to_owned(),
            format: "openapi".to_owned(),
            content: "{}".to_owned(),
            target_directory: None,
        };
        assert!(dir.is_pure_additive_desktop_op());
        assert!(!upd.is_pure_additive_desktop_op());
        assert!(!imp.is_pure_additive_desktop_op());
        assert!(imp.is_destructive());
    }
}
