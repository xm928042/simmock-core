//! Multi-protocol request and session matchers for GraphQL, SSE, WebSocket, and gRPC.

use std::borrow::Cow;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jsonpath::JsonPathResult;
use crate::predicate::{evaluate_operator, evaluate_rule, lookup_case_insensitive};
use crate::{MatchDiagnostics, MatchMode, MatchOperator, MatchRequest, PredicateRule};

fn default_equal_to() -> MatchOperator {
    MatchOperator::EqualTo
}

fn default_contains() -> MatchOperator {
    MatchOperator::Contains
}

fn default_sse_accept() -> String {
    "text/event-stream".to_owned()
}

fn default_grpc_call_type() -> String {
    "unary".to_owned()
}

fn default_grpc_status() -> String {
    "OK".to_owned()
}

fn has_known_target_prefix(target: &str) -> bool {
    target.starts_with("jsonpath:")
        || target.starts_with('$')
        || target.starts_with("header:")
        || target.starts_with("metadata:")
        || target.starts_with("query:")
        || target.starts_with("path_param:")
}

fn normalize_rule(rule: &PredicateRule, default_prefix: &str) -> PredicateRule {
    if has_known_target_prefix(&rule.target) {
        rule.clone()
    } else {
        PredicateRule {
            target: format!("{default_prefix}{}", rule.target),
            operator: rule.operator,
            expected: rule.expected.clone(),
            case_insensitive: rule.case_insensitive,
        }
    }
}

fn evaluate_predicate_groups(
    request: &MatchRequest,
    groups: &[(&[PredicateRule], &str)],
    mode: MatchMode,
    diagnostics: &mut MatchDiagnostics,
) -> (bool, usize) {
    let mut total = 0usize;
    let mut passed = 0usize;
    for &(rules, default_prefix) in groups {
        for rule in rules {
            total += 1;
            let normalized = normalize_rule(rule, default_prefix);
            let res = evaluate_rule(request, &normalized);
            if res.matched {
                passed += 1;
            }
            diagnostics.reasons.extend(res.diagnostics.reasons);
            diagnostics.errors.extend(res.diagnostics.errors);
        }
    }
    let matched = if total == 0 {
        true
    } else {
        match mode {
            MatchMode::All => passed == total,
            MatchMode::Any => passed >= 1,
        }
    };
    (matched, passed)
}

fn check_method_and_path(
    actual_method: &str,
    expected_method: Option<&str>,
    actual_path: &str,
    expected_path: &str,
    diagnostics: &mut MatchDiagnostics,
) -> Option<u16> {
    if let Some(exp_method) = expected_method
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("ANY") && *m != "*")
    {
        if !actual_method.eq_ignore_ascii_case(exp_method) {
            diagnostics.reasons.push(format!(
                "method mismatch: expected `{exp_method}`, got `{actual_method}`"
            ));
            return Some(400);
        }
    }
    if !expected_path.is_empty() && actual_path != expected_path {
        diagnostics.reasons.push(format!(
            "path mismatch: expected `{expected_path}`, got `{actual_path}`"
        ));
        return Some(404);
    }
    None
}

// ---------------------------------------------------------------------------
// GraphQL
// ---------------------------------------------------------------------------

/// Structured GraphQL request payload evaluated by [`match_graphql`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GraphQlRequest {
    /// HTTP method (e.g. `"POST"`).
    pub method: String,
    /// Endpoint path (e.g. `"/graphql"`).
    pub path: String,
    /// HTTP request headers (matched case-insensitively).
    pub headers: BTreeMap<String, String>,
    /// Explicit GraphQL `operationName`.
    #[serde(alias = "operationName")]
    pub operation_name: Option<String>,
    /// GraphQL query document text.
    pub query: Option<String>,
    /// GraphQL variables JSON object.
    pub variables: Option<Value>,
    /// Optional raw JSON request body containing `operationName`, `query`, and `variables`.
    pub body: Option<Value>,
}

impl GraphQlRequest {
    fn effective_query(&self) -> Option<&str> {
        self.query.as_deref().or_else(|| {
            self.body
                .as_ref()
                .and_then(|b| b.get("query"))
                .and_then(Value::as_str)
        })
    }

    /// Resolves the effective GraphQL operation name (explicit field or inferred from query text).
    #[must_use]
    pub fn effective_operation_name(&self) -> Option<String> {
        let explicit = self
            .operation_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if explicit.is_some() {
            return explicit;
        }

        let from_body = self
            .body
            .as_ref()
            .and_then(|b| b.get("operationName").or_else(|| b.get("operation_name")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if from_body.is_some() {
            return from_body;
        }

        self.effective_query()
            .and_then(parse_graphql_operation_name)
    }

    fn effective_variables(&self) -> Option<&Value> {
        self.variables
            .as_ref()
            .filter(|v| !v.is_null())
            .or_else(|| {
                self.body
                    .as_ref()
                    .and_then(|b| b.get("variables"))
                    .filter(|v| !v.is_null())
            })
    }

    /// Builds a [`GraphQlRequest`] from HTTP request components, falling back to URL query
    /// parameters (`query`, `operationName`/`operation_name`, JSON-encoded `variables`) when the
    /// JSON body omits them (such as GraphQL over `GET`).
    #[must_use]
    pub fn from_http_parts(
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        query_params: &BTreeMap<String, String>,
        body_json: Option<Value>,
    ) -> Self {
        let operation_name = body_json
            .as_ref()
            .and_then(|b| b.get("operationName").or_else(|| b.get("operation_name")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                query_params
                    .get("operationName")
                    .or_else(|| query_params.get("operation_name"))
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });

        let query = body_json
            .as_ref()
            .and_then(|b| b.get("query"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                query_params
                    .get("query")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
            });

        let variables = body_json
            .as_ref()
            .and_then(|b| b.get("variables"))
            .filter(|v| !v.is_null())
            .cloned()
            .or_else(|| {
                query_params
                    .get("variables")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    .filter(|v| !v.is_null())
            });

        let body = body_json.or_else(|| {
            if query.is_none() && operation_name.is_none() && variables.is_none() {
                return None;
            }
            let mut map = serde_json::Map::new();
            if let Some(ref q) = query {
                map.insert("query".to_owned(), Value::String(q.clone()));
            }
            if let Some(ref op) = operation_name {
                map.insert("operationName".to_owned(), Value::String(op.clone()));
            }
            if let Some(ref vars) = variables {
                map.insert("variables".to_owned(), vars.clone());
            }
            Some(Value::Object(map))
        });

        Self {
            method,
            path,
            headers,
            operation_name,
            query,
            variables,
            body,
        }
    }
}

fn skip_graphql_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if let Some(after_hash) = s.strip_prefix('#') {
            if let Some(nl) = after_hash.find('\n') {
                s = &after_hash[nl + 1..];
            } else {
                return "";
            }
        } else {
            return s;
        }
    }
}

fn parse_graphql_operation_name(query: &str) -> Option<String> {
    let s = skip_graphql_ws_and_comments(query);
    let rest = ["query", "mutation", "subscription"]
        .iter()
        .find_map(|kw| {
            let after = s.strip_prefix(kw)?;
            let next = after.chars().next()?;
            if next.is_ascii_whitespace() || next == '#' || next == ',' {
                Some(after)
            } else {
                None
            }
        })?;
    let after_kw = skip_graphql_ws_and_comments(rest);
    let mut chars = after_kw.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let mut end = first.len_utf8();
    for (idx, ch) in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    Some(after_kw[..end].to_owned())
}

/// GraphQL stub matching rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GraphQlStubRule {
    /// Expected endpoint path (empty matches any path).
    pub path: String,
    /// Optional expected HTTP method (matched case-insensitively).
    pub method: Option<String>,
    /// Optional expected `operationName`.
    #[serde(alias = "operationName")]
    pub operation_name: Option<String>,
    /// Operator applied to `operationName` (defaults to `equalTo`).
    #[serde(default = "default_equal_to")]
    pub operation_operator: MatchOperator,
    /// Predicate rules evaluated against GraphQL `variables`.
    pub variable_predicates: Vec<PredicateRule>,
    /// Predicate rules evaluated against HTTP headers.
    pub header_predicates: Vec<PredicateRule>,
    /// Logical combinator across `variable_predicates` and `header_predicates`.
    pub match_mode: MatchMode,
}

impl Default for GraphQlStubRule {
    fn default() -> Self {
        Self {
            path: String::new(),
            method: None,
            operation_name: None,
            operation_operator: MatchOperator::EqualTo,
            variable_predicates: Vec::new(),
            header_predicates: Vec::new(),
            match_mode: MatchMode::All,
        }
    }
}

/// Result of evaluating [`match_graphql`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct GraphQlMatchResult {
    /// Whether the GraphQL request matched the rule.
    pub matched: bool,
    /// Extracted or parsed GraphQL operation name, if any.
    #[serde(alias = "operationName")]
    pub operation_name: Option<String>,
    /// Step-by-step evaluation diagnostics.
    pub diagnostics: MatchDiagnostics,
}

/// Matches a [`GraphQlRequest`] against a [`GraphQlStubRule`].
#[must_use]
pub fn match_graphql(request: &GraphQlRequest, rule: &GraphQlStubRule) -> GraphQlMatchResult {
    let mut diagnostics = MatchDiagnostics::default();
    let operation_name = request.effective_operation_name();

    if check_method_and_path(
        &request.method,
        rule.method.as_deref(),
        &request.path,
        &rule.path,
        &mut diagnostics,
    )
    .is_some()
    {
        return GraphQlMatchResult {
            matched: false,
            operation_name,
            diagnostics,
        };
    }

    let check_operation = rule.operation_name.is_some()
        || matches!(
            rule.operation_operator,
            MatchOperator::Exists | MatchOperator::Absent
        );
    if check_operation {
        let actual_op = operation_name.as_ref().map_or(JsonPathResult::Absent, |op| {
            JsonPathResult::Present(Cow::Owned(Value::String(op.clone())))
        });
        let expected_op = rule
            .operation_name
            .as_ref()
            .map(|op| Value::String(op.clone()));
        let op_ok = evaluate_operator(
            &actual_op,
            rule.operation_operator,
            expected_op.as_ref(),
            &mut diagnostics,
        );
        diagnostics.reasons.push(format!(
            "graphql operationName {:?} {:?} => {op_ok}",
            operation_name, rule.operation_operator
        ));
        if !op_ok {
            return GraphQlMatchResult {
                matched: false,
                operation_name,
                diagnostics,
            };
        }
    }

    let match_req = MatchRequest {
        method: request.method.clone(),
        path: request.path.clone(),
        headers: request.headers.clone(),
        body: request.effective_variables().cloned(),
        ..MatchRequest::default()
    };

    let (predicates_matched, passed) = evaluate_predicate_groups(
        &match_req,
        &[
            (&rule.header_predicates, "header:"),
            (&rule.variable_predicates, "jsonpath:"),
        ],
        rule.match_mode,
        &mut diagnostics,
    );

    diagnostics.matched = predicates_matched;
    if predicates_matched {
        diagnostics.score = 1_000_u32.saturating_add(u32::try_from(passed).unwrap_or(0) * 10);
    }

    GraphQlMatchResult {
        matched: predicates_matched,
        operation_name,
        diagnostics,
    }
}

// ---------------------------------------------------------------------------
// SSE (Server-Sent Events)
// ---------------------------------------------------------------------------

/// Structured SSE connection request evaluated by [`match_sse`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SseRequest {
    /// HTTP method (typically `"GET"`).
    pub method: String,
    /// Stream endpoint path.
    pub path: String,
    /// HTTP headers (matched case-insensitively).
    pub headers: BTreeMap<String, String>,
    /// Query parameters.
    pub query: BTreeMap<String, String>,
}

/// Single SSE event frame configured on an [`SseStubRule`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SseEventRule {
    /// Optional `event:` field.
    pub event: Option<String>,
    /// Optional `id:` field.
    pub id: Option<String>,
    /// Optional JSON or text `data:` payload.
    pub data: Option<Value>,
    /// Optional `retry:` hint in milliseconds.
    pub retry_ms: Option<u64>,
}

/// SSE stub matching rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SseStubRule {
    /// Expected SSE endpoint path (empty matches any path).
    pub path: String,
    /// Optional expected HTTP method (matched case-insensitively).
    pub method: Option<String>,
    /// Operator applied to the `Accept` header (defaults to `contains`).
    #[serde(default = "default_contains")]
    pub accept_operator: MatchOperator,
    /// Expected `Accept` media type (defaults to `"text/event-stream"`).
    #[serde(default = "default_sse_accept")]
    pub expected_accept: String,
    /// Additional header predicates.
    pub header_predicates: Vec<PredicateRule>,
    /// Ordered SSE events emitted when the stub matches.
    pub events: Vec<SseEventRule>,
}

impl Default for SseStubRule {
    fn default() -> Self {
        Self {
            path: String::new(),
            method: None,
            accept_operator: MatchOperator::Contains,
            expected_accept: default_sse_accept(),
            header_predicates: Vec::new(),
            events: Vec::new(),
        }
    }
}

/// Result of evaluating [`match_sse`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SseMatchResult {
    /// Whether the SSE request matched the rule.
    pub matched: bool,
    /// Ordered SSE event frames to emit on match (empty when unmatched).
    pub events: Vec<SseEventRule>,
    /// Step-by-step evaluation diagnostics.
    pub diagnostics: MatchDiagnostics,
}

/// Resolution plan for SSE `Last-Event-ID` reconnection resume.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SseResumePlan {
    /// Zero-based index into the ordered event slice where streaming should begin.
    pub start_index: usize,
    /// Whether a valid `Last-Event-ID` matched an event and activated resume slicing.
    pub resumed: bool,
    /// Trimmed `Last-Event-ID` value that matched an event, when `resumed` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_last_event_id: Option<String>,
}

/// Normalizes an SSE event `id:` value by stripping CR/LF characters.
///
/// Returns `None` when the cleaned ID is empty or contains a NUL byte (`\0`).
#[must_use]
pub fn normalize_sse_event_id(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let cleaned = raw.replace(['\r', '\n'], "");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Resolves the starting event index for an SSE stream from the `Last-Event-ID` header.
///
/// Searches `event_ids` from back to front (`rposition`) so duplicate IDs advance past the
/// last occurrence and never loop. Missing, blank, malformed (containing `\0`/`\r`/`\n`),
/// or unmatched headers gracefully fall back to starting from index `0` (`resumed = false`).
#[must_use]
pub fn resolve_sse_resume<'a, I>(headers: &BTreeMap<String, String>, event_ids: I) -> SseResumePlan
where
    I: IntoIterator<Item = Option<&'a str>>,
    I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
    let Some(raw_header) = lookup_case_insensitive(headers, "last-event-id") else {
        return SseResumePlan::default();
    };
    if raw_header.contains(['\0', '\r', '\n']) {
        return SseResumePlan::default();
    }
    let target = raw_header.trim();
    if target.is_empty() {
        return SseResumePlan::default();
    }

    let Some(idx) = event_ids
        .into_iter()
        .rposition(|opt| opt.and_then(normalize_sse_event_id).as_deref() == Some(target))
    else {
        return SseResumePlan::default();
    };

    SseResumePlan {
        start_index: idx.saturating_add(1),
        resumed: true,
        matched_last_event_id: Some(target.to_owned()),
    }
}

/// Matches an [`SseRequest`] against an [`SseStubRule`].
#[must_use]
pub fn match_sse(request: &SseRequest, rule: &SseStubRule) -> SseMatchResult {
    let mut diagnostics = MatchDiagnostics::default();

    if check_method_and_path(
        &request.method,
        rule.method.as_deref(),
        &request.path,
        &rule.path,
        &mut diagnostics,
    )
    .is_some()
    {
        return SseMatchResult {
            matched: false,
            events: Vec::new(),
            diagnostics,
        };
    }

    let raw_accept = lookup_case_insensitive(&request.headers, "Accept");
    let case_fold_media_type = !matches!(rule.accept_operator, MatchOperator::Matches);
    let actual_accept = raw_accept.map_or(JsonPathResult::Absent, |val| {
        let normalized = if case_fold_media_type {
            val.to_ascii_lowercase()
        } else {
            val.to_owned()
        };
        JsonPathResult::Present(Cow::Owned(Value::String(normalized)))
    });
    let expected_accept = Value::String(if case_fold_media_type {
        rule.expected_accept.to_ascii_lowercase()
    } else {
        rule.expected_accept.clone()
    });

    let accept_ok = evaluate_operator(
        &actual_accept,
        rule.accept_operator,
        Some(&expected_accept),
        &mut diagnostics,
    );
    diagnostics.reasons.push(format!(
        "sse Accept header {:?} {:?} => {accept_ok}",
        raw_accept, rule.accept_operator
    ));
    if !accept_ok {
        return SseMatchResult {
            matched: false,
            events: Vec::new(),
            diagnostics,
        };
    }

    let match_req = MatchRequest {
        method: request.method.clone(),
        path: request.path.clone(),
        headers: request.headers.clone(),
        query: request.query.clone(),
        ..MatchRequest::default()
    };
    let (headers_ok, passed) = evaluate_predicate_groups(
        &match_req,
        &[(&rule.header_predicates, "header:")],
        MatchMode::All,
        &mut diagnostics,
    );

    diagnostics.matched = headers_ok;
    if !headers_ok {
        return SseMatchResult {
            matched: false,
            events: Vec::new(),
            diagnostics,
        };
    }

    diagnostics.score =
        1_000_u32.saturating_add(u32::try_from(passed.saturating_add(1)).unwrap_or(1) * 10);

    let resume_plan = resolve_sse_resume(
        &request.headers,
        rule.events.iter().map(|ev| ev.id.as_deref()),
    );
    let events = if resume_plan.resumed {
        diagnostics.reasons.push(format!(
            "sse Last-Event-ID {:?} resumed at index {} of {}",
            resume_plan.matched_last_event_id,
            resume_plan.start_index,
            rule.events.len()
        ));
        rule.events
            .get(resume_plan.start_index..)
            .map(<[SseEventRule]>::to_vec)
            .unwrap_or_default()
    } else {
        rule.events.clone()
    };

    SseMatchResult {
        matched: true,
        events,
        diagnostics,
    }
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// Structured WebSocket HTTP upgrade request evaluated by [`match_ws_handshake`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsHandshakeRequest {
    /// HTTP method (typically `"GET"`).
    pub method: String,
    /// WebSocket endpoint path.
    pub path: String,
    /// HTTP upgrade request headers (matched case-insensitively).
    pub headers: BTreeMap<String, String>,
}

/// WebSocket handshake matching rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsHandshakeRule {
    /// Expected WebSocket endpoint path (empty matches any path).
    pub path: String,
    /// Optional expected `Sec-WebSocket-Protocol` subprotocol.
    pub expected_subprotocol: Option<String>,
    /// Operator applied to `Sec-WebSocket-Protocol` (defaults to `equalTo`).
    #[serde(default = "default_equal_to")]
    pub subprotocol_operator: MatchOperator,
    /// Additional header predicates.
    pub header_predicates: Vec<PredicateRule>,
}

impl Default for WsHandshakeRule {
    fn default() -> Self {
        Self {
            path: String::new(),
            expected_subprotocol: None,
            subprotocol_operator: MatchOperator::EqualTo,
            header_predicates: Vec::new(),
        }
    }
}

/// Outcome of [`match_ws_handshake`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct WsHandshakeResult {
    /// Whether the handshake succeeded.
    pub matched: bool,
    /// HTTP status code (`101` on match, `400`/`404` on rejection).
    pub status_code: u16,
    /// Negotiated `Sec-WebSocket-Protocol` value, if any.
    pub selected_subprotocol: Option<String>,
    /// Step-by-step evaluation diagnostics.
    pub diagnostics: MatchDiagnostics,
}

/// Single WebSocket frame exchanged during a session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsFrameMessage {
    /// Frame kind (e.g. `"text"`, `"binary"`).
    pub frame_type: String,
    /// Frame payload text.
    pub payload: String,
}

/// Rule matching an inbound WebSocket frame and producing outbound reply frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsMessageRule {
    /// Operator applied against inbound frame payload (defaults to `equalTo`).
    #[serde(default = "default_equal_to")]
    pub match_operator: MatchOperator,
    /// Expected pattern/value for the inbound frame payload.
    pub match_value: String,
    /// Reply frames emitted when this rule matches.
    pub replies: Vec<WsFrameMessage>,
}

impl Default for WsMessageRule {
    fn default() -> Self {
        Self {
            match_operator: MatchOperator::EqualTo,
            match_value: String::new(),
            replies: Vec::new(),
        }
    }
}

/// WebSocket session frame configuration (`on_connect` + `on_message`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WsRulesConfig {
    /// Frames automatically emitted when a connection is established.
    pub on_connect: Vec<WsFrameMessage>,
    /// Inbound message matching rules.
    pub on_message: Vec<WsMessageRule>,
}

/// Result of [`evaluate_ws_message`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct WsMessageResult {
    /// Whether an inbound frame matched at least one `on_message` rule.
    pub matched: bool,
    /// Welcome frames configured in `on_connect`.
    pub on_connect_frames: Vec<WsFrameMessage>,
    /// Outbound reply frames triggered by matching `on_message` rules.
    pub replies: Vec<WsFrameMessage>,
    /// Step-by-step evaluation diagnostics.
    pub diagnostics: MatchDiagnostics,
}

fn evaluate_ws_subprotocol(
    raw_header: Option<&str>,
    operator: MatchOperator,
    expected: Option<&str>,
    diagnostics: &mut MatchDiagnostics,
) -> (bool, Option<String>) {
    let Some(raw) = raw_header else {
        let exp_val = expected.map(|s| Value::String(s.to_owned()));
        let ok = evaluate_operator(&JsonPathResult::Absent, operator, exp_val.as_ref(), diagnostics);
        return (ok, None);
    };

    let tokens: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();

    let Some(exp_str) = expected else {
        let ok = evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(Value::String(raw.trim().to_owned()))),
            operator,
            None,
            diagnostics,
        );
        let selected = if ok && matches!(operator, MatchOperator::Exists) {
            tokens.first().map(|s| (*s).to_owned())
        } else {
            None
        };
        return (ok, selected);
    };

    let exp_val = Value::String(exp_str.to_owned());
    match operator {
        MatchOperator::EqualTo | MatchOperator::Contains | MatchOperator::Matches => {
            if tokens.is_empty() {
                let ok = evaluate_operator(
                    &JsonPathResult::Present(Cow::Owned(Value::String(raw.to_owned()))),
                    operator,
                    Some(&exp_val),
                    diagnostics,
                );
                return (ok, None);
            }
            let prev_errors = diagnostics.errors.len();
            for token in &tokens {
                let actual = JsonPathResult::Present(Cow::Owned(Value::String((*token).to_owned())));
                if evaluate_operator(&actual, operator, Some(&exp_val), diagnostics) {
                    return (true, Some((*token).to_owned()));
                }
                if diagnostics.errors.len() > prev_errors {
                    return (false, None);
                }
            }
            (false, None)
        }
        MatchOperator::NotEqual => {
            if tokens.is_empty() {
                let ok = evaluate_operator(
                    &JsonPathResult::Present(Cow::Owned(Value::String(raw.to_owned()))),
                    operator,
                    Some(&exp_val),
                    diagnostics,
                );
                return (ok, None);
            }
            let all_not_equal = tokens.iter().all(|token| {
                evaluate_operator(
                    &JsonPathResult::Present(Cow::Owned(Value::String((*token).to_owned()))),
                    MatchOperator::NotEqual,
                    Some(&exp_val),
                    diagnostics,
                )
            });
            (all_not_equal, None)
        }
        MatchOperator::NotContains | MatchOperator::Exists | MatchOperator::Absent => {
            let ok = evaluate_operator(
                &JsonPathResult::Present(Cow::Owned(Value::String(raw.trim().to_owned()))),
                operator,
                Some(&exp_val),
                diagnostics,
            );
            (ok, None)
        }
    }
}

/// Validates a WebSocket HTTP upgrade request against a [`WsHandshakeRule`].
#[must_use]
pub fn match_ws_handshake(
    request: &WsHandshakeRequest,
    rule: &WsHandshakeRule,
) -> WsHandshakeResult {
    let mut diagnostics = MatchDiagnostics::default();
    let expected_method = if request.method.is_empty() {
        None
    } else {
        Some("GET")
    };

    if let Some(status_code) = check_method_and_path(
        &request.method,
        expected_method,
        &request.path,
        &rule.path,
        &mut diagnostics,
    ) {
        return WsHandshakeResult {
            matched: false,
            status_code,
            selected_subprotocol: None,
            diagnostics,
        };
    }

    let upgrade_ok = lookup_case_insensitive(&request.headers, "Upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    if !upgrade_ok {
        diagnostics
            .reasons
            .push("missing or invalid `Upgrade: websocket` header".to_owned());
        return WsHandshakeResult {
            matched: false,
            status_code: 400,
            selected_subprotocol: None,
            diagnostics,
        };
    }

    let mut selected_subprotocol = None;
    let check_subprotocol = rule.expected_subprotocol.is_some()
        || matches!(
            rule.subprotocol_operator,
            MatchOperator::Exists | MatchOperator::Absent
        );
    if check_subprotocol {
        let raw_proto = lookup_case_insensitive(&request.headers, "Sec-WebSocket-Protocol");
        let (proto_ok, picked) = evaluate_ws_subprotocol(
            raw_proto,
            rule.subprotocol_operator,
            rule.expected_subprotocol.as_deref(),
            &mut diagnostics,
        );
        diagnostics.reasons.push(format!(
            "Sec-WebSocket-Protocol {:?} {:?} => {proto_ok}",
            raw_proto, rule.subprotocol_operator
        ));
        if !proto_ok {
            return WsHandshakeResult {
                matched: false,
                status_code: 400,
                selected_subprotocol: None,
                diagnostics,
            };
        }
        selected_subprotocol = picked;
    }

    let match_req = MatchRequest {
        method: request.method.clone(),
        path: request.path.clone(),
        headers: request.headers.clone(),
        ..MatchRequest::default()
    };
    let (headers_ok, passed) = evaluate_predicate_groups(
        &match_req,
        &[(&rule.header_predicates, "header:")],
        MatchMode::All,
        &mut diagnostics,
    );

    if !headers_ok {
        return WsHandshakeResult {
            matched: false,
            status_code: 400,
            selected_subprotocol: None,
            diagnostics,
        };
    }

    diagnostics.matched = true;
    diagnostics.score =
        1_000_u32.saturating_add(u32::try_from(passed.saturating_add(1)).unwrap_or(1) * 10);

    WsHandshakeResult {
        matched: true,
        status_code: 101,
        selected_subprotocol,
        diagnostics,
    }
}

/// Evaluates `on_connect` frames and optional inbound frame against [`WsRulesConfig`].
#[must_use]
pub fn evaluate_ws_message(
    config: &WsRulesConfig,
    inbound: Option<&WsFrameMessage>,
) -> WsMessageResult {
    let mut diagnostics = MatchDiagnostics::default();
    let on_connect_frames = config.on_connect.clone();

    let Some(frame) = inbound else {
        diagnostics.reasons.push(
            "no inbound WebSocket frame provided; emitted on_connect frames only".to_owned(),
        );
        return WsMessageResult {
            matched: false,
            on_connect_frames,
            replies: Vec::new(),
            diagnostics,
        };
    };

    let actual = JsonPathResult::Present(Cow::Owned(Value::String(frame.payload.clone())));
    let mut replies = Vec::new();
    let mut matched_rules = 0usize;

    for (idx, rule) in config.on_message.iter().enumerate() {
        let expected = Value::String(rule.match_value.clone());
        let hit = evaluate_operator(
            &actual,
            rule.match_operator,
            Some(&expected),
            &mut diagnostics,
        );
        diagnostics.reasons.push(format!(
            "ws on_message[{idx}] ({:?}, frame_type={}) => {hit}",
            rule.match_operator, frame.frame_type
        ));
        if hit {
            matched_rules += 1;
            replies.extend(rule.replies.clone());
        }
    }

    let matched = matched_rules > 0;
    diagnostics.matched = matched;
    if matched {
        diagnostics.score =
            1_000_u32.saturating_add(u32::try_from(matched_rules).unwrap_or(0) * 10);
    } else {
        diagnostics
            .reasons
            .push("no ws on_message rule matched inbound frame".to_owned());
    }

    WsMessageResult {
        matched,
        on_connect_frames,
        replies,
        diagnostics,
    }
}

// ---------------------------------------------------------------------------
// gRPC
// ---------------------------------------------------------------------------

/// Structured gRPC request with decoded JSON payload evaluated by [`match_grpc`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrpcRequest {
    /// Full gRPC method path (e.g. `"/payment.PaymentService/Authorize"`).
    pub path: String,
    /// gRPC request metadata (matched case-insensitively).
    pub metadata: BTreeMap<String, String>,
    /// Decoded protobuf message as JSON.
    pub body_json: Option<Value>,
}

/// gRPC stub matching rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrpcStubRule {
    /// Target gRPC method path (with or without leading `/`).
    pub path: String,
    /// Expected gRPC call type (e.g. `"unary"`, `"server_streaming"`).
    #[serde(default = "default_grpc_call_type")]
    pub call_type: String,
    /// gRPC status returned on match (defaults to `"OK"`).
    #[serde(default = "default_grpc_status")]
    pub grpc_status: String,
    /// Predicate rules evaluated against gRPC metadata.
    pub metadata_predicates: Vec<PredicateRule>,
    /// Predicate rules evaluated against decoded `body_json`.
    pub body_predicates: Vec<PredicateRule>,
    /// Logical combinator across `metadata_predicates` and `body_predicates`.
    pub match_mode: MatchMode,
}

impl Default for GrpcStubRule {
    fn default() -> Self {
        Self {
            path: String::new(),
            call_type: default_grpc_call_type(),
            grpc_status: default_grpc_status(),
            metadata_predicates: Vec::new(),
            body_predicates: Vec::new(),
            match_mode: MatchMode::All,
        }
    }
}

/// Outcome of [`match_grpc`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct GrpcMatchResult {
    /// Whether the gRPC request matched the rule.
    pub matched: bool,
    /// gRPC call type configured on the rule.
    pub call_type: String,
    /// gRPC status returned (`"OK"` or rule-configured status on match; empty when unmatched).
    pub grpc_status: String,
    /// Step-by-step evaluation diagnostics.
    pub diagnostics: MatchDiagnostics,
}

fn normalize_grpc_path(path: &str) -> &str {
    path.trim().trim_start_matches('/')
}

/// Matches a [`GrpcRequest`] against a [`GrpcStubRule`].
#[must_use]
pub fn match_grpc(request: &GrpcRequest, rule: &GrpcStubRule) -> GrpcMatchResult {
    let mut diagnostics = MatchDiagnostics::default();
    let expected_path = normalize_grpc_path(&rule.path);
    let actual_path = normalize_grpc_path(&request.path);

    if !expected_path.is_empty() && actual_path != expected_path {
        diagnostics.reasons.push(format!(
            "grpc path mismatch: expected `{expected_path}`, got `{actual_path}`"
        ));
        return GrpcMatchResult {
            matched: false,
            call_type: rule.call_type.clone(),
            grpc_status: String::new(),
            diagnostics,
        };
    }

    let match_req = MatchRequest {
        path: request.path.clone(),
        metadata: request.metadata.clone(),
        body: request.body_json.clone(),
        ..MatchRequest::default()
    };

    let (predicates_matched, passed) = evaluate_predicate_groups(
        &match_req,
        &[
            (&rule.metadata_predicates, "metadata:"),
            (&rule.body_predicates, "jsonpath:"),
        ],
        rule.match_mode,
        &mut diagnostics,
    );

    diagnostics.matched = predicates_matched;
    if predicates_matched {
        diagnostics.score = 1_000_u32.saturating_add(u32::try_from(passed).unwrap_or(0) * 10);
    }

    let grpc_status = if predicates_matched {
        if rule.grpc_status.is_empty() {
            default_grpc_status()
        } else {
            rule.grpc_status.clone()
        }
    } else {
        String::new()
    };

    GrpcMatchResult {
        matched: predicates_matched,
        call_type: rule.call_type.clone(),
        grpc_status,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn graphql_matches_operation_name_from_body_and_variables_jsonpath() {
        let request = GraphQlRequest {
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            body: Some(json!({
                "operationName": "GetOrder",
                "variables": { "id": "ord_900" },
                "query": "query GetOrder($id: ID!) { order(id: $id) { status } }"
            })),
            ..GraphQlRequest::default()
        };
        let rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            method: Some("POST".to_owned()),
            operation_name: Some("GetOrder".to_owned()),
            operation_operator: MatchOperator::EqualTo,
            variable_predicates: vec![PredicateRule {
                target: "jsonpath:$.id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("ord_900")),
                case_insensitive: false,
            }],
            ..GraphQlStubRule::default()
        };

        let result = match_graphql(&request, &rule);
        assert!(result.matched);
        assert_eq!(result.operation_name.as_deref(), Some("GetOrder"));
    }

    #[test]
    fn graphql_fallback_parses_operation_name_from_query_and_rejects_mismatch() {
        let request = GraphQlRequest {
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            query: Some(
                "# lead comment\nmutation CreateOrder($input: OrderInput!) { createOrder { id } }"
                    .to_owned(),
            ),
            variables: Some(json!({ "id": "ord_900" })),
            ..GraphQlRequest::default()
        };

        let matched_rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            operation_name: Some("CreateOrder".to_owned()),
            ..GraphQlStubRule::default()
        };
        let res_ok = match_graphql(&request, &matched_rule);
        assert!(res_ok.matched);
        assert_eq!(res_ok.operation_name.as_deref(), Some("CreateOrder"));

        let wrong_op_rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            operation_name: Some("GetOrder".to_owned()),
            variable_predicates: vec![PredicateRule {
                target: "$.id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("ord_900")),
                case_insensitive: false,
            }],
            match_mode: MatchMode::Any,
            ..GraphQlStubRule::default()
        };
        let res_reject = match_graphql(&request, &wrong_op_rule);
        assert!(!res_reject.matched);
        assert_eq!(res_reject.operation_name.as_deref(), Some("CreateOrder"));

        let anon_req = GraphQlRequest {
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            query: Some("query ($id: ID!) { order(id: $id) { id } }".to_owned()),
            ..GraphQlRequest::default()
        };
        let absent_op_rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            operation_operator: MatchOperator::Absent,
            ..GraphQlStubRule::default()
        };
        let anon_res = match_graphql(&anon_req, &absent_op_rule);
        assert!(anon_res.matched);
        assert_eq!(anon_res.operation_name, None);
    }

    #[test]
    fn graphql_supports_bare_targets_header_predicates_and_match_mode_any() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Tenant".to_owned(), "acme".to_owned());
        let request = GraphQlRequest {
            method: "post".to_owned(),
            path: "/graphql".to_owned(),
            headers,
            query: Some("subscription OrderEvents { orderEvents { id } }".to_owned()),
            variables: Some(json!({ "region": "cn-east" })),
            ..GraphQlRequest::default()
        };
        let rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            method: Some("POST".to_owned()),
            operation_name: Some("^Order.*$".to_owned()),
            operation_operator: MatchOperator::Matches,
            header_predicates: vec![PredicateRule {
                target: "x-tenant".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("other")),
                case_insensitive: false,
            }],
            variable_predicates: vec![PredicateRule {
                target: "region".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("cn-east")),
                case_insensitive: false,
            }],
            match_mode: MatchMode::Any,
        };

        let result = match_graphql(&request, &rule);
        assert!(result.matched);
        assert_eq!(result.operation_name.as_deref(), Some("OrderEvents"));
    }

    #[test]
    fn sse_validates_accept_header_and_emits_ordered_events() {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), "TEXT/EVENT-STREAM, */*".to_owned());
        let request = SseRequest {
            method: "GET".to_owned(),
            path: "/streams/orders".to_owned(),
            headers,
            ..SseRequest::default()
        };
        let rule = SseStubRule {
            path: "/streams/orders".to_owned(),
            method: Some("GET".to_owned()),
            accept_operator: MatchOperator::Contains,
            expected_accept: "text/event-stream".to_owned(),
            events: vec![
                SseEventRule {
                    event: Some("progress".to_owned()),
                    id: Some("1".to_owned()),
                    data: Some(json!({ "pct": 50 })),
                    retry_ms: Some(1500),
                },
                SseEventRule {
                    event: Some("done".to_owned()),
                    id: Some("2".to_owned()),
                    data: Some(json!({ "pct": 100 })),
                    retry_ms: None,
                },
            ],
            ..SseStubRule::default()
        };

        let result = match_sse(&request, &rule);
        assert!(result.matched);
        assert_eq!(result.events.len(), 2);
        assert_eq!(result.events[0].event.as_deref(), Some("progress"));
        assert_eq!(result.events[1].event.as_deref(), Some("done"));

        let mut bad_headers = BTreeMap::new();
        bad_headers.insert("Accept".to_owned(), "application/json".to_owned());
        let rejected = match_sse(
            &SseRequest {
                headers: bad_headers,
                ..request
            },
            &rule,
        );
        assert!(!rejected.matched);
        assert!(rejected.events.is_empty());
    }

    #[test]
    fn sse_resume_resolves_edge_cases_and_slices_events() {
        let ids_basic = [Some("1"), Some("2"), Some("3")];

        // Missing header
        assert_eq!(
            resolve_sse_resume(&BTreeMap::new(), ids_basic),
            SseResumePlan::default()
        );

        // Blank / whitespace header
        let mut h = BTreeMap::new();
        h.insert("Last-Event-ID".to_owned(), "   ".to_owned());
        assert_eq!(resolve_sse_resume(&h, ids_basic), SseResumePlan::default());

        // Control chars / NUL in header
        for bad in ["1\0", "1\r\n", "1\n2", "1\r"] {
            h.insert("Last-Event-ID".to_owned(), bad.to_owned());
            assert_eq!(resolve_sse_resume(&h, ids_basic), SseResumePlan::default());
        }

        // Case-insensitive header + trim
        h.clear();
        h.insert("last-event-id".to_owned(), "  1 ".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_basic),
            SseResumePlan {
                start_index: 1,
                resumed: true,
                matched_last_event_id: Some("1".to_owned()),
            }
        );

        h.clear();
        h.insert("LAST-EVENT-ID".to_owned(), "2".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_basic),
            SseResumePlan {
                start_index: 2,
                resumed: true,
                matched_last_event_id: Some("2".to_owned()),
            }
        );

        // Tail hit yields start_index == len
        h.clear();
        h.insert("Last-Event-ID".to_owned(), "3".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_basic),
            SseResumePlan {
                start_index: 3,
                resumed: true,
                matched_last_event_id: Some("3".to_owned()),
            }
        );

        // Unknown ID gracefully falls back
        h.insert("Last-Event-ID".to_owned(), "999".to_owned());
        assert_eq!(resolve_sse_resume(&h, ids_basic), SseResumePlan::default());

        // Duplicate IDs pick the last occurrence to avoid loops
        let ids_dup = [Some("1"), Some("2"), Some("2"), Some("3")];
        h.insert("Last-Event-ID".to_owned(), "2".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_dup),
            SseResumePlan {
                start_index: 3,
                resumed: true,
                matched_last_event_id: Some("2".to_owned()),
            }
        );

        // Unidentified events after matched frame are preserved in order
        let ids_sparse = [Some("1"), None, Some("2")];
        h.insert("Last-Event-ID".to_owned(), "1".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_sparse),
            SseResumePlan {
                start_index: 1,
                resumed: true,
                matched_last_event_id: Some("1".to_owned()),
            }
        );

        // CRLF cleaned in event IDs; NUL / empty ignored
        let ids_dirty = [Some("a\r\nb"), Some("\0bad"), Some("  \r\n")];
        h.insert("Last-Event-ID".to_owned(), "ab".to_owned());
        assert_eq!(
            resolve_sse_resume(&h, ids_dirty),
            SseResumePlan {
                start_index: 1,
                resumed: true,
                matched_last_event_id: Some("ab".to_owned()),
            }
        );
        h.insert("Last-Event-ID".to_owned(), "bad".to_owned());
        assert_eq!(resolve_sse_resume(&h, ids_dirty), SseResumePlan::default());
        assert_eq!(normalize_sse_event_id("\r\n"), None);
        assert_eq!(normalize_sse_event_id("ok\0no"), None);
        assert_eq!(normalize_sse_event_id("ev\r\n-1"), Some("ev-1".to_owned()));

        // match_sse integrates resume slicing directly
        let mut req_headers = BTreeMap::new();
        req_headers.insert("Accept".to_owned(), "text/event-stream".to_owned());
        req_headers.insert("Last-Event-ID".to_owned(), "1".to_owned());
        let res = match_sse(
            &SseRequest {
                method: "GET".to_owned(),
                path: "/streams/orders".to_owned(),
                headers: req_headers,
                ..SseRequest::default()
            },
            &SseStubRule {
                path: "/streams/orders".to_owned(),
                method: Some("GET".to_owned()),
                events: vec![
                    SseEventRule {
                        event: Some("a".to_owned()),
                        id: Some("1".to_owned()),
                        ..SseEventRule::default()
                    },
                    SseEventRule {
                        event: Some("b".to_owned()),
                        id: None,
                        ..SseEventRule::default()
                    },
                    SseEventRule {
                        event: Some("c".to_owned()),
                        id: Some("2".to_owned()),
                        ..SseEventRule::default()
                    },
                ],
                ..SseStubRule::default()
            },
        );
        assert!(res.matched);
        assert_eq!(res.events.len(), 2);
        assert_eq!(res.events[0].event.as_deref(), Some("b"));
        assert_eq!(res.events[1].event.as_deref(), Some("c"));
        assert!(res
            .diagnostics
            .reasons
            .iter()
            .any(|r| r.contains("resumed at index 1 of 3")));
    }

    #[test]
    fn ws_handshake_validates_upgrade_and_subprotocol_tokens() {
        let mut headers = BTreeMap::new();
        headers.insert("upgrade".to_owned(), "WebSocket".to_owned());
        headers.insert(
            "sec-websocket-protocol".to_owned(),
            "chat, simmock.json".to_owned(),
        );
        let request = WsHandshakeRequest {
            method: "GET".to_owned(),
            path: "/ws/ticker".to_owned(),
            headers,
        };
        let rule = WsHandshakeRule {
            path: "/ws/ticker".to_owned(),
            expected_subprotocol: Some("simmock.json".to_owned()),
            subprotocol_operator: MatchOperator::EqualTo,
            ..WsHandshakeRule::default()
        };

        let res = match_ws_handshake(&request, &rule);
        assert!(res.matched);
        assert_eq!(res.status_code, 101);
        assert_eq!(res.selected_subprotocol.as_deref(), Some("simmock.json"));

        let wrong_path = match_ws_handshake(
            &WsHandshakeRequest {
                path: "/ws/other".to_owned(),
                ..request.clone()
            },
            &rule,
        );
        assert!(!wrong_path.matched);
        assert_eq!(wrong_path.status_code, 404);

        let wrong_proto_rule = WsHandshakeRule {
            expected_subprotocol: Some("graphql-ws".to_owned()),
            ..rule.clone()
        };
        let wrong_proto = match_ws_handshake(&request, &wrong_proto_rule);
        assert!(!wrong_proto.matched);
        assert_eq!(wrong_proto.status_code, 400);

        let missing_upgrade = WsHandshakeRequest {
            method: "GET".to_owned(),
            path: "/ws/ticker".to_owned(),
            headers: BTreeMap::new(),
        };
        let rejected = match_ws_handshake(&missing_upgrade, &rule);
        assert!(!rejected.matched);
        assert_ne!(rejected.status_code, 101);
        assert_eq!(rejected.selected_subprotocol, None);
    }

    #[test]
    fn ws_session_emits_on_connect_and_matches_on_message_replies() {
        let config = WsRulesConfig {
            on_connect: vec![WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: r#"{"op":"welcome"}"#.to_owned(),
            }],
            on_message: vec![WsMessageRule {
                match_operator: MatchOperator::Contains,
                match_value: "ping".to_owned(),
                replies: vec![WsFrameMessage {
                    frame_type: "text".to_owned(),
                    payload: r#"{"op":"pong"}"#.to_owned(),
                }],
            }],
        };

        let connect_only = evaluate_ws_message(&config, None);
        assert!(!connect_only.matched);
        assert_eq!(connect_only.on_connect_frames.len(), 1);
        assert!(connect_only.replies.is_empty());

        let inbound = WsFrameMessage {
            frame_type: "text".to_owned(),
            payload: r#"{"op":"ping"}"#.to_owned(),
        };
        let matched = evaluate_ws_message(&config, Some(&inbound));
        assert!(matched.matched);
        assert_eq!(matched.on_connect_frames.len(), 1);
        assert_eq!(matched.replies.len(), 1);
        assert_eq!(matched.replies[0].payload, r#"{"op":"pong"}"#);

        let unmatched_inbound = WsFrameMessage {
            frame_type: "text".to_owned(),
            payload: r#"{"op":"subscribe"}"#.to_owned(),
        };
        let unmatched = evaluate_ws_message(&config, Some(&unmatched_inbound));
        assert!(!unmatched.matched);
        assert_eq!(unmatched.on_connect_frames.len(), 1);
        assert!(unmatched.replies.is_empty());
        assert!(!unmatched.diagnostics.reasons.is_empty());

        let bad_regex_cfg = WsRulesConfig {
            on_connect: Vec::new(),
            on_message: vec![WsMessageRule {
                match_operator: MatchOperator::Matches,
                match_value: "^[invalid".to_owned(),
                replies: vec![WsFrameMessage {
                    frame_type: "text".to_owned(),
                    payload: "never".to_owned(),
                }],
            }],
        };
        let bad_regex_res = evaluate_ws_message(&bad_regex_cfg, Some(&inbound));
        assert!(!bad_regex_res.matched);
        assert_eq!(
            bad_regex_res.diagnostics.errors[0].code,
            "matcher.invalid_regex"
        );
    }

    #[test]
    fn grpc_matches_normalized_path_case_insensitive_metadata_and_body_jsonpath() {
        let mut metadata = BTreeMap::new();
        metadata.insert("X-Trace-Id".to_owned(), "tr-98765".to_owned());

        let unary_req = GrpcRequest {
            path: "/payment.PaymentService/Authorize".to_owned(),
            metadata,
            body_json: Some(json!({ "amount_cents": 2500, "currency": "CNY" })),
        };
        let unary_rule = GrpcStubRule {
            path: "payment.PaymentService/Authorize".to_owned(),
            call_type: "unary".to_owned(),
            grpc_status: "OK".to_owned(),
            metadata_predicates: vec![PredicateRule {
                target: "metadata:x-trace-id".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
                case_insensitive: false,
            }],
            ..GrpcStubRule::default()
        };
        let unary_res = match_grpc(&unary_req, &unary_rule);
        assert!(unary_res.matched);
        assert_eq!(unary_res.grpc_status, "OK");
        assert_eq!(unary_res.call_type, "unary");

        let stream_req = GrpcRequest {
            path: "/payment.PaymentService/WatchSettlements".to_owned(),
            metadata: BTreeMap::new(),
            body_json: Some(json!({ "merchant_id": "mch-101" })),
        };
        let stream_rule = GrpcStubRule {
            path: "/payment.PaymentService/WatchSettlements".to_owned(),
            call_type: "server_streaming".to_owned(),
            body_predicates: vec![PredicateRule {
                target: "jsonpath:$.merchant_id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("mch-101")),
                case_insensitive: false,
            }],
            ..GrpcStubRule::default()
        };
        let stream_res = match_grpc(&stream_req, &stream_rule);
        assert!(stream_res.matched);
        assert_eq!(stream_res.call_type, "server_streaming");
        assert_eq!(stream_res.grpc_status, "OK");

        let mismatch_res = match_grpc(
            &GrpcRequest {
                body_json: Some(json!({ "merchant_id": "mch-999" })),
                ..stream_req
            },
            &stream_rule,
        );
        assert!(!mismatch_res.matched);
        assert_eq!(mismatch_res.grpc_status, "");
    }

    #[test]
    fn bare_field_names_are_not_hijacked_by_request_target_keywords() {
        let mut headers = BTreeMap::new();
        headers.insert("Status".to_owned(), "active".to_owned());

        let gql_req = GraphQlRequest {
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            headers: headers.clone(),
            variables: Some(Value::Null),
            body: Some(json!({
                "operationName": "UpdateOrder",
                "variables": { "status": "PAID", "method": "card" }
            })),
            ..GraphQlRequest::default()
        };
        let gql_rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            operation_name: Some("UpdateOrder".to_owned()),
            header_predicates: vec![PredicateRule {
                target: "status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("active")),
                case_insensitive: false,
            }],
            variable_predicates: vec![
                PredicateRule {
                    target: "status".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("PAID")),
                    case_insensitive: false,
                },
                PredicateRule {
                    target: "method".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("card")),
                    case_insensitive: false,
                },
            ],
            ..GraphQlStubRule::default()
        };
        assert!(match_graphql(&gql_req, &gql_rule).matched);

        let mut sse_headers = headers.clone();
        sse_headers.insert("Accept".to_owned(), "text/event-stream".to_owned());
        let sse_rule = SseStubRule {
            path: "/events".to_owned(),
            header_predicates: vec![PredicateRule {
                target: "status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("active")),
                case_insensitive: false,
            }],
            ..SseStubRule::default()
        };
        assert!(
            match_sse(
                &SseRequest {
                    method: "GET".to_owned(),
                    path: "/events".to_owned(),
                    headers: sse_headers,
                    ..SseRequest::default()
                },
                &sse_rule
            )
            .matched
        );

        let mut ws_headers = headers;
        ws_headers.insert("Upgrade".to_owned(), "websocket".to_owned());
        let ws_rule = WsHandshakeRule {
            path: "/ws".to_owned(),
            header_predicates: vec![PredicateRule {
                target: "status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("active")),
                case_insensitive: false,
            }],
            ..WsHandshakeRule::default()
        };
        assert_eq!(
            match_ws_handshake(
                &WsHandshakeRequest {
                    method: "GET".to_owned(),
                    path: "/ws".to_owned(),
                    headers: ws_headers,
                },
                &ws_rule
            )
            .status_code,
            101
        );

        let mut metadata = BTreeMap::new();
        metadata.insert("Status".to_owned(), "ready".to_owned());
        let grpc_req = GrpcRequest {
            path: "/orders.OrderService/Get".to_owned(),
            metadata,
            body_json: Some(json!({ "status": "CONFIRMED", "path": "/orders/get" })),
        };
        let grpc_rule = GrpcStubRule {
            path: "/orders.OrderService/Get".to_owned(),
            metadata_predicates: vec![PredicateRule {
                target: "status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("ready")),
                case_insensitive: false,
            }],
            body_predicates: vec![
                PredicateRule {
                    target: "status".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("CONFIRMED")),
                    case_insensitive: false,
                },
                PredicateRule {
                    target: "path".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("/orders/get")),
                    case_insensitive: false,
                },
            ],
            ..GrpcStubRule::default()
        };
        assert!(match_grpc(&grpc_req, &grpc_rule).matched);
    }

    #[test]
    fn graphql_request_from_http_parts_supports_get_query_params_and_post_priority() {
        let mut get_query = BTreeMap::new();
        get_query.insert(
            "query".to_owned(),
            "query GetOrder($id: ID!) { order(id: $id) { id } }".to_owned(),
        );
        get_query.insert("operationName".to_owned(), "GetOrder".to_owned());
        get_query.insert("variables".to_owned(), r#"{"id":"ord-77"}"#.to_owned());

        let get_req = GraphQlRequest::from_http_parts(
            "GET".to_owned(),
            "/graphql".to_owned(),
            BTreeMap::new(),
            &get_query,
            None,
        );
        assert_eq!(get_req.operation_name.as_deref(), Some("GetOrder"));
        assert_eq!(
            get_req.query.as_deref(),
            Some("query GetOrder($id: ID!) { order(id: $id) { id } }")
        );
        assert_eq!(get_req.variables, Some(json!({"id": "ord-77"})));
        assert_eq!(
            get_req.body.as_ref().and_then(|b| b.get("operationName")),
            Some(&json!("GetOrder"))
        );

        let rule = GraphQlStubRule {
            path: "/graphql".to_owned(),
            operation_name: Some("GetOrder".to_owned()),
            variable_predicates: vec![PredicateRule {
                target: "id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("ord-77")),
                case_insensitive: false,
            }],
            ..GraphQlStubRule::default()
        };
        assert!(match_graphql(&get_req, &rule).matched);

        // Body fields take precedence when both POST JSON body and query params exist.
        let post_req = GraphQlRequest::from_http_parts(
            "POST".to_owned(),
            "/graphql".to_owned(),
            BTreeMap::new(),
            &get_query,
            Some(json!({
                "operationName": "FromBody",
                "query": "query FromBody { ok }",
                "variables": { "id": "body-1" }
            })),
        );
        assert_eq!(post_req.operation_name.as_deref(), Some("FromBody"));
        assert_eq!(post_req.variables, Some(json!({"id": "body-1"})));
    }
}
