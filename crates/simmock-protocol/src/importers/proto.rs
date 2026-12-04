//! Pure-Rust Protocol Buffers (`.proto`) parser, importer, and exporter.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use simmock_matcher::{MatchMode, MatchOperator, MatchType};
use simmock_template::BilingualError;

use crate::exchange::{
    compute_stats, current_rfc3339, sanitize_slug, unsupported_jmx_error, ImportDiagnostic,
    ImportFormat, ImportOptions, ImportReport, ImportWarningSeverity,
};
use crate::model::{
    ApiSpec, AssertionSpec, AssetKind, AssetManifestEntry, BankSpec, ExampleStub, GrpcCallType,
    GrpcMethodSpec, ProjectMeta, ProtocolKind, SimMockProjectEnvelope, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

const MAX_PROTO_DEPTH: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LAngle,
    RAngle,
    LBracket,
    RBracket,
    Semi,
    Eq,
    Comma,
    Dot,
    Other(char),
}

#[derive(Debug, Clone)]
struct ProtoEnum {
    values: Vec<String>,
}

#[derive(Debug, Clone)]
enum ProtoFieldKind {
    Regular { type_name: String, repeated: bool },
    Map { key_type: String, value_type: String },
}

#[derive(Debug, Clone)]
struct ProtoField {
    name: String,
    kind: ProtoFieldKind,
}

#[derive(Debug, Clone, Default)]
struct ProtoMessage {
    fields: Vec<ProtoField>,
    oneofs: Vec<Vec<ProtoField>>,
    nested_messages: HashMap<String, ProtoMessage>,
    nested_enums: HashMap<String, ProtoEnum>,
}

#[derive(Debug, Clone)]
struct ProtoRpc {
    name: String,
    req_stream: bool,
    resp_type: String,
    resp_stream: bool,
}

#[derive(Debug, Clone)]
struct ProtoService {
    name: String,
    rpcs: Vec<ProtoRpc>,
}

#[derive(Debug, Default)]
struct ProtoFileAst {
    package: String,
    imports: Vec<String>,
    messages: HashMap<String, ProtoMessage>,
    enums: HashMap<String, ProtoEnum>,
    services: Vec<ProtoService>,
}

/// Parses a `.proto` schema in pure Rust (zero `protoc` binary, zero `Command`)
/// and converts its services/RPCs into a [`SimMockProjectEnvelope`] wrapped in [`ImportReport`].
pub fn import_proto(raw: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 `.proto` 定义",
            "Import input is empty; provide a valid `.proto` schema",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let stripped = strip_proto_comments(trimmed)?;
    let tokens = tokenize_proto(&stripped)?;
    let ast = parse_proto_tokens(&tokens)?;

    let total_rpcs: usize = ast.services.iter().map(|svc| svc.rpcs.len()).sum();
    if ast.services.is_empty() || total_rpcs == 0 {
        return Err(invalid_proto_error(
            "no `service` / `rpc` definitions found in `.proto` schema",
        ));
    }

    let default_name = if !ast.package.is_empty() {
        ast.package.as_str()
    } else {
        ast.services[0].name.as_str()
    };
    let project_name = options
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_string();
    let project_code = options
        .project_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_slug(s, "proto-service"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "proto-service"));

    let sha256 = hex::encode(Sha256::digest(raw.as_bytes()));
    let asset_key = format!("proto-{project_code}");
    let asset = AssetManifestEntry {
        asset_key: asset_key.clone(),
        kind: AssetKind::Proto,
        relative_path: format!("protos/{project_code}.proto"),
        sha256,
        size_bytes: raw.len() as u64,
        mime_type: "text/plain".to_string(),
    };

    let mut diagnostics = Vec::new();
    for imp in &ast.imports {
        diagnostics.push(ImportDiagnostic {
            severity: ImportWarningSeverity::Info,
            code: "protocol.proto_external_import".to_string(),
            message_zh: format!("`.proto` 引用了外部文件 `{imp}`，未加载外部文件时其类型将使用默认空对象占位"),
            message_en: format!("`.proto` imports `{imp}`; external types without local definitions fall back to empty objects"),
            location: Some(imp.clone()),
        });
    }

    let mut directories = BTreeSet::new();
    let mut apis = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for svc in &ast.services {
        let full_service = if ast.package.is_empty() {
            svc.name.clone()
        } else {
            format!("{}.{}", ast.package, svc.name)
        };
        let directory_path = format!("/{full_service}");
        directories.insert(directory_path.clone());

        for rpc in &svc.rpcs {
            let path = format!("/{full_service}/{}", rpc.name);
            if !seen_paths.insert(path.clone()) {
                diagnostics.push(ImportDiagnostic {
                    severity: ImportWarningSeverity::Warning,
                    code: "protocol.duplicate_grpc_rpc".to_string(),
                    message_zh: format!("跳过重复的 gRPC 方法 `{path}`"),
                    message_en: format!("Skipped duplicate gRPC method `{path}`"),
                    location: Some(path),
                });
                continue;
            }

            let call_type = match (rpc.req_stream, rpc.resp_stream) {
                (false, false) => GrpcCallType::Unary,
                (false, true) => GrpcCallType::ServerStreaming,
                (true, false) => GrpcCallType::ClientStreaming,
                (true, true) => GrpcCallType::BidiStreaming,
            };

            let stub_value = synthesize_response_value(
                &ast,
                &rpc.resp_type,
                &path,
                &mut diagnostics,
            );
            let response_body = serde_json::to_string_pretty(&stub_value)
                .unwrap_or_else(|_| "{}".to_string());

            let sort_order = i32::try_from(apis.len()).unwrap_or(i32::MAX);
            apis.push(ApiSpec {
                protocol: ProtocolKind::Grpc,
                directory_path: directory_path.clone(),
                method: "POST".to_string(),
                path,
                match_type: MatchType::Exact,
                priority: 0,
                name: rpc.name.clone(),
                description: String::new(),
                sort_order,
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                grpc: Some(GrpcMethodSpec {
                    proto_asset_key: asset_key.clone(),
                    service: full_service.clone(),
                    method_name: rpc.name.clone(),
                    call_type,
                    use_reflection: true,
                }),
                assertions: vec![AssertionSpec {
                    target: "grpc_status".to_string(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(Value::String("OK".to_string())),
                }],
                examples: vec![ExampleStub {
                    name: "ok".to_string(),
                    match_headers: BTreeMap::new(),
                    match_query: BTreeMap::new(),
                    match_body: BTreeMap::new(),
                    match_mode: MatchMode::All,
                    match_path_params: BTreeMap::new(),
                    pre_steps: Vec::new(),
                    status_code: 200,
                    response_headers: BTreeMap::new(),
                    response_body,
                    response_format: "json".to_string(),
                    response_delay: 0,
                    delay_strategy: "fixed".to_string(),
                    delay_min: 0,
                    delay_max: 0,
                    asset_delivery: "inline".to_string(),
                    is_recorded: false,
                    sort_order: 0,
                    is_default: true,
                    sse_events: None,
                    ws_rules: None,
                }],
            });
        }
    }

    let project = SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_string(),
        exported_at: current_rfc3339(),
        project: ProjectMeta {
            code: project_code,
            name: project_name,
            description: String::new(),
            faker_locale: options.faker_locale.clone(),
            base_path: String::new(),
            default_port: options.default_port,
            global_headers: BTreeMap::new(),
            upstream_proxy: None,
        },
        directories: directories.into_iter().collect(),
        environments: Vec::new(),
        apis,
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: vec![asset],
    };

    validate_project_secrets(&project)?;

    let stats = compute_stats(&project, 0, 0);
    Ok(ImportReport {
        format: ImportFormat::Proto,
        project,
        diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

/// Validates secrets and exports gRPC APIs from a [`SimMockProjectEnvelope`] as `.proto` text.
pub fn export_proto(project: &SimMockProjectEnvelope) -> Result<String, BilingualError> {
    validate_project_secrets(project)?;

    let grpc_apis: Vec<&ApiSpec> = project
        .apis
        .iter()
        .filter(|api| api.protocol == ProtocolKind::Grpc)
        .collect();
    if grpc_apis.is_empty() {
        return Err(BilingualError::new(
            "protocol.no_grpc_apis",
            "项目中没有可导出的 gRPC 接口",
            "Project contains no gRPC APIs to export as `.proto`",
        ));
    }

    struct ExportRpc<'a> {
        method_name: String,
        call_type: GrpcCallType,
        req_msg_name: String,
        resp_msg_name: String,
        api: &'a ApiSpec,
    }

    let mut grouped: BTreeMap<String, Vec<&ApiSpec>> = BTreeMap::new();
    for api in grpc_apis {
        let service_name = if let Some(grpc) = &api.grpc {
            grpc.service.clone()
        } else {
            let trimmed = api.path.trim_start_matches('/');
            trimmed
                .split_once('/')
                .map(|(svc, _)| svc.to_string())
                .unwrap_or_else(|| "SimMockService".to_string())
        };
        grouped.entry(service_name).or_default().push(api);
    }

    let inferred_package = grouped
        .keys()
        .find_map(|svc| svc.rsplit_once('.').map(|(pkg, _)| pkg.to_string()))
        .unwrap_or_default();

    let mut method_name_counts: HashMap<String, usize> = HashMap::new();
    for apis in grouped.values() {
        for api in apis {
            let method_name = resolve_export_method_name(api);
            *method_name_counts.entry(method_name).or_insert(0) += 1;
        }
    }

    let mut services_out: Vec<(String, Vec<ExportRpc<'_>>)> = Vec::new();
    let mut used_msg_names = BTreeSet::new();

    for (full_service, apis) in grouped {
        let short_service = if !inferred_package.is_empty() {
            full_service
                .strip_prefix(&format!("{inferred_package}."))
                .map(str::to_string)
                .unwrap_or_else(|| {
                    full_service
                        .rsplit_once('.')
                        .map(|(_, s)| s.to_string())
                        .unwrap_or_else(|| full_service.clone())
                })
        } else {
            full_service
                .rsplit_once('.')
                .map(|(_, s)| s.to_string())
                .unwrap_or_else(|| full_service.clone())
        };
        let short_service_ident = to_proto_ident(&short_service, "Service");

        let mut rpcs = Vec::new();
        for api in apis {
            let method_name = to_proto_ident(&resolve_export_method_name(api), "Call");
            let call_type = api
                .grpc
                .as_ref()
                .map_or(GrpcCallType::Unary, |g| g.call_type);
            let needs_prefix = method_name_counts
                .get(&method_name)
                .copied()
                .unwrap_or(0)
                > 1;
            let base_prefix = if needs_prefix {
                format!("{short_service_ident}{method_name}")
            } else {
                method_name.clone()
            };
            let req_msg_name = unique_msg_name(&format!("{base_prefix}Request"), &mut used_msg_names);
            let resp_msg_name =
                unique_msg_name(&format!("{base_prefix}Response"), &mut used_msg_names);

            rpcs.push(ExportRpc {
                method_name,
                call_type,
                req_msg_name,
                resp_msg_name,
                api,
            });
        }
        services_out.push((short_service_ident, rpcs));
    }

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "syntax = \"proto3\";");
    let _ = writeln!(out);
    if !inferred_package.is_empty() {
        let _ = writeln!(out, "package {inferred_package};");
        let _ = writeln!(out);
    }

    for (_, rpcs) in &services_out {
        for rpc in rpcs {
            let req_obj = extract_export_request_object(rpc.api);
            render_proto_message(&mut out, &rpc.req_msg_name, &req_obj, 0);
            let _ = writeln!(out);

            let resp_obj = extract_export_response_object(rpc.api);
            render_proto_message(&mut out, &rpc.resp_msg_name, &resp_obj, 0);
            let _ = writeln!(out);
        }
    }

    for (svc_idx, (svc_name, rpcs)) in services_out.iter().enumerate() {
        if svc_idx > 0 {
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "service {svc_name} {{");
        for rpc in rpcs {
            let req_part = match rpc.call_type {
                GrpcCallType::ClientStreaming | GrpcCallType::BidiStreaming => {
                    format!("stream {}", rpc.req_msg_name)
                }
                GrpcCallType::Unary | GrpcCallType::ServerStreaming => rpc.req_msg_name.clone(),
            };
            let resp_part = match rpc.call_type {
                GrpcCallType::ServerStreaming | GrpcCallType::BidiStreaming => {
                    format!("stream {}", rpc.resp_msg_name)
                }
                GrpcCallType::Unary | GrpcCallType::ClientStreaming => rpc.resp_msg_name.clone(),
            };
            let _ = writeln!(
                out,
                "  rpc {} ({req_part}) returns ({resp_part});",
                rpc.method_name
            );
        }
        let _ = writeln!(out, "}}");
    }

    Ok(out)
}

fn resolve_export_method_name(api: &ApiSpec) -> String {
    if let Some(grpc) = &api.grpc {
        if !grpc.method_name.trim().is_empty() {
            return grpc.method_name.trim().to_string();
        }
    }
    let trimmed = api.path.trim_start_matches('/');
    trimmed
        .rsplit_once('/')
        .map(|(_, method)| method.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| api.name.clone())
}

fn unique_msg_name(candidate: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(candidate.to_string()) {
        return candidate.to_string();
    }
    let mut idx = 2usize;
    loop {
        let next = format!("{candidate}{idx}");
        if used.insert(next.clone()) {
            return next;
        }
        idx += 1;
    }
}

fn extract_export_request_object(api: &ApiSpec) -> Map<String, Value> {
    let stub = api
        .examples
        .iter()
        .find(|ex| ex.is_default)
        .or_else(|| api.examples.first());
    let Some(stub) = stub else {
        return Map::new();
    };
    let mut map = Map::new();
    for (k, v) in &stub.match_body {
        if !k.starts_with('$') {
            map.insert(k.clone(), v.clone());
        }
    }
    map
}

fn extract_export_response_object(api: &ApiSpec) -> Map<String, Value> {
    let stub = api
        .examples
        .iter()
        .find(|ex| ex.is_default)
        .or_else(|| api.examples.first());
    let Some(stub) = stub else {
        return Map::new();
    };
    serde_json::from_str::<Value>(&stub.response_body)
        .ok()
        .and_then(|val| val.as_object().cloned())
        .unwrap_or_default()
}

fn render_proto_message(
    out: &mut String,
    msg_name: &str,
    fields: &Map<String, Value>,
    depth: usize,
) {
    if fields.is_empty() {
        let _ = writeln!(out, "message {msg_name} {{}}");
        return;
    }

    let _ = writeln!(out, "message {msg_name} {{");
    let mut nested_defs: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut used_nested_names = BTreeSet::new();
    let mut used_field_names = BTreeSet::new();
    let mut field_lines: Vec<String> = Vec::new();

    for (idx, (raw_key, val)) in fields.iter().enumerate() {
        let tag = idx + 1;
        let field_ident = unique_field_ident(raw_key, &mut used_field_names);
        let proto_type = infer_proto_type_from_json(
            raw_key,
            val,
            depth,
            &mut nested_defs,
            &mut used_nested_names,
        );
        field_lines.push(format!("  {proto_type} {field_ident} = {tag};"));
    }

    for (nested_name, nested_obj) in nested_defs {
        let mut nested_buf = String::new();
        render_proto_message(&mut nested_buf, &nested_name, &nested_obj, depth + 1);
        for line in nested_buf.lines() {
            let _ = writeln!(out, "  {line}");
        }
    }

    for line in field_lines {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "}}");
}

fn infer_proto_type_from_json(
    key: &str,
    val: &Value,
    depth: usize,
    nested_defs: &mut Vec<(String, Map<String, Value>)>,
    used_nested_names: &mut BTreeSet<String>,
) -> String {
    match val {
        Value::Bool(_) => "bool".to_string(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int64".to_string()
            } else {
                "double".to_string()
            }
        }
        Value::String(_) | Value::Null => "string".to_string(),
        Value::Array(items) => {
            let elem_ty = match items.first() {
                Some(first) => infer_proto_type_from_json(
                    key,
                    first,
                    depth,
                    nested_defs,
                    used_nested_names,
                ),
                None => "string".to_string(),
            };
            let clean_elem = elem_ty
                .strip_prefix("repeated ")
                .unwrap_or(&elem_ty)
                .to_string();
            format!("repeated {clean_elem}")
        }
        Value::Object(map) => {
            if depth >= MAX_PROTO_DEPTH || map.is_empty() {
                return "string".to_string();
            }
            let base = to_pascal_ident(key, "NestedItem");
            let nested_name = unique_msg_name(&base, used_nested_names);
            nested_defs.push((nested_name.clone(), map.clone()));
            nested_name
        }
    }
}

fn to_proto_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    while out.starts_with('_') {
        out.remove(0);
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        let prefix = if out.is_empty() {
            fallback.to_string()
        } else {
            format!("f_{out}")
        };
        return prefix;
    }
    out
}

fn unique_field_ident(raw: &str, used: &mut BTreeSet<String>) -> String {
    let base = to_proto_ident(raw, "field").to_ascii_lowercase();
    if used.insert(base.clone()) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn to_pascal_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap_next {
                out.push(ch.to_ascii_uppercase());
                cap_next = false;
            } else {
                out.push(ch);
            }
        } else {
            cap_next = true;
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        fallback.to_string()
    } else {
        out
    }
}

pub(crate) fn strip_proto_comments(raw: &str) -> Result<String, BilingualError> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut quote: Option<char> = None;

    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            out.push(ch);
            if ch == '\\' {
                i += 1;
                if i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                }
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }

        if ch == '/' && i + 1 < chars.len() {
            if chars[i + 1] == '/' {
                i += 2;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if chars[i + 1] == '*' {
                i += 2;
                let mut closed = false;
                while i + 1 < chars.len() {
                    if chars[i] == '*' && chars[i + 1] == '/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                if !closed {
                    return Err(invalid_proto_error("unterminated `/* ... */` block comment"));
                }
                out.push(' ');
                continue;
            }
        }

        out.push(ch);
        i += 1;
    }

    if quote.is_some() {
        return Err(invalid_proto_error("unterminated string literal"));
    }

    Ok(out)
}

fn tokenize_proto(src: &str) -> Result<Vec<Token>, BilingualError> {
    let chars: Vec<char> = src.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }

        if ch == '"' || ch == '\'' {
            let quote = ch;
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' {
                    i += 1;
                    if i < chars.len() {
                        val.push(chars[i]);
                        i += 1;
                    }
                    continue;
                }
                if c == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                val.push(c);
                i += 1;
            }
            if !closed {
                return Err(invalid_proto_error("unterminated string literal"));
            }
            tokens.push(Token::Str(val));
            continue;
        }

        if ch.is_ascii_alphanumeric() || ch == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            tokens.push(Token::Ident(word));
            continue;
        }

        let tok = match ch {
            '{' => Token::LBrace,
            '}' => Token::RBrace,
            '(' => Token::LParen,
            ')' => Token::RParen,
            '<' => Token::LAngle,
            '>' => Token::RAngle,
            '[' => Token::LBracket,
            ']' => Token::RBracket,
            ';' => Token::Semi,
            '=' => Token::Eq,
            ',' => Token::Comma,
            '.' => Token::Dot,
            other => Token::Other(other),
        };
        tokens.push(tok);
        i += 1;
    }

    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect_ident(&mut self, context: &str) -> Result<String, BilingualError> {
        match self.next() {
            Some(Token::Ident(s)) => Ok(s.clone()),
            other => Err(invalid_proto_error(&format!(
                "expected identifier for {context}, found {other:?}"
            ))),
        }
    }

    fn expect_token(&mut self, expected: &Token, context: &str) -> Result<(), BilingualError> {
        match self.next() {
            Some(tok) if tok == expected => Ok(()),
            other => Err(invalid_proto_error(&format!(
                "expected {expected:?} in {context}, found {other:?}"
            ))),
        }
    }

    fn read_qualified_name(&mut self, context: &str) -> Result<String, BilingualError> {
        let mut out = String::new();
        if matches!(self.peek(), Some(Token::Dot)) {
            self.next();
            out.push('.');
        }
        out.push_str(&self.expect_ident(context)?);
        while matches!(self.peek(), Some(Token::Dot)) {
            self.next();
            out.push('.');
            out.push_str(&self.expect_ident(context)?);
        }
        Ok(out)
    }

    fn skip_balanced_braces(&mut self, context: &str) -> Result<(), BilingualError> {
        self.expect_token(&Token::LBrace, context)?;
        let mut depth = 1usize;
        while depth > 0 {
            match self.next() {
                Some(Token::LBrace) => depth += 1,
                Some(Token::RBrace) => depth -= 1,
                Some(_) => {}
                None => return Err(invalid_proto_error(&format!("unclosed `{{` in {context}"))),
            }
        }
        Ok(())
    }

    fn skip_statement(&mut self, context: &str) -> Result<(), BilingualError> {
        let mut brace_depth = 0usize;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        loop {
            match self.next() {
                Some(Token::LBrace) => brace_depth += 1,
                Some(Token::RBrace) => {
                    if brace_depth == 0 {
                        return Err(invalid_proto_error(&format!("unexpected `}}` in {context}")));
                    }
                    brace_depth -= 1;
                    if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                        if matches!(self.peek(), Some(Token::Semi)) {
                            self.next();
                        }
                        return Ok(());
                    }
                }
                Some(Token::LParen) => paren_depth += 1,
                Some(Token::RParen) => paren_depth = paren_depth.saturating_sub(1),
                Some(Token::LBracket) => bracket_depth += 1,
                Some(Token::RBracket) => bracket_depth = bracket_depth.saturating_sub(1),
                Some(Token::Semi) if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                    return Ok(());
                }
                Some(_) => {}
                None => {
                    return Err(invalid_proto_error(&format!(
                        "unexpected EOF while reading {context}"
                    )));
                }
            }
        }
    }

    fn skip_field_options_and_semi(&mut self, context: &str) -> Result<(), BilingualError> {
        if matches!(self.peek(), Some(Token::LBracket)) {
            self.next();
            let mut depth = 1usize;
            while depth > 0 {
                match self.next() {
                    Some(Token::LBracket) => depth += 1,
                    Some(Token::RBracket) => depth -= 1,
                    Some(_) => {}
                    None => {
                        return Err(invalid_proto_error(&format!(
                            "unclosed `[` in {context}"
                        )));
                    }
                }
            }
        }
        if matches!(self.peek(), Some(Token::Semi)) {
            self.next();
            Ok(())
        } else {
            self.skip_statement(context)
        }
    }
}

fn parse_proto_tokens(tokens: &[Token]) -> Result<ProtoFileAst, BilingualError> {
    let mut parser = Parser::new(tokens);
    let mut ast = ProtoFileAst::default();

    while let Some(tok) = parser.peek().cloned() {
        match tok {
            Token::Semi => {
                parser.next();
            }
            Token::Ident(kw) => match kw.as_str() {
                "syntax" | "edition" => {
                    parser.next();
                    parser.expect_token(&Token::Eq, &kw)?;
                    match parser.next() {
                        Some(Token::Str(ver)) => {
                            if kw == "syntax" && ver != "proto3" && ver != "proto2" {
                                return Err(invalid_proto_error(&format!(
                                    "unsupported proto syntax `{ver}`"
                                )));
                            }
                        }
                        other => {
                            return Err(invalid_proto_error(&format!(
                                "expected syntax string literal, found {other:?}"
                            )));
                        }
                    }
                    parser.expect_token(&Token::Semi, &kw)?;
                }
                "package" => {
                    parser.next();
                    ast.package = parser.read_qualified_name("package")?;
                    parser.expect_token(&Token::Semi, "package")?;
                }
                "import" => {
                    parser.next();
                    if matches!(parser.peek(), Some(Token::Ident(mod_kw)) if mod_kw == "public" || mod_kw == "weak")
                    {
                        parser.next();
                    }
                    match parser.next() {
                        Some(Token::Str(path)) => ast.imports.push(path.clone()),
                        other => {
                            return Err(invalid_proto_error(&format!(
                                "expected import path string, found {other:?}"
                            )));
                        }
                    }
                    parser.expect_token(&Token::Semi, "import")?;
                }
                "option" => {
                    parser.next();
                    parser.skip_statement("option")?;
                }
                "extend" => {
                    parser.next();
                    let _ = parser.read_qualified_name("extend")?;
                    parser.skip_balanced_braces("extend")?;
                }
                "enum" => {
                    parser.next();
                    let name = parser.expect_ident("enum name")?;
                    let enum_def = parse_enum(&mut parser)?;
                    ast.enums.insert(name, enum_def);
                }
                "message" => {
                    parser.next();
                    let name = parser.expect_ident("message name")?;
                    let msg_def = parse_message(&mut parser)?;
                    ast.messages.insert(name, msg_def);
                }
                "service" => {
                    parser.next();
                    let svc = parse_service(&mut parser)?;
                    ast.services.push(svc);
                }
                other => {
                    return Err(invalid_proto_error(&format!(
                        "unexpected top-level declaration `{other}`"
                    )));
                }
            },
            other => {
                return Err(invalid_proto_error(&format!(
                    "unexpected top-level token {other:?}"
                )));
            }
        }
    }

    Ok(ast)
}

fn parse_enum(parser: &mut Parser<'_>) -> Result<ProtoEnum, BilingualError> {
    parser.expect_token(&Token::LBrace, "enum body")?;
    let mut values = Vec::new();
    while let Some(tok) = parser.peek().cloned() {
        match tok {
            Token::RBrace => {
                parser.next();
                return Ok(ProtoEnum { values });
            }
            Token::Semi => {
                parser.next();
            }
            Token::Ident(kw) if kw == "option" || kw == "reserved" => {
                parser.next();
                parser.skip_statement("enum statement")?;
            }
            Token::Ident(variant) => {
                parser.next();
                values.push(variant);
                parser.skip_statement("enum variant")?;
            }
            other => {
                return Err(invalid_proto_error(&format!(
                    "unexpected token in enum body: {other:?}"
                )));
            }
        }
    }
    Err(invalid_proto_error("unclosed `enum` block"))
}

fn parse_message(parser: &mut Parser<'_>) -> Result<ProtoMessage, BilingualError> {
    parser.expect_token(&Token::LBrace, "message body")?;
    let mut msg = ProtoMessage::default();

    while let Some(tok) = parser.peek().cloned() {
        match tok {
            Token::RBrace => {
                parser.next();
                return Ok(msg);
            }
            Token::Semi => {
                parser.next();
            }
            Token::Ident(kw) => match kw.as_str() {
                "message" => {
                    parser.next();
                    let name = parser.expect_ident("nested message name")?;
                    let nested = parse_message(parser)?;
                    msg.nested_messages.insert(name, nested);
                }
                "enum" => {
                    parser.next();
                    let name = parser.expect_ident("nested enum name")?;
                    let nested = parse_enum(parser)?;
                    msg.nested_enums.insert(name, nested);
                }
                "oneof" => {
                    parser.next();
                    let _oneof_name = parser.expect_ident("oneof name")?;
                    let oneof_fields = parse_oneof(parser)?;
                    msg.oneofs.push(oneof_fields);
                }
                "option" | "reserved" | "extensions" => {
                    parser.next();
                    parser.skip_statement(&kw)?;
                }
                "extend" => {
                    parser.next();
                    let _ = parser.read_qualified_name("extend")?;
                    parser.skip_balanced_braces("extend")?;
                }
                "map" => {
                    parser.next();
                    let field = parse_map_field(parser)?;
                    msg.fields.push(field);
                }
                _ => {
                    let field = parse_regular_field(parser)?;
                    msg.fields.push(field);
                }
            },
            Token::Dot => {
                let field = parse_regular_field(parser)?;
                msg.fields.push(field);
            }
            other => {
                return Err(invalid_proto_error(&format!(
                    "unexpected token in message body: {other:?}"
                )));
            }
        }
    }

    Err(invalid_proto_error("unclosed `message` block"))
}

fn parse_oneof(parser: &mut Parser<'_>) -> Result<Vec<ProtoField>, BilingualError> {
    parser.expect_token(&Token::LBrace, "oneof body")?;
    let mut fields = Vec::new();
    while let Some(tok) = parser.peek().cloned() {
        match tok {
            Token::RBrace => {
                parser.next();
                return Ok(fields);
            }
            Token::Semi => {
                parser.next();
            }
            Token::Ident(kw) if kw == "option" => {
                parser.next();
                parser.skip_statement("oneof option")?;
            }
            Token::Ident(_) | Token::Dot => {
                let type_name = parser.read_qualified_name("oneof field type")?;
                let name = parser.expect_ident("oneof field name")?;
                parser.expect_token(&Token::Eq, "oneof field tag")?;
                let _tag = parser.expect_ident("oneof field tag number")?;
                parser.skip_field_options_and_semi("oneof field")?;
                fields.push(ProtoField {
                    name,
                    kind: ProtoFieldKind::Regular {
                        type_name,
                        repeated: false,
                    },
                });
            }
            other => {
                return Err(invalid_proto_error(&format!(
                    "unexpected token in oneof body: {other:?}"
                )));
            }
        }
    }
    Err(invalid_proto_error("unclosed `oneof` block"))
}

fn parse_map_field(parser: &mut Parser<'_>) -> Result<ProtoField, BilingualError> {
    parser.expect_token(&Token::LAngle, "map key/value")?;
    let key_type = parser.read_qualified_name("map key type")?;
    parser.expect_token(&Token::Comma, "map separator")?;
    let value_type = parser.read_qualified_name("map value type")?;
    parser.expect_token(&Token::RAngle, "map closing angle")?;
    let name = parser.expect_ident("map field name")?;
    parser.expect_token(&Token::Eq, "map field tag")?;
    let _tag = parser.expect_ident("map field tag number")?;
    parser.skip_field_options_and_semi("map field")?;
    Ok(ProtoField {
        name,
        kind: ProtoFieldKind::Map {
            key_type,
            value_type,
        },
    })
}

fn parse_regular_field(parser: &mut Parser<'_>) -> Result<ProtoField, BilingualError> {
    let mut repeated = false;
    if let Some(Token::Ident(label)) = parser.peek() {
        if label == "repeated" {
            repeated = true;
            parser.next();
        } else if label == "optional" || label == "required" {
            parser.next();
        }
    }

    let type_name = parser.read_qualified_name("field type")?;
    if type_name == "group" {
        let name = parser.expect_ident("group field name")?;
        parser.expect_token(&Token::Eq, "group tag")?;
        let _tag = parser.expect_ident("group tag number")?;
        parser.skip_balanced_braces("group body")?;
        return Ok(ProtoField {
            name,
            kind: ProtoFieldKind::Regular {
                type_name: "string".to_string(),
                repeated,
            },
        });
    }

    let name = parser.expect_ident("field name")?;
    parser.expect_token(&Token::Eq, "field tag")?;
    let _tag = parser.expect_ident("field tag number")?;
    parser.skip_field_options_and_semi("message field")?;
    Ok(ProtoField {
        name,
        kind: ProtoFieldKind::Regular {
            type_name,
            repeated,
        },
    })
}

fn parse_service(parser: &mut Parser<'_>) -> Result<ProtoService, BilingualError> {
    let name = parser.expect_ident("service name")?;
    parser.expect_token(&Token::LBrace, "service body")?;
    let mut rpcs = Vec::new();

    while let Some(tok) = parser.peek().cloned() {
        match tok {
            Token::RBrace => {
                parser.next();
                return Ok(ProtoService { name, rpcs });
            }
            Token::Semi => {
                parser.next();
            }
            Token::Ident(kw) if kw == "option" => {
                parser.next();
                parser.skip_statement("service option")?;
            }
            Token::Ident(kw) if kw == "rpc" => {
                parser.next();
                rpcs.push(parse_rpc(parser)?);
            }
            other => {
                return Err(invalid_proto_error(&format!(
                    "unexpected token in service `{name}`: {other:?}"
                )));
            }
        }
    }

    Err(invalid_proto_error(&format!(
        "unclosed `service {name}` block"
    )))
}

fn parse_rpc(parser: &mut Parser<'_>) -> Result<ProtoRpc, BilingualError> {
    let name = parser.expect_ident("rpc name")?;
    parser.expect_token(&Token::LParen, "rpc request type")?;
    let req_stream = if matches!(parser.peek(), Some(Token::Ident(s)) if s == "stream") {
        parser.next();
        true
    } else {
        false
    };
    let _req_type = parser.read_qualified_name("rpc request message")?;
    parser.expect_token(&Token::RParen, "rpc request closing paren")?;

    let returns_kw = parser.expect_ident("`returns` keyword")?;
    if returns_kw != "returns" {
        return Err(invalid_proto_error(&format!(
            "expected `returns` in rpc `{name}`, found `{returns_kw}`"
        )));
    }

    parser.expect_token(&Token::LParen, "rpc response type")?;
    let resp_stream = if matches!(parser.peek(), Some(Token::Ident(s)) if s == "stream") {
        parser.next();
        true
    } else {
        false
    };
    let resp_type = parser.read_qualified_name("rpc response message")?;
    parser.expect_token(&Token::RParen, "rpc response closing paren")?;

    match parser.peek() {
        Some(Token::LBrace) => {
            parser.skip_balanced_braces(&format!("rpc `{name}` options"))?;
            if matches!(parser.peek(), Some(Token::Semi)) {
                parser.next();
            }
        }
        Some(Token::Semi) => {
            parser.next();
        }
        other => {
            return Err(invalid_proto_error(&format!(
                "expected `;` or `{{` after rpc `{name}`, found {other:?}"
            )));
        }
    }

    Ok(ProtoRpc {
        name,
        req_stream,
        resp_type,
        resp_stream,
    })
}

#[derive(Clone)]
enum ResolvedType<'a> {
    Message {
        canonical_key: String,
        msg: &'a ProtoMessage,
    },
    Enum(&'a ProtoEnum),
}

fn synthesize_response_value(
    ast: &ProtoFileAst,
    type_name: &str,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> Value {
    let mut visited_stack = Vec::new();
    match resolve_type_in_scope(ast, &[], type_name) {
        Some(ResolvedType::Message { canonical_key, msg }) => {
            visited_stack.push(canonical_key.clone());
            let mut scope_stack: Vec<String> =
                canonical_key.split('.').map(str::to_string).collect();
            synthesize_message_object(
                ast,
                msg,
                &mut scope_stack,
                &mut visited_stack,
                0,
                diagnostics,
                location,
            )
        }
        Some(ResolvedType::Enum(en)) => synthesize_enum_value(en),
        None => {
            if let Some(wkt) = synthesize_well_known_type(type_name) {
                return wkt;
            }
            diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Info,
                code: "protocol.proto_unresolved_message".to_string(),
                message_zh: format!(
                    "未在 `.proto` 中找到消息类型 `{type_name}`，已使用空 JSON 对象占位"
                ),
                message_en: format!(
                    "Message type `{type_name}` was not found in `.proto`; using empty JSON object stub"
                ),
                location: Some(location.to_string()),
            });
            Value::Object(Map::new())
        }
    }
}

fn synthesize_message_object(
    ast: &ProtoFileAst,
    msg: &ProtoMessage,
    scope_stack: &mut Vec<String>,
    visited_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Value {
    if depth >= MAX_PROTO_DEPTH {
        diagnostics.push(ImportDiagnostic {
            severity: ImportWarningSeverity::Warning,
            code: "protocol.proto_depth_limit".to_string(),
            message_zh: format!(
                "gRPC 消息嵌套超过最大深度（{MAX_PROTO_DEPTH}）或存在循环引用，已截断"
            ),
            message_en: format!(
                "gRPC message nesting exceeded max depth ({MAX_PROTO_DEPTH}) or hit cycle; truncated"
            ),
            location: Some(location.to_string()),
        });
        return Value::Object(Map::new());
    }

    let mut obj = Map::new();
    for field in &msg.fields {
        let val = synthesize_field_value(
            ast,
            field,
            scope_stack,
            visited_stack,
            depth,
            diagnostics,
            location,
        );
        obj.insert(field.name.clone(), val);
    }
    for oneof_fields in &msg.oneofs {
        if let Some(first) = oneof_fields.first() {
            let val = synthesize_field_value(
                ast,
                first,
                scope_stack,
                visited_stack,
                depth,
                diagnostics,
                location,
            );
            obj.insert(first.name.clone(), val);
        }
    }
    Value::Object(obj)
}

#[allow(clippy::too_many_arguments)]
fn synthesize_field_value(
    ast: &ProtoFileAst,
    field: &ProtoField,
    scope_stack: &mut Vec<String>,
    visited_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Value {
    match &field.kind {
        ProtoFieldKind::Map {
            key_type,
            value_type,
        } => {
            let sample_key = if is_integer_scalar(key_type) {
                "0".to_string()
            } else {
                "key".to_string()
            };
            let sample_val = synthesize_named_type(
                ast,
                value_type,
                scope_stack,
                visited_stack,
                depth + 1,
                diagnostics,
                location,
            );
            let mut map = Map::new();
            map.insert(sample_key, sample_val);
            Value::Object(map)
        }
        ProtoFieldKind::Regular {
            type_name,
            repeated,
        } => {
            if *repeated {
                if depth + 1 >= MAX_PROTO_DEPTH {
                    return Value::Array(Vec::new());
                }
                if let Some(ResolvedType::Message { canonical_key, .. }) =
                    resolve_type_in_scope(ast, scope_stack, type_name)
                {
                    if visited_stack.iter().any(|seen| seen == &canonical_key) {
                        return Value::Array(Vec::new());
                    }
                }
                let elem = synthesize_named_type(
                    ast,
                    type_name,
                    scope_stack,
                    visited_stack,
                    depth + 1,
                    diagnostics,
                    location,
                );
                Value::Array(vec![elem])
            } else {
                synthesize_named_type(
                    ast,
                    type_name,
                    scope_stack,
                    visited_stack,
                    depth + 1,
                    diagnostics,
                    location,
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn synthesize_named_type(
    ast: &ProtoFileAst,
    type_name: &str,
    scope_stack: &mut Vec<String>,
    visited_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Value {
    if let Some(scalar) = synthesize_scalar(type_name) {
        return scalar;
    }
    if let Some(wkt) = synthesize_well_known_type(type_name) {
        return wkt;
    }

    match resolve_type_in_scope(ast, scope_stack, type_name) {
        Some(ResolvedType::Enum(en)) => synthesize_enum_value(en),
        Some(ResolvedType::Message { canonical_key, msg }) => {
            if depth >= MAX_PROTO_DEPTH || visited_stack.iter().any(|seen| seen == &canonical_key) {
                return Value::Object(Map::new());
            }
            visited_stack.push(canonical_key.clone());
            let prev_scope = std::mem::replace(
                scope_stack,
                canonical_key.split('.').map(str::to_string).collect(),
            );
            let val = synthesize_message_object(
                ast,
                msg,
                scope_stack,
                visited_stack,
                depth,
                diagnostics,
                location,
            );
            *scope_stack = prev_scope;
            visited_stack.pop();
            val
        }
        None => Value::Object(Map::new()),
    }
}

fn resolve_type_in_scope<'a>(
    ast: &'a ProtoFileAst,
    scope_stack: &[String],
    raw_type: &str,
) -> Option<ResolvedType<'a>> {
    let is_rooted = raw_type.starts_with('.');
    let mut candidate = raw_type.trim_start_matches('.');
    if !ast.package.is_empty() {
        let pkg_prefix = format!("{}.", ast.package);
        if let Some(stripped) = candidate.strip_prefix(&pkg_prefix) {
            candidate = stripped;
        }
    }
    let rel_parts: Vec<&str> = candidate.split('.').collect();
    if rel_parts.is_empty() || rel_parts[0].is_empty() {
        return None;
    }

    let max_prefix = if is_rooted { 0 } else { scope_stack.len() };
    for prefix_len in (0..=max_prefix).rev() {
        let mut full_parts: Vec<&str> = scope_stack[..prefix_len]
            .iter()
            .map(String::as_str)
            .collect();
        full_parts.extend_from_slice(&rel_parts);
        if let Some(found) = lookup_type_from_root(ast, &full_parts) {
            return Some(found);
        }
    }
    None
}

fn lookup_type_from_root<'a>(
    ast: &'a ProtoFileAst,
    parts: &[&str],
) -> Option<ResolvedType<'a>> {
    if parts.is_empty() {
        return None;
    }
    if parts.len() == 1 {
        if let Some(msg) = ast.messages.get(parts[0]) {
            return Some(ResolvedType::Message {
                canonical_key: parts[0].to_string(),
                msg,
            });
        }
        if let Some(en) = ast.enums.get(parts[0]) {
            return Some(ResolvedType::Enum(en));
        }
        return None;
    }

    let mut cur_msg = ast.messages.get(parts[0])?;
    for (idx, part) in parts.iter().enumerate().skip(1) {
        let is_last = idx + 1 == parts.len();
        if is_last {
            if let Some(msg) = cur_msg.nested_messages.get(*part) {
                return Some(ResolvedType::Message {
                    canonical_key: parts.join("."),
                    msg,
                });
            }
            if let Some(en) = cur_msg.nested_enums.get(*part) {
                return Some(ResolvedType::Enum(en));
            }
            return None;
        }
        cur_msg = cur_msg.nested_messages.get(*part)?;
    }
    None
}

fn synthesize_enum_value(en: &ProtoEnum) -> Value {
    match en.values.first() {
        Some(first) => Value::String(first.clone()),
        None => Value::Number(0.into()),
    }
}

fn is_integer_scalar(ty: &str) -> bool {
    matches!(
        ty,
        "int32"
            | "int64"
            | "uint32"
            | "uint64"
            | "sint32"
            | "sint64"
            | "fixed32"
            | "fixed64"
            | "sfixed32"
            | "sfixed64"
    )
}

fn synthesize_scalar(ty: &str) -> Option<Value> {
    match ty {
        "string" | "bytes" => Some(Value::String(String::new())),
        "bool" => Some(Value::Bool(false)),
        "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" | "fixed32" | "fixed64"
        | "sfixed32" | "sfixed64" => Some(Value::Number(0.into())),
        "float" | "double" => Some(serde_json::json!(0.0)),
        _ => None,
    }
}

fn synthesize_well_known_type(ty: &str) -> Option<Value> {
    let clean = ty.trim_start_matches('.');
    match clean {
        "google.protobuf.Empty" | "google.protobuf.Struct" => Some(Value::Object(Map::new())),
        "google.protobuf.Timestamp" => Some(Value::String("2026-12-04T00:00:00Z".to_string())),
        "google.protobuf.Duration" => Some(Value::String("0s".to_string())),
        "google.protobuf.StringValue" | "google.protobuf.BytesValue" => {
            Some(Value::String(String::new()))
        }
        "google.protobuf.BoolValue" => Some(Value::Bool(false)),
        "google.protobuf.Int32Value"
        | "google.protobuf.Int64Value"
        | "google.protobuf.UInt32Value"
        | "google.protobuf.UInt64Value" => Some(Value::Number(0.into())),
        "google.protobuf.FloatValue" | "google.protobuf.DoubleValue" => {
            Some(serde_json::json!(0.0))
        }
        _ => None,
    }
}

fn invalid_proto_error(detail: &str) -> BilingualError {
    BilingualError::new(
        "protocol.invalid_proto",
        format!("无效的 `.proto` 定义：{detail}"),
        format!("Invalid `.proto` schema: {detail}"),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::exchange::ImportFormat;
    use crate::model::{
        ApiSpec, AssetKind, BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec,
        ExampleStub, GrpcCallType, GrpcMethodSpec, ProjectMeta, ProtocolKind, PROJECT_FORMAT,
    };
    use simmock_matcher::{MatchMode, MatchOperator, MatchType};

    const SAMPLE_PROTO: &str = r#"
// Leading line comment
/* Multi-line
   block comment */
syntax = "proto3";

package checkout.payment;

import "google/protobuf/timestamp.proto";
option go_package = "example.com/checkout/payment;paymentpb";

enum PaymentStatus {
  PAYMENT_STATUS_UNSPECIFIED = 0;
  PAYMENT_STATUS_AUTHORIZED = 1;
}

message Money {
  string currency = 1;
  int64 amount_cents = 2;
  bool settled = 3;
  double rate = 4;
  bytes signature = 5;
}

message AuthorizeRequest {
  string order_id = 1;
  Money amount = 2;
  map<string, string> metadata = 3;
}

message AuthorizeResponse {
  message AuditInfo {
    string trace_id = 1;
    int32 attempt = 2;
  }
  enum ResultCode {
    RESULT_OK = 0;
    RESULT_DECLINED = 1;
  }
  string tx_id = 1; // trailing comment with "// inside" note
  PaymentStatus status = 2;
  AuditInfo audit = 3;
  repeated Money splits = 4;
  map<string, int32> counters = 5;
  oneof detail {
    string approval_code = 6;
    string decline_reason = 7;
  }
  optional string note = 8;
  ResultCode code = 9;
}

message EventChunk {
  string event_id = 1;
}

service PaymentService {
  option deprecated = false;
  // Unary
  rpc Authorize (AuthorizeRequest) returns (AuthorizeResponse) {
    option deprecated = false;
  }
  // Server streaming
  rpc WatchEvents (AuthorizeRequest) returns (stream EventChunk);
  // Client streaming
  rpc UploadBatch (stream AuthorizeRequest) returns (AuthorizeResponse);
  // Bidirectional streaming
  rpc ChatStream (stream EventChunk) returns (stream EventChunk);
}
"#;

    #[test]
    fn import_proto_parses_comments_messages_all_four_call_types_and_sha256_manifest() {
        let report = import_proto(SAMPLE_PROTO, &ImportOptions::default())
            .expect("valid .proto should import");
        assert_eq!(report.format, ImportFormat::Proto);
        assert_eq!(report.project.apis.len(), 4);
        assert_eq!(
            report.project.directories,
            vec!["/checkout.payment.PaymentService".to_string()]
        );

        let expected_sha = hex::encode(Sha256::digest(SAMPLE_PROTO.as_bytes()));
        assert_eq!(report.project.assets_manifest.len(), 1);
        let asset = &report.project.assets_manifest[0];
        assert_eq!(asset.kind, AssetKind::Proto);
        assert_eq!(asset.sha256, expected_sha);
        assert_eq!(asset.size_bytes, SAMPLE_PROTO.len() as u64);
        assert_eq!(asset.mime_type, "text/plain");
        assert!(asset.relative_path.starts_with("protos/"));
        assert!(asset.relative_path.ends_with(".proto"));

        let call_types: Vec<(&str, GrpcCallType)> = report
            .project
            .apis
            .iter()
            .map(|api| {
                assert_eq!(api.protocol, ProtocolKind::Grpc);
                assert_eq!(api.method, "POST");
                assert_eq!(api.match_type, MatchType::Exact);
                assert_eq!(api.directory_path, "/checkout.payment.PaymentService");
                assert_eq!(api.assertions.len(), 1);
                assert_eq!(api.assertions[0].target, "grpc_status");
                assert_eq!(api.assertions[0].operator, MatchOperator::EqualTo);
                assert_eq!(
                    api.assertions[0].expected,
                    Some(Value::String("OK".to_string()))
                );
                let grpc = api.grpc.as_ref().expect("grpc spec must be present");
                assert_eq!(grpc.service, "checkout.payment.PaymentService");
                assert_eq!(grpc.proto_asset_key, asset.asset_key);
                assert!(grpc.use_reflection);
                assert_eq!(
                    api.path,
                    format!("/checkout.payment.PaymentService/{}", grpc.method_name)
                );
                (grpc.method_name.as_str(), grpc.call_type)
            })
            .collect();

        assert_eq!(
            call_types,
            vec![
                ("Authorize", GrpcCallType::Unary),
                ("WatchEvents", GrpcCallType::ServerStreaming),
                ("UploadBatch", GrpcCallType::ClientStreaming),
                ("ChatStream", GrpcCallType::BidiStreaming),
            ]
        );

        let auth_stub = &report.project.apis[0].examples[0];
        assert!(auth_stub.is_default);
        assert_eq!(auth_stub.status_code, 200);
        assert_eq!(auth_stub.response_format, "json");
        let parsed_body: Value =
            serde_json::from_str(&auth_stub.response_body).expect("stub response must be JSON");
        assert!(parsed_body["tx_id"].is_string());
        assert_eq!(
            parsed_body["status"],
            Value::String("PAYMENT_STATUS_UNSPECIFIED".to_string())
        );
        assert!(parsed_body["audit"]["trace_id"].is_string());
        assert!(parsed_body["audit"]["attempt"].is_number());
        assert!(parsed_body["splits"].is_array());
        assert!(parsed_body["splits"][0]["currency"].is_string());
        assert!(parsed_body["counters"].is_object());
        assert_eq!(
            parsed_body["code"],
            Value::String("RESULT_OK".to_string())
        );
    }

    #[test]
    fn import_proto_preserves_comment_tokens_inside_string_literals() {
        let proto = r#"
syntax = "proto3";
package demo.comments;
option java_package = "https://example.com//not-a-comment/*keep*/";

message Reply {
  string url = 1 [deprecated = false];
}

service PingService {
  rpc Ping (Reply) returns (Reply);
}
"#;
        let report = import_proto(proto, &ImportOptions::default())
            .expect("string literal containing // and /* */ must not break parser");
        assert_eq!(report.project.apis.len(), 1);
        assert_eq!(
            report.project.apis[0].path,
            "/demo.comments.PingService/Ping"
        );
    }

    #[test]
    fn import_proto_handles_recursive_message_cycles_without_overflow() {
        let proto = r#"
syntax = "proto3";
package tree.demo;

message TreeNode {
  string label = 1;
  TreeNode next = 2;
  repeated TreeNode children = 3;
}

service TreeService {
  rpc GetTree (TreeNode) returns (TreeNode);
}
"#;
        let report = import_proto(proto, &ImportOptions::default())
            .expect("recursive proto message must terminate cleanly");
        let body: Value = serde_json::from_str(&report.project.apis[0].examples[0].response_body)
            .expect("synthesized recursive JSON must be valid");
        assert!(body.is_object());
        assert!(body.get("label").is_some());
    }

    #[test]
    fn import_proto_rejects_empty_jmx_and_zero_service_protos() {
        let empty = import_proto("   \n ", &ImportOptions::default()).expect_err("empty must fail");
        assert_eq!(empty.code, "protocol.empty_input");

        let jmx = import_proto("<jmeterTestPlan></jmeterTestPlan>", &ImportOptions::default())
            .expect_err("jmx must fail");
        assert_eq!(jmx.code, "protocol.unsupported_format_jmx");

        let no_service = import_proto(
            r#"syntax = "proto3"; package only.messages; message Foo { string bar = 1; }"#,
            &ImportOptions::default(),
        )
        .expect_err("proto without service/rpc must fail");
        assert_eq!(no_service.code, "protocol.invalid_proto");
    }

    #[test]
    fn export_proto_validates_secrets_and_renders_all_four_streaming_modes() {
        let mut poisoned = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "grpc-demo".to_string(),
                name: "gRPC Demo".to_string(),
                description: String::new(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: vec!["/acme.billing.BillingService".to_string()],
            environments: vec![EnvironmentSpec {
                slug: "local".to_string(),
                name: "Local".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "API_KEY".to_string(),
                    default_value: Some("leaked-secret".to_string()),
                    is_secret: true,
                    description: String::new(),
                }],
            }],
            apis: vec![
                ApiSpec {
                    protocol: ProtocolKind::Grpc,
                    directory_path: "/acme.billing.BillingService".to_string(),
                    method: "POST".to_string(),
                    path: "/acme.billing.BillingService/Charge".to_string(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "Charge".to_string(),
                    description: String::new(),
                    sort_order: 0,
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    grpc: Some(GrpcMethodSpec {
                        proto_asset_key: "proto-billing".to_string(),
                        service: "acme.billing.BillingService".to_string(),
                        method_name: "Charge".to_string(),
                        call_type: GrpcCallType::Unary,
                        use_reflection: true,
                    }),
                    assertions: Vec::new(),
                    examples: vec![ExampleStub {
                        name: "ok".to_string(),
                        match_headers: BTreeMap::new(),
                        match_query: BTreeMap::new(),
                        match_body: BTreeMap::new(),
                        match_mode: MatchMode::All,
                        match_path_params: BTreeMap::new(),
                        pre_steps: Vec::new(),
                        status_code: 200,
                        response_headers: BTreeMap::new(),
                        response_body: r#"{"receipt_id":"r-1","paid":true,"amount":42}"#.to_string(),
                        response_format: "json".to_string(),
                        response_delay: 0,
                        delay_strategy: "fixed".to_string(),
                        delay_min: 0,
                        delay_max: 0,
                        asset_delivery: "inline".to_string(),
                        is_recorded: false,
                        sort_order: 0,
                        is_default: true,
                        sse_events: None,
                        ws_rules: None,
                    }],
                },
                ApiSpec {
                    protocol: ProtocolKind::Grpc,
                    directory_path: "/acme.billing.BillingService".to_string(),
                    method: "POST".to_string(),
                    path: "/acme.billing.BillingService/StreamInvoices".to_string(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "StreamInvoices".to_string(),
                    description: String::new(),
                    sort_order: 1,
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    grpc: Some(GrpcMethodSpec {
                        proto_asset_key: "proto-billing".to_string(),
                        service: "acme.billing.BillingService".to_string(),
                        method_name: "StreamInvoices".to_string(),
                        call_type: GrpcCallType::ServerStreaming,
                        use_reflection: true,
                    }),
                    assertions: Vec::new(),
                    examples: Vec::new(),
                },
                ApiSpec {
                    protocol: ProtocolKind::Grpc,
                    directory_path: "/acme.billing.BillingService".to_string(),
                    method: "POST".to_string(),
                    path: "/acme.billing.BillingService/UploadUsage".to_string(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "UploadUsage".to_string(),
                    description: String::new(),
                    sort_order: 2,
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    grpc: Some(GrpcMethodSpec {
                        proto_asset_key: "proto-billing".to_string(),
                        service: "acme.billing.BillingService".to_string(),
                        method_name: "UploadUsage".to_string(),
                        call_type: GrpcCallType::ClientStreaming,
                        use_reflection: true,
                    }),
                    assertions: Vec::new(),
                    examples: Vec::new(),
                },
                ApiSpec {
                    protocol: ProtocolKind::Grpc,
                    directory_path: "/acme.billing.BillingService".to_string(),
                    method: "POST".to_string(),
                    path: "/acme.billing.BillingService/SyncLedger".to_string(),
                    match_type: MatchType::Exact,
                    priority: 0,
                    name: "SyncLedger".to_string(),
                    description: String::new(),
                    sort_order: 3,
                    pre_steps: Vec::new(),
                    post_steps: Vec::new(),
                    grpc: Some(GrpcMethodSpec {
                        proto_asset_key: "proto-billing".to_string(),
                        service: "acme.billing.BillingService".to_string(),
                        method_name: "SyncLedger".to_string(),
                        call_type: GrpcCallType::BidiStreaming,
                        use_reflection: true,
                    }),
                    assertions: Vec::new(),
                    examples: Vec::new(),
                },
            ],
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let secret_err = export_proto(&poisoned).expect_err("plaintext secret must fail export");
        assert_eq!(secret_err.code, "protocol.secret_plaintext_forbidden");

        poisoned.environments[0].variables[0].default_value = None;
        let proto_out = export_proto(&poisoned).expect("clean project must export to .proto");
        assert!(proto_out.contains("syntax = \"proto3\";"));
        assert!(proto_out.contains("package acme.billing;"));
        assert!(proto_out.contains("service BillingService"));
        assert!(proto_out.contains("string receipt_id ="));
        assert!(proto_out.contains("bool paid ="));

        let reimported = import_proto(&proto_out, &ImportOptions::default())
            .expect("exported proto must round-trip cleanly");
        assert_eq!(reimported.project.apis.len(), 4);
        assert_eq!(
            reimported.project.apis[0].grpc.as_ref().unwrap().call_type,
            GrpcCallType::Unary
        );
        assert_eq!(
            reimported.project.apis[1].grpc.as_ref().unwrap().call_type,
            GrpcCallType::ServerStreaming
        );
        assert_eq!(
            reimported.project.apis[2].grpc.as_ref().unwrap().call_type,
            GrpcCallType::ClientStreaming
        );
        assert_eq!(
            reimported.project.apis[3].grpc.as_ref().unwrap().call_type,
            GrpcCallType::BidiStreaming
        );
    }

    #[test]
    fn import_proto_resolves_nested_siblings_and_proto2_required_fields() {
        let proto = r#"
syntax = "proto2";
package legacy.orders;

message Envelope {
  message SiblingMeta {
    required string trace = 1;
  }
  message InnerBody {
    optional SiblingMeta meta = 1;
  }
  required InnerBody body = 1;
}

service LegacyOrderService {
  rpc Inspect (Envelope) returns (Envelope);
}
// trailing comment without newline"#;
        let report = import_proto(proto, &ImportOptions::default())
            .expect("proto2 with nested sibling message and EOF comment must import");
        let parsed: Value = serde_json::from_str(&report.project.apis[0].examples[0].response_body)
            .expect("valid JSON");
        assert!(parsed["body"]["meta"]["trace"].is_string());

        let mut no_grpc = report.project;
        no_grpc.apis.clear();
        let err = export_proto(&no_grpc).expect_err("project without gRPC APIs must fail");
        assert_eq!(err.code, "protocol.no_grpc_apis");
    }

    #[test]
    fn import_proto_handles_utf8_bom_prefix() {
        let raw_body = "syntax = \"proto3\";\npackage bom.demo;\nmessage Ping { string ok = 1; }\nservice BomService { rpc Ping (Ping) returns (Ping); }\n";
        let bom_proto = format!("\u{feff}{raw_body}");

        let direct = import_proto(&bom_proto, &ImportOptions::default())
            .expect("BOM-prefixed .proto must import directly");
        assert_eq!(direct.project.apis.len(), 1);
        assert_eq!(direct.project.apis[0].path, "/bom.demo.BomService/Ping");
        assert_eq!(
            direct.project.assets_manifest[0].sha256,
            hex::encode(Sha256::digest(bom_proto.as_bytes()))
        );
        assert_eq!(
            direct.project.assets_manifest[0].size_bytes,
            bom_proto.len() as u64
        );

        let auto = crate::importers::import_auto(&bom_proto, &ImportOptions::default())
            .expect("BOM-prefixed .proto must import via import_auto");
        assert_eq!(auto.format, ImportFormat::Proto);
        assert_eq!(auto.project.apis[0].path, "/bom.demo.BomService/Ping");
    }
}
