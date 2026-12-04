//! Postman Collection & Environment importer and exporter (zero-JS `pm.*` skip reporting).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Map, Value};
use simmock_matcher::{MatchMode, MatchType};
use simmock_template::BilingualError;

use crate::exchange::{
    compute_stats, current_rfc3339, is_secret_variable_name, sanitize_slug, unsupported_jmx_error,
    ImportDiagnostic, ImportFormat, ImportOptions, ImportReport, ImportWarningSeverity,
    SkippedScriptReport,
};
use crate::model::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, ExampleStub,
    ProjectMeta, ProtocolKind, SimMockProjectEnvelope, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

const POSTMAN_COLLECTION_SCHEMA: &str =
    "https://schema.getpostman.com/json/collection/latest/collection.json";

/// Imports a Postman Collection JSON payload into a [`SimMockProjectEnvelope`] wrapped in [`ImportReport`].
///
/// Enforces SimMock's zero-JS policy: any `prerequest` or `test` scripts are never executed
/// or transpiled; instead, they are preserved verbatim in [`ImportReport::skipped_scripts`]
/// alongside bilingual native step/assertion migration suggestions.
pub fn import_postman_collection(
    raw: &str,
    options: &ImportOptions,
) -> Result<ImportReport, BilingualError> {
    let root = parse_json_object(raw)?;
    let info = root
        .get("info")
        .and_then(Value::as_object)
        .ok_or_else(invalid_postman_collection_error)?;
    let items = root
        .get("item")
        .and_then(Value::as_array)
        .ok_or_else(invalid_postman_collection_error)?;

    let raw_name = info
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Postman Collection");
    let project_name = options
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_name)
        .to_string();
    let project_code = options
        .project_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_slug(s, "postman-collection"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "postman-collection"));
    let project_description = extract_description(info.get("description"));

    let mut ctx = PostmanImportContext::default();

    extract_events(
        root.get("event"),
        &project_name,
        &mut ctx.skipped_scripts,
        &mut ctx.diagnostics,
    );

    walk_postman_items(items, "", &mut ctx);

    let mut environments = Vec::new();
    if let Some(vars) = root.get("variable").and_then(Value::as_array) {
        let converted_vars = convert_postman_variables(
            vars,
            "collection.variable",
            true,
            &mut ctx.diagnostics,
        );
        if !converted_vars.is_empty() {
            environments.push(EnvironmentSpec {
                slug: sanitize_slug(&format!("{project_code}-collection"), "collection-vars"),
                name: format!("{project_name} Variables"),
                scope: options.environment_scope,
                is_default: true,
                variables: converted_vars,
            });
        }
    }

    let project = SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_string(),
        exported_at: current_rfc3339(),
        project: ProjectMeta {
            code: project_code,
            name: project_name,
            description: project_description,
            faker_locale: options.faker_locale.clone(),
            base_path: String::new(),
            default_port: options.default_port,
            global_headers: BTreeMap::new(),
            upstream_proxy: None,
        },
        directories: ctx.directories.into_iter().collect(),
        environments,
        apis: ctx.apis,
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    };

    validate_project_secrets(&project)?;

    let stats = compute_stats(&project, ctx.skipped_items, ctx.skipped_scripts.len());
    Ok(ImportReport {
        format: ImportFormat::PostmanCollection,
        project,
        diagnostics: ctx.diagnostics,
        skipped_scripts: ctx.skipped_scripts,
        stats,
    })
}

/// Imports a Postman Environment JSON payload into an [`EnvironmentSpec`] and diagnostics.
///
/// Any variable marked `type == "secret"` or matching [`is_secret_variable_name`] is
/// neutralized (`is_secret = true`, `default_value = None`) with a warning diagnostic.
pub fn import_postman_environment(
    raw: &str,
    scope: EnvironmentScope,
) -> Result<(EnvironmentSpec, Vec<ImportDiagnostic>), BilingualError> {
    let root = parse_json_object(raw)?;
    let values = root
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(invalid_postman_environment_error)?;

    let name = root
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Postman Environment")
        .to_string();
    let slug = sanitize_slug(&name, "postman-env");

    let mut diagnostics = Vec::new();
    let variables = convert_postman_variables(values, "environment.values", false, &mut diagnostics);

    Ok((
        EnvironmentSpec {
            slug,
            name,
            scope,
            is_default: false,
            variables,
        },
        diagnostics,
    ))
}

/// Exports a [`SimMockProjectEnvelope`] into a Postman Collection JSON string.
///
/// Runs [`validate_project_secrets`] before serializing so plaintext credentials
/// can never be emitted.
pub fn export_postman_collection(project: &SimMockProjectEnvelope) -> Result<String, BilingualError> {
    validate_project_secrets(project)?;

    let mut tree = FolderNode::default();
    for dir in &project.directories {
        insert_folder_path(&mut tree, dir);
    }
    for api in &project.apis {
        insert_api_into_tree(&mut tree, api);
    }

    let items = render_folder_items(&tree);
    let variables = collect_export_variables(project);

    let mut info = Map::new();
    info.insert(
        "name".to_string(),
        Value::String(project.project.name.clone()),
    );
    if !project.project.description.is_empty() {
        info.insert(
            "description".to_string(),
            Value::String(project.project.description.clone()),
        );
    }
    info.insert(
        "schema".to_string(),
        Value::String(POSTMAN_COLLECTION_SCHEMA.to_string()),
    );

    let mut collection = Map::new();
    collection.insert("info".to_string(), Value::Object(info));
    collection.insert("item".to_string(), Value::Array(items));
    if !variables.is_empty() {
        collection.insert("variable".to_string(), Value::Array(variables));
    }

    serde_json::to_string_pretty(&Value::Object(collection)).map_err(|err| {
        BilingualError::new(
            "protocol.serialize_failed",
            format!("Postman 集合 JSON 序列化失败：{err}"),
            format!("Failed to serialize Postman collection to JSON: {err}"),
        )
    })
}

#[derive(Default)]
struct PostmanImportContext {
    directories: BTreeSet<String>,
    apis: Vec<ApiSpec>,
    api_index_by_key: HashMap<(ProtocolKind, String, String), usize>,
    api_has_synthetic_default: Vec<bool>,
    diagnostics: Vec<ImportDiagnostic>,
    skipped_scripts: Vec<SkippedScriptReport>,
    skipped_items: usize,
}

fn parse_json_object(raw: &str) -> Result<Map<String, Value>, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 JSON 数据",
            "Import input is empty; provide a valid JSON payload",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let value: Value = serde_json::from_str(trimmed).map_err(|err| {
        BilingualError::new(
            "protocol.invalid_json",
            format!("无效的 JSON 内容：{err}"),
            format!("Invalid JSON payload: {err}"),
        )
    })?;

    match value {
        Value::Object(map) => Ok(map),
        _ => Err(invalid_postman_collection_error()),
    }
}

fn invalid_postman_collection_error() -> BilingualError {
    BilingualError::new(
        "protocol.invalid_postman_collection",
        "无效的 Postman Collection JSON：缺少 `info` 对象或 `item` 数组",
        "Invalid Postman Collection JSON: missing `info` object or `item` array",
    )
}

fn invalid_postman_environment_error() -> BilingualError {
    BilingualError::new(
        "protocol.invalid_postman_environment",
        "无效的 Postman Environment JSON：缺少 `values` 数组",
        "Invalid Postman Environment JSON: missing `values` array",
    )
}

fn extract_description(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Object(obj)) => obj
            .get("content")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string(),
        _ => String::new(),
    }
}

fn walk_postman_items(items: &[Value], current_dir: &str, ctx: &mut PostmanImportContext) {
    for item_val in items {
        let Some(item_obj) = item_val.as_object() else {
            ctx.skipped_items += 1;
            continue;
        };

        let has_request = item_obj.get("request").is_some_and(|v| !v.is_null());
        let nested_items = item_obj.get("item").and_then(Value::as_array);

        if has_request {
            import_postman_request_item(item_obj, current_dir, ctx);
        } else if let Some(children) = nested_items {
            let folder_name = item_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Folder")
                .replace('/', "-");
            let next_dir = if current_dir.is_empty() {
                format!("/{folder_name}")
            } else {
                format!("{current_dir}/{folder_name}")
            };
            ctx.directories.insert(next_dir.clone());
            extract_events(
                item_obj.get("event"),
                &next_dir,
                &mut ctx.skipped_scripts,
                &mut ctx.diagnostics,
            );
            walk_postman_items(children, &next_dir, ctx);
        } else {
            ctx.skipped_items += 1;
        }
    }
}

fn import_postman_request_item(
    item_obj: &Map<String, Value>,
    current_dir: &str,
    ctx: &mut PostmanImportContext,
) {
    let request_val = match item_obj.get("request") {
        Some(v) if !v.is_null() => v,
        _ => {
            ctx.skipped_items += 1;
            return;
        }
    };

    let (protocol, method, path, match_type, req_description) = match request_val {
        Value::String(raw_url) => {
            let (path, match_type) = normalize_postman_url_string(raw_url);
            (
                ProtocolKind::Http,
                "GET".to_string(),
                path,
                match_type,
                String::new(),
            )
        }
        Value::Object(req_obj) => {
            let is_graphql = req_obj
                .get("body")
                .and_then(Value::as_object)
                .is_some_and(|body| {
                    body.get("mode")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("graphql"))
                        || body.get("graphql").is_some_and(Value::is_object)
                });
            let protocol = if is_graphql {
                ProtocolKind::Graphql
            } else {
                ProtocolKind::Http
            };

            let default_method = if is_graphql { "POST" } else { "GET" };
            let method = req_obj
                .get("method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_method)
                .to_ascii_uppercase();

            let (path, match_type) = extract_postman_url(req_obj.get("url"));
            let description = extract_description(req_obj.get("description"));

            inspect_request_secrets(req_obj, &method, &path, &mut ctx.diagnostics);

            (protocol, method, path, match_type, description)
        }
        _ => {
            ctx.skipped_items += 1;
            return;
        }
    };

    let api_name = item_obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{method} {path}"));
    let item_description = extract_description(item_obj.get("description"));
    let description = if item_description.is_empty() {
        req_description
    } else {
        item_description
    };

    extract_events(
        item_obj.get("event"),
        &api_name,
        &mut ctx.skipped_scripts,
        &mut ctx.diagnostics,
    );

    let (examples, is_synthetic_default) =
        parse_postman_responses(item_obj.get("response"), &api_name, &mut ctx.diagnostics);

    let key = (protocol, method.clone(), path.clone());
    if let Some(&existing_idx) = ctx.api_index_by_key.get(&key) {
        merge_duplicate_endpoint(
            &mut ctx.apis[existing_idx],
            &mut ctx.api_has_synthetic_default[existing_idx],
            examples,
            is_synthetic_default,
            &api_name,
            &method,
            &path,
            &mut ctx.diagnostics,
        );
        return;
    }

    let sort_order = i32::try_from(ctx.apis.len()).unwrap_or(i32::MAX);
    ctx.api_index_by_key.insert(key, ctx.apis.len());
    ctx.api_has_synthetic_default.push(is_synthetic_default);
    ctx.apis.push(ApiSpec {
        protocol,
        directory_path: current_dir.to_string(),
        method,
        path,
        match_type,
        priority: 10,
        name: api_name,
        description,
        sort_order,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples,
    });
}

#[allow(clippy::too_many_arguments)]
fn merge_duplicate_endpoint(
    existing: &mut ApiSpec,
    existing_has_synthetic: &mut bool,
    incoming_examples: Vec<ExampleStub>,
    incoming_is_synthetic: bool,
    api_name: &str,
    method: &str,
    path: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) {
    if !incoming_is_synthetic {
        if *existing_has_synthetic {
            existing.examples.clear();
            *existing_has_synthetic = false;
        }
        let mut used_names: BTreeSet<String> =
            existing.examples.iter().map(|ex| ex.name.clone()).collect();
        let mut has_default = existing.examples.iter().any(|ex| ex.is_default);

        for mut stub in incoming_examples {
            stub.name = ensure_unique_stub_name(&stub.name, &mut used_names);
            stub.sort_order = i32::try_from(existing.examples.len()).unwrap_or(i32::MAX);
            if has_default {
                stub.is_default = false;
            } else if stub.is_default {
                has_default = true;
            }
            existing.examples.push(stub);
        }
    }

    diagnostics.push(ImportDiagnostic {
        severity: ImportWarningSeverity::Info,
        code: "protocol.duplicate_endpoint_merged".to_string(),
        message_zh: format!(
            "重复的接口 `{method} {path}`（来自 `{api_name}`）已与既有端点 `{}` 合并响应示例",
            existing.name
        ),
        message_en: format!(
            "Duplicate endpoint `{method} {path}` (from `{api_name}`) merged examples into `{}`",
            existing.name
        ),
        location: Some(format!("{method} {path}")),
    });
}

fn inspect_request_secrets(
    req_obj: &Map<String, Value>,
    method: &str,
    path: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) {
    if let Some(auth_obj) = req_obj.get("auth").and_then(Value::as_object) {
        let auth_type = auth_obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("auth");
        match auth_obj.get(auth_type) {
            Some(Value::Array(entries)) => {
                for entry in entries {
                    let Some(entry_obj) = entry.as_object() else {
                        continue;
                    };
                    let key = entry_obj
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let value = entry_obj
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim();
                    if !value.is_empty()
                        && !is_template_placeholder(value)
                        && (is_secret_variable_name(key)
                            || matches!(auth_type, "bearer" | "apikey" | "basic" | "oauth2"))
                    {
                        diagnostics.push(secret_neutralized_diagnostic(
                            &format!("{method} {path}.auth.{auth_type}.{key}"),
                            &format!("{method} {path} auth.{key}"),
                        ));
                    }
                }
            }
            Some(Value::Object(fields)) => {
                for (key, raw_val) in fields {
                    let value = raw_val.as_str().unwrap_or_default().trim();
                    if !value.is_empty()
                        && !is_template_placeholder(value)
                        && (is_secret_variable_name(key)
                            || matches!(auth_type, "bearer" | "apikey" | "basic" | "oauth2"))
                    {
                        diagnostics.push(secret_neutralized_diagnostic(
                            &format!("{method} {path}.auth.{auth_type}.{key}"),
                            &format!("{method} {path} auth.{key}"),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(headers) = req_obj.get("header").and_then(Value::as_array) {
        for header in headers {
            let Some(hdr_obj) = header.as_object() else {
                continue;
            };
            if hdr_obj.get("disabled").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let key = hdr_obj
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let value = hdr_obj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            if !key.is_empty()
                && !value.is_empty()
                && is_secret_variable_name(key)
                && !is_template_placeholder(value)
            {
                diagnostics.push(secret_neutralized_diagnostic(
                    &format!("{method} {path}.header.{key}"),
                    &format!("{method} {path} header `{key}`"),
                ));
            }
        }
    }
}

fn is_template_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with("{{") && trimmed.ends_with("}}")
}

fn extract_postman_url(url_val: Option<&Value>) -> (String, MatchType) {
    match url_val {
        Some(Value::String(raw)) => normalize_postman_url_string(raw),
        Some(Value::Object(obj)) => {
            if let Some(path_arr) = obj.get("path").and_then(Value::as_array) {
                let segments: Vec<String> = path_arr
                    .iter()
                    .filter_map(|seg| match seg {
                        Value::String(s) => Some(s.trim().to_string()),
                        Value::Object(m) => m
                            .get("value")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string()),
                        _ => None,
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                if !segments.is_empty() {
                    let joined = format!("/{}", segments.join("/"));
                    return normalize_path_segments(&joined);
                }
            }
            if let Some(raw) = obj
                .get("raw")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return normalize_postman_url_string(raw);
            }
            if let Some(path_str) = obj.get("path").and_then(Value::as_str) {
                return normalize_path_segments(path_str);
            }
            ("/".to_string(), MatchType::Exact)
        }
        _ => ("/".to_string(), MatchType::Exact),
    }
}

fn normalize_postman_url_string(raw: &str) -> (String, MatchType) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ("/".to_string(), MatchType::Exact);
    }

    // Drop query string and fragment first.
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();

    let stripped = if let Some(after_scheme_idx) = without_query.find("://") {
        let after_scheme = &without_query[after_scheme_idx + 3..];
        match after_scheme.find('/') {
            Some(slash_idx) => &after_scheme[slash_idx..],
            None => "/",
        }
    } else if without_query.starts_with("{{") {
        if let Some(close_idx) = without_query.find("}}") {
            let after_var = &without_query[close_idx + 2..];
            if after_var.is_empty() {
                "/"
            } else if let Some(rest) = after_var.strip_prefix(':') {
                // Handle `{{baseUrl}}:8080/orders`
                match rest.find('/') {
                    Some(slash_idx) => &rest[slash_idx..],
                    None => "/",
                }
            } else {
                after_var
            }
        } else {
            without_query
        }
    } else {
        without_query
    };

    normalize_path_segments(stripped)
}

fn normalize_path_segments(raw_path: &str) -> (String, MatchType) {
    let mut has_template = false;
    let mut normalized_segments = Vec::new();

    for seg in raw_path.split('/') {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some(param_name) = seg.strip_prefix(':') {
            let param_name = param_name.trim();
            if !param_name.is_empty() {
                normalized_segments.push(format!("{{{param_name}}}"));
                has_template = true;
                continue;
            }
        }
        if !seg.contains("{{") && seg.contains('{') && seg.contains('}') {
            has_template = true;
        }
        normalized_segments.push(seg.to_string());
    }

    let path = if normalized_segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", normalized_segments.join("/"))
    };
    let match_type = if has_template {
        MatchType::Template
    } else {
        MatchType::Exact
    };
    (path, match_type)
}

fn parse_postman_responses(
    responses_val: Option<&Value>,
    api_name: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> (Vec<ExampleStub>, bool) {
    let Some(entries) = responses_val.and_then(Value::as_array) else {
        return (vec![default_example_stub()], true);
    };

    let mut used_names = BTreeSet::new();
    let mut stubs = Vec::new();

    for (idx, resp_val) in entries.iter().enumerate() {
        let Some(resp_obj) = resp_val.as_object() else {
            continue;
        };

        let raw_name = resp_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("example-{}", idx + 1));
        let name = ensure_unique_stub_name(&raw_name, &mut used_names);

        let status_code = resp_obj
            .get("code")
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(200);

        let mut response_headers = BTreeMap::new();
        if let Some(hdrs) = resp_obj.get("header").and_then(Value::as_array) {
            for hdr in hdrs {
                let Some(hdr_obj) = hdr.as_object() else {
                    continue;
                };
                let key = hdr_obj
                    .get("key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                if key.is_empty() {
                    continue;
                }
                let value = hdr_obj
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !value.trim().is_empty()
                    && is_secret_variable_name(key)
                    && !is_template_placeholder(&value)
                {
                    diagnostics.push(secret_neutralized_diagnostic(
                        &format!("{api_name}.response.{name}.header.{key}"),
                        &format!("{api_name} response `{name}` header `{key}`"),
                    ));
                    continue;
                }
                response_headers.insert(key.to_string(), value);
            }
        }

        let response_body = resp_obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        let response_format = detect_response_format(
            resp_obj
                .get("_postman_previewlanguage")
                .and_then(Value::as_str),
            &response_headers,
            &response_body,
        );

        let sort_order = i32::try_from(stubs.len()).unwrap_or(i32::MAX);
        let is_default = stubs.is_empty();
        stubs.push(ExampleStub {
            name,
            match_headers: BTreeMap::new(),
            match_query: BTreeMap::new(),
            match_body: BTreeMap::new(),
            match_mode: MatchMode::All,
            match_path_params: BTreeMap::new(),
            pre_steps: Vec::new(),
            status_code,
            response_headers,
            response_body,
            response_format,
            response_delay: 0,
            delay_strategy: "fixed".to_string(),
            delay_min: 0,
            delay_max: 0,
            asset_delivery: "inline".to_string(),
            is_recorded: false,
            sort_order,
            is_default,
            sse_events: None,
            ws_rules: None,
        });
    }

    if stubs.is_empty() {
        (vec![default_example_stub()], true)
    } else {
        (stubs, false)
    }
}

fn default_example_stub() -> ExampleStub {
    ExampleStub {
        name: "default".to_string(),
        match_headers: BTreeMap::new(),
        match_query: BTreeMap::new(),
        match_body: BTreeMap::new(),
        match_mode: MatchMode::All,
        match_path_params: BTreeMap::new(),
        pre_steps: Vec::new(),
        status_code: 200,
        response_headers: BTreeMap::new(),
        response_body: "{}".to_string(),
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
    }
}

fn ensure_unique_stub_name(base: &str, used_names: &mut BTreeSet<String>) -> String {
    if used_names.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used_names.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn detect_response_format(
    preview_lang: Option<&str>,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> String {
    if let Some(lang) = preview_lang.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = lang.to_ascii_lowercase();
        if matches!(lower.as_str(), "json" | "xml" | "html" | "text" | "plain") {
            return if lower == "plain" {
                "text".to_string()
            } else {
                lower
            };
        }
    }

    if let Some((_, content_type)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        let lower = content_type.to_ascii_lowercase();
        if lower.contains("json") {
            return "json".to_string();
        }
        if lower.contains("html") {
            return "html".to_string();
        }
        if lower.contains("xml") {
            return "xml".to_string();
        }
        if lower.contains("text/plain") {
            return "text".to_string();
        }
    }

    let trimmed = body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<Value>(trimmed).is_ok()
    {
        "json".to_string()
    } else {
        "text".to_string()
    }
}

fn extract_events(
    events_val: Option<&Value>,
    owner_name: &str,
    skipped_scripts: &mut Vec<SkippedScriptReport>,
    diagnostics: &mut Vec<ImportDiagnostic>,
) {
    let Some(events) = events_val.and_then(Value::as_array) else {
        return;
    };

    for event_val in events {
        let Some(event_obj) = event_val.as_object() else {
            continue;
        };
        let listen = event_obj
            .get("listen")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("test");

        let script_text = match event_obj.get("script") {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Object(script_obj)) => match script_obj.get("exec") {
                Some(Value::Array(lines)) => lines
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
                    .to_string(),
                Some(Value::String(s)) => s.trim().to_string(),
                _ => String::new(),
            },
            _ => String::new(),
        };

        if script_text.is_empty() {
            continue;
        }

        let (suggestion_zh, suggestion_en) = build_script_suggestions(listen, &script_text);
        skipped_scripts.push(SkippedScriptReport {
            api_name: owner_name.to_string(),
            event: listen.to_string(),
            script: script_text,
            suggestion_zh,
            suggestion_en,
        });

        diagnostics.push(ImportDiagnostic {
            severity: ImportWarningSeverity::Warning,
            code: "protocol.postman_script_skipped".to_string(),
            message_zh: format!(
                "已跳过 `{owner_name}` 的 `{listen}` JS 脚本（SimMock 遵循零 JS 沙箱红线），原脚本已保留在 skipped_scripts 并附带原生步骤替代建议"
            ),
            message_en: format!(
                "Skipped `{listen}` JS script on `{owner_name}` under SimMock zero-JS policy; original script preserved in skipped_scripts with native step suggestions"
            ),
            location: Some(format!("{owner_name}#{listen}")),
        });
    }
}

fn build_script_suggestions(listen: &str, script: &str) -> (String, String) {
    let mut zh_parts = Vec::new();
    let mut en_parts = Vec::new();

    if script.contains("pm.response.to.have.status") || script.contains("pm.response.code") {
        zh_parts.push("状态码校验请改用原生 `AssertionSpec`（`target: \"status\"`, `operator: \"equalTo\"`）".to_string());
        en_parts.push(
            "Replace status checks with native `AssertionSpec` (`target: \"status\"`, `operator: \"equalTo\"`)"
                .to_string(),
        );
    }

    if script.contains("pm.response.json") || script.contains("pm.expect") {
        zh_parts.push("JSON 响应体提取与断言请改用 `post_steps` 中的 `extract`（`source: \"jsonpath\"`）与 `AssertionSpec`（`target: \"jsonpath:$.field\"`）".to_string());
        en_parts.push(
            "Replace response JSON parsing/expects with `extract` (`source: \"jsonpath\"`) in `post_steps` and `AssertionSpec` (`target: \"jsonpath:$.field\"`)"
                .to_string(),
        );
    }

    if script.contains("pm.environment.set")
        || script.contains("pm.collectionVariables.set")
        || script.contains("pm.globals.set")
        || script.contains("pm.variables.set")
    {
        let step_hook = if listen == "prerequest" {
            "pre_steps"
        } else {
            "post_steps"
        };
        zh_parts.push(format!(
            "变量赋值请改用 `{step_hook}` 中的原生 `ScenarioStepSpec`（`kind: \"set_var\"` 或 `extract` 规则）"
        ));
        en_parts.push(format!(
            "Replace variable assignments with native `ScenarioStepSpec` (`kind: \"set_var\"` or `extract` rules) in `{step_hook}`"
        ));
    }

    if script.contains("pm.sendRequest") {
        zh_parts.push(
            "嵌套请求请改用 `ScenarioSpec` 中的 `api_call` 步骤串联上下文变量".to_string(),
        );
        en_parts.push(
            "Replace `pm.sendRequest` with chained `api_call` steps inside `ScenarioSpec`"
                .to_string(),
        );
    }

    if zh_parts.is_empty() {
        let step_hook = if listen == "prerequest" {
            "pre_steps"
        } else {
            "post_steps / assertions"
        };
        zh_parts.push(format!(
            "请在 SimMock 中改用原生的 `{step_hook}`（如 `set_var`、`extract`、`AssertionSpec`）替代该 `{listen}` 脚本"
        ));
        en_parts.push(format!(
            "Migrate this `{listen}` script to SimMock native `{step_hook}` (`set_var`, `extract`, `AssertionSpec`)"
        ));
    }

    (zh_parts.join("；"), en_parts.join("; "))
}

fn convert_postman_variables(
    entries: &[Value],
    location_prefix: &str,
    default_enabled: bool,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> Vec<EnvVariableSpec> {
    let mut vars: Vec<EnvVariableSpec> = Vec::new();
    let mut key_to_idx: BTreeMap<String, usize> = BTreeMap::new();

    for entry in entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };

        let key = obj
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        if key.is_empty() {
            continue;
        }

        let is_disabled = obj
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_enabled = obj
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(default_enabled || !is_disabled);
        if is_disabled || !is_enabled {
            diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Info,
                code: "protocol.disabled_variable_skipped".to_string(),
                message_zh: format!("已跳过禁用变量 `{key}`"),
                message_en: format!("Skipped disabled variable `{key}`"),
                location: Some(format!("{location_prefix}.{key}")),
            });
            continue;
        }

        let raw_type = obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let raw_value = extract_postman_var_value(obj.get("value"));
        let description = extract_description(obj.get("description"));
        let is_secret =
            raw_type.eq_ignore_ascii_case("secret") || is_secret_variable_name(&key);

        let default_value = if is_secret {
            if raw_value.as_deref().is_some_and(|v| !v.is_empty()) {
                diagnostics.push(secret_neutralized_diagnostic(
                    &format!("{location_prefix}.{key}"),
                    &format!("variable `{key}`"),
                ));
            }
            None
        } else {
            raw_value
        };

        let spec = EnvVariableSpec {
            key: key.clone(),
            default_value,
            is_secret,
            description,
        };

        if let Some(&existing_idx) = key_to_idx.get(&key) {
            vars[existing_idx] = spec;
        } else {
            key_to_idx.insert(key, vars.len());
            vars.push(spec);
        }
    }

    vars
}

fn extract_postman_var_value(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(other) => Some(other.to_string()),
    }
}

fn secret_neutralized_diagnostic(location: &str, label: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.secret_neutralized".to_string(),
        message_zh: format!(
            "已对敏感字段 `{label}` 执行脱敏清洗（不落盘明文凭据，请在系统钥匙串或 Server 密钥库中配置）"
        ),
        message_en: format!(
            "Neutralized sensitive field `{label}` (plaintext value dropped; configure via OS keyring or Server vault)"
        ),
        location: Some(location.to_string()),
    }
}

#[derive(Default)]
struct FolderNode<'a> {
    subdirs: BTreeMap<String, FolderNode<'a>>,
    apis: Vec<&'a ApiSpec>,
}

fn insert_folder_path<'a>(root: &mut FolderNode<'a>, dir_path: &str) {
    let mut current = root;
    for segment in dir_path.split('/').map(str::trim).filter(|s| !s.is_empty()) {
        current = current.subdirs.entry(segment.to_string()).or_default();
    }
}

fn insert_api_into_tree<'a>(root: &mut FolderNode<'a>, api: &'a ApiSpec) {
    let mut current = root;
    for segment in api
        .directory_path
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        current = current.subdirs.entry(segment.to_string()).or_default();
    }
    current.apis.push(api);
}

fn render_folder_items(node: &FolderNode<'_>) -> Vec<Value> {
    let mut out = Vec::with_capacity(node.subdirs.len() + node.apis.len());
    for (folder_name, child) in &node.subdirs {
        let mut folder_obj = Map::new();
        folder_obj.insert("name".to_string(), Value::String(folder_name.clone()));
        folder_obj.insert("item".to_string(), Value::Array(render_folder_items(child)));
        out.push(Value::Object(folder_obj));
    }
    for api in &node.apis {
        out.push(render_api_item(api));
    }
    out
}

fn render_api_item(api: &ApiSpec) -> Value {
    let (postman_path, path_segments, path_variables) = simmock_path_to_postman(&api.path);
    let raw_url = format!("{{{{baseUrl}}}}{postman_path}");

    let mut url_obj = Map::new();
    url_obj.insert("raw".to_string(), Value::String(raw_url));
    url_obj.insert(
        "host".to_string(),
        Value::Array(vec![Value::String("{{baseUrl}}".to_string())]),
    );
    url_obj.insert(
        "path".to_string(),
        Value::Array(path_segments.into_iter().map(Value::String).collect()),
    );
    if !path_variables.is_empty() {
        let vars = path_variables
            .into_iter()
            .map(|key| {
                let mut var_obj = Map::new();
                var_obj.insert("key".to_string(), Value::String(key));
                var_obj.insert("value".to_string(), Value::String(String::new()));
                Value::Object(var_obj)
            })
            .collect();
        url_obj.insert("variable".to_string(), Value::Array(vars));
    }

    let mut req_obj = Map::new();
    req_obj.insert(
        "method".to_string(),
        Value::String(api.method.to_ascii_uppercase()),
    );
    req_obj.insert("header".to_string(), Value::Array(Vec::new()));
    req_obj.insert("url".to_string(), Value::Object(url_obj));
    if !api.description.is_empty() {
        req_obj.insert(
            "description".to_string(),
            Value::String(api.description.clone()),
        );
    }
    if api.protocol == ProtocolKind::Graphql {
        let mut graphql_obj = Map::new();
        graphql_obj.insert("query".to_string(), Value::String(String::new()));
        graphql_obj.insert("variables".to_string(), Value::String(String::new()));

        let mut body_obj = Map::new();
        body_obj.insert("mode".to_string(), Value::String("graphql".to_string()));
        body_obj.insert("graphql".to_string(), Value::Object(graphql_obj));
        req_obj.insert("body".to_string(), Value::Object(body_obj));
    }

    let responses = api
        .examples
        .iter()
        .map(|stub| {
            let mut resp_obj = Map::new();
            resp_obj.insert("name".to_string(), Value::String(stub.name.clone()));
            resp_obj.insert(
                "status".to_string(),
                Value::String(stub.status_code.to_string()),
            );
            resp_obj.insert(
                "code".to_string(),
                Value::Number(serde_json::Number::from(stub.status_code)),
            );
            let headers = stub
                .response_headers
                .iter()
                .map(|(k, v)| {
                    let mut h = Map::new();
                    h.insert("key".to_string(), Value::String(k.clone()));
                    h.insert("value".to_string(), Value::String(v.clone()));
                    Value::Object(h)
                })
                .collect();
            resp_obj.insert("header".to_string(), Value::Array(headers));
            resp_obj.insert("body".to_string(), Value::String(stub.response_body.clone()));
            if !stub.response_format.is_empty() {
                resp_obj.insert(
                    "_postman_previewlanguage".to_string(),
                    Value::String(stub.response_format.clone()),
                );
            }
            Value::Object(resp_obj)
        })
        .collect();

    let mut item_obj = Map::new();
    item_obj.insert("name".to_string(), Value::String(api.name.clone()));
    item_obj.insert("request".to_string(), Value::Object(req_obj));
    item_obj.insert("response".to_string(), Value::Array(responses));
    Value::Object(item_obj)
}

fn simmock_path_to_postman(path: &str) -> (String, Vec<String>, Vec<String>) {
    let mut segments = Vec::new();
    let mut variables = Vec::new();

    for raw_seg in path.split('/').filter(|s| !s.is_empty()) {
        if let Some(param) = raw_seg
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| !s.is_empty() && !s.contains('{') && !s.contains('}'))
        {
            segments.push(format!(":{param}"));
            variables.push(param.to_string());
        } else {
            segments.push(raw_seg.to_string());
        }
    }

    let full_path = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    (full_path, segments, variables)
}

fn collect_export_variables(project: &SimMockProjectEnvelope) -> Vec<Value> {
    let mut seen_keys = BTreeSet::new();
    let mut out = Vec::new();

    let ordered_envs = project
        .environments
        .iter()
        .filter(|env| env.is_default)
        .chain(project.environments.iter().filter(|env| !env.is_default));

    for env in ordered_envs {
        for var in &env.variables {
            if !seen_keys.insert(var.key.clone()) {
                continue;
            }
            let mut obj = Map::new();
            obj.insert("key".to_string(), Value::String(var.key.clone()));
            if var.is_secret {
                obj.insert("value".to_string(), Value::String(String::new()));
                obj.insert("type".to_string(), Value::String("secret".to_string()));
            } else {
                obj.insert(
                    "value".to_string(),
                    Value::String(var.default_value.clone().unwrap_or_default()),
                );
                obj.insert("type".to_string(), Value::String("string".to_string()));
            }
            if !var.description.is_empty() {
                obj.insert(
                    "description".to_string(),
                    Value::String(var.description.clone()),
                );
            }
            out.push(Value::Object(obj));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use simmock_matcher::{MatchMode, MatchType};

    use super::*;
    use crate::exchange::{ImportFormat, ImportWarningSeverity};
    use crate::model::{
        ApiSpec, EnvVariableSpec, ExampleStub, ProjectMeta, ProtocolKind, PROJECT_FORMAT,
    };
    use crate::sync::compute_project_sync_plan;
    use crate::validate::validate_project_secrets;

    #[test]
    fn imports_nested_folders_template_params_graphql_and_saved_responses() {
        let collection = serde_json::json!({
            "info": {
                "name": "Commerce API",
                "description": "Core commerce endpoints",
                "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
            },
            "item": [
                {
                    "name": "Orders",
                    "item": [
                        {
                            "name": "Admin",
                            "item": [
                                {
                                    "name": "Get Order By Id",
                                    "request": {
                                        "method": "GET",
                                        "url": {
                                            "raw": "{{baseUrl}}/orders/:id?include=items",
                                            "host": ["{{baseUrl}}"],
                                            "path": ["orders", ":id"],
                                            "query": [{"key": "include", "value": "items"}],
                                            "variable": [{"key": "id", "value": "ord-1"}]
                                        }
                                    },
                                    "response": [
                                        {
                                            "name": "Found Order",
                                            "code": 200,
                                            "header": [{"key": "Content-Type", "value": "application/json"}],
                                            "body": "{\"id\":\"ord-1\",\"status\":\"paid\"}",
                                            "_postman_previewlanguage": "json"
                                        },
                                        {
                                            "name": "Missing Order",
                                            "code": 404,
                                            "header": [{"key": "Content-Type", "value": "text/plain"}],
                                            "body": "order not found",
                                            "_postman_previewlanguage": "text"
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                },
                {
                    "name": "Query Orders GraphQL",
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/graphql",
                        "body": {
                            "mode": "graphql",
                            "graphql": {
                                "query": "query { orders { id } }",
                                "variables": "{}"
                            }
                        }
                    },
                    "response": []
                }
            ]
        });

        let raw = serde_json::to_string_pretty(&collection).expect("serialize test collection");
        let report = import_postman_collection(&raw, &ImportOptions::default())
            .expect("postman collection import must succeed");

        assert_eq!(report.format, ImportFormat::PostmanCollection);
        assert_eq!(report.project.project.code, "commerce-api");
        assert_eq!(report.project.project.name, "Commerce API");
        assert_eq!(
            report.project.directories,
            vec!["/Orders".to_string(), "/Orders/Admin".to_string()]
        );
        assert_eq!(report.project.apis.len(), 2);

        let get_order = report
            .project
            .apis
            .iter()
            .find(|api| api.name == "Get Order By Id")
            .expect("Get Order By Id endpoint");
        assert_eq!(get_order.protocol, ProtocolKind::Http);
        assert_eq!(get_order.directory_path, "/Orders/Admin");
        assert_eq!(get_order.method, "GET");
        assert_eq!(get_order.path, "/orders/{id}");
        assert_eq!(get_order.match_type, MatchType::Template);
        assert_eq!(get_order.examples.len(), 2);
        assert!(get_order.examples[0].is_default);
        assert_eq!(get_order.examples[0].status_code, 200);
        assert_eq!(get_order.examples[0].response_format, "json");
        assert!(!get_order.examples[1].is_default);
        assert_eq!(get_order.examples[1].status_code, 404);
        assert_eq!(get_order.examples[1].response_format, "text");

        let graphql_api = report
            .project
            .apis
            .iter()
            .find(|api| api.name == "Query Orders GraphQL")
            .expect("GraphQL endpoint");
        assert_eq!(graphql_api.protocol, ProtocolKind::Graphql);
        assert_eq!(graphql_api.path, "/graphql");
        assert_eq!(graphql_api.match_type, MatchType::Exact);
        assert_eq!(graphql_api.examples.len(), 1);
        assert!(graphql_api.examples[0].is_default);
        assert_eq!(graphql_api.examples[0].status_code, 200);

        validate_project_secrets(&report.project).expect("imported project must pass secret check");
    }

    #[test]
    fn skips_pm_scripts_across_collection_folder_and_item_with_bilingual_suggestions() {
        let collection = serde_json::json!({
            "info": {
                "name": "Scripted Collection",
                "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
            },
            "event": [
                {
                    "listen": "prerequest",
                    "script": {
                        "type": "text/javascript",
                        "exec": [
                            "pm.environment.set('traceId', 'abc-123');"
                        ]
                    }
                }
            ],
            "item": [
                {
                    "name": "Auth",
                    "event": [
                        {
                            "listen": "test",
                            "script": {
                                "exec": [
                                    "pm.response.to.have.status(200);"
                                ]
                            }
                        }
                    ],
                    "item": [
                        {
                            "name": "Create Order",
                            "event": [
                                {
                                    "listen": "test",
                                    "script": {
                                        "exec": [
                                            "const data = pm.response.json();",
                                            "pm.expect(data.id).to.exist;",
                                            "pm.collectionVariables.set('orderId', data.id);"
                                        ]
                                    }
                                }
                            ],
                            "request": {
                                "method": "POST",
                                "url": "https://api.example.com/orders"
                            }
                        }
                    ]
                }
            ]
        });

        let raw = serde_json::to_string(&collection).expect("serialize");
        let report = import_postman_collection(&raw, &ImportOptions::default())
            .expect("collection with pm.* scripts must still import");

        assert_eq!(report.skipped_scripts.len(), 3);
        assert_eq!(report.stats.skipped_scripts, 3);

        let collection_pre = &report.skipped_scripts[0];
        assert_eq!(collection_pre.event, "prerequest");
        assert!(collection_pre.script.contains("pm.environment.set"));
        assert!(!collection_pre.suggestion_zh.is_empty());
        assert!(!collection_pre.suggestion_en.is_empty());
        assert!(
            collection_pre.suggestion_en.contains("set_var")
                || collection_pre.suggestion_en.contains("pre_steps")
        );

        let folder_test = &report.skipped_scripts[1];
        assert_eq!(folder_test.event, "test");
        assert!(folder_test.suggestion_en.contains("status"));

        let item_test = &report.skipped_scripts[2];
        assert_eq!(item_test.api_name, "Create Order");
        assert_eq!(item_test.event, "test");
        assert!(item_test.script.contains("pm.response.json()"));
        assert!(item_test.suggestion_en.contains("jsonpath"));

        let script_warnings: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == "protocol.postman_script_skipped")
            .collect();
        assert_eq!(script_warnings.len(), 3);
        assert!(script_warnings
            .iter()
            .all(|d| d.severity == ImportWarningSeverity::Warning));
    }

    #[test]
    fn neutralizes_collection_and_environment_secrets_and_passes_validator() {
        let collection = serde_json::json!({
            "info": {
                "name": "Secured Collection",
                "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
            },
            "variable": [
                {"key": "baseUrl", "value": "https://sandbox.example.com", "type": "string"},
                {"key": "api_key", "value": "live-secret-key-999", "type": "string"},
                {"key": "customField", "value": "classified-val", "type": "secret"}
            ],
            "item": [
                {
                    "name": "Health",
                    "request": {
                        "method": "GET",
                        "url": "{{baseUrl}}/health"
                    }
                }
            ]
        });

        let raw_col = serde_json::to_string(&collection).expect("serialize col");
        let report = import_postman_collection(
            &raw_col,
            &ImportOptions {
                environment_scope: EnvironmentScope::Server,
                ..ImportOptions::default()
            },
        )
        .expect("collection import must neutralize secrets");

        assert_eq!(report.project.environments.len(), 1);
        let env = &report.project.environments[0];
        assert_eq!(env.scope, EnvironmentScope::Server);

        let base_url = env
            .variables
            .iter()
            .find(|v| v.key == "baseUrl")
            .expect("baseUrl");
        assert!(!base_url.is_secret);
        assert_eq!(
            base_url.default_value.as_deref(),
            Some("https://sandbox.example.com")
        );

        for secret_key in ["api_key", "customField"] {
            let var = env
                .variables
                .iter()
                .find(|v| v.key == secret_key)
                .expect("secret variable must exist");
            assert!(var.is_secret);
            assert_eq!(var.default_value, None);
        }

        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.secret_neutralized"
                && d.severity == ImportWarningSeverity::Warning));
        validate_project_secrets(&report.project).expect("must pass validate_project_secrets");

        let env_json = serde_json::json!({
            "name": "Staging Env",
            "values": [
                {"key": "host", "value": "https://staging.example.com", "type": "default", "enabled": true},
                {"key": "bearer_token", "value": "tok-plaintext", "type": "secret", "enabled": true},
                {"key": "db_password", "value": "pw-plaintext", "type": "default", "enabled": true},
                {"key": "ignored_key", "value": "skip-me", "enabled": false}
            ]
        });
        let (parsed_env, diags) = import_postman_environment(
            &serde_json::to_string(&env_json).expect("serialize env"),
            EnvironmentScope::Local,
        )
        .expect("env import must succeed");

        assert_eq!(parsed_env.slug, "staging-env");
        assert_eq!(parsed_env.scope, EnvironmentScope::Local);
        assert_eq!(parsed_env.variables.len(), 3);
        let tok = parsed_env
            .variables
            .iter()
            .find(|v| v.key == "bearer_token")
            .expect("bearer_token");
        assert!(tok.is_secret);
        assert_eq!(tok.default_value, None);

        let pw = parsed_env
            .variables
            .iter()
            .find(|v| v.key == "db_password")
            .expect("db_password");
        assert!(pw.is_secret);
        assert_eq!(pw.default_value, None);
        assert!(diags
            .iter()
            .any(|d| d.code == "protocol.secret_neutralized"));
    }

    #[test]
    fn export_postman_collection_roundtrips_and_rejects_plaintext_secrets() {
        let mut project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "payments".to_string(),
                name: "Payments".to_string(),
                description: "Payment service".to_string(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: vec!["/Payments".to_string()],
            environments: vec![EnvironmentSpec {
                slug: "local".to_string(),
                name: "Local".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![
                    EnvVariableSpec {
                        key: "baseUrl".to_string(),
                        default_value: Some("http://127.0.0.1:9000".to_string()),
                        is_secret: false,
                        description: String::new(),
                    },
                    EnvVariableSpec {
                        key: "API_SECRET".to_string(),
                        default_value: None,
                        is_secret: true,
                        description: String::new(),
                    },
                ],
            }],
            apis: vec![ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: "/Payments".to_string(),
                method: "GET".to_string(),
                path: "/payments/{paymentId}".to_string(),
                match_type: MatchType::Template,
                priority: 10,
                name: "Get Payment".to_string(),
                description: "Fetch payment details".to_string(),
                sort_order: 0,
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                grpc: None,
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
                    response_headers: BTreeMap::from([(
                        "Content-Type".to_string(),
                        "application/json".to_string(),
                    )]),
                    response_body: r#"{"paid":true}"#.to_string(),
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
            }],
            bank: Default::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let exported =
            export_postman_collection(&project).expect("clean project export must succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&exported).expect("exported output must be valid json");
        assert_eq!(
            parsed["info"]["schema"].as_str(),
            Some("https://schema.getpostman.com/json/collection/latest/collection.json")
        );

        let reimported = import_postman_collection(&exported, &ImportOptions::default())
            .expect("exported postman collection must reimport cleanly");
        assert_eq!(reimported.project.directories, vec!["/Payments".to_string()]);
        assert_eq!(reimported.project.apis.len(), 1);
        assert_eq!(reimported.project.apis[0].path, "/payments/{paymentId}");
        assert_eq!(reimported.project.apis[0].match_type, MatchType::Template);
        assert_eq!(
            reimported.project.apis[0].examples[0].response_body,
            r#"{"paid":true}"#
        );

        project.environments[0].variables[1].default_value = Some("leaked-secret".to_string());
        let err = export_postman_collection(&project)
            .expect_err("export must reject plaintext secret values");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");
    }

    #[test]
    fn merges_duplicate_endpoints_and_preserves_sync_key_uniqueness() {
        let collection = serde_json::json!({
            "info": {
                "name": "Dup Endpoints",
                "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
            },
            "item": [
                {
                    "name": "Get User Default",
                    "request": { "method": "GET", "url": "{{baseUrl}}/users/:id" }
                },
                {
                    "name": "Get User Success",
                    "request": { "method": "GET", "url": "{{baseUrl}}/users/:id" },
                    "response": [
                        {
                            "name": "User Found",
                            "code": 200,
                            "body": "{\"id\":1}",
                            "_postman_previewlanguage": "json"
                        }
                    ]
                }
            ]
        });

        let raw = serde_json::to_string(&collection).expect("serialize");
        let report = import_postman_collection(&raw, &ImportOptions::default())
            .expect("duplicate endpoints should merge cleanly");

        assert_eq!(report.project.apis.len(), 1);
        assert_eq!(report.project.apis[0].examples.len(), 1);
        assert_eq!(report.project.apis[0].examples[0].name, "User Found");
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.duplicate_endpoint_merged"));

        compute_project_sync_plan(&BTreeMap::new(), &report.project, &report.project, false)
            .expect("merged collection must have unique sync keys");
    }

    #[test]
    fn rejects_invalid_postman_collection_and_jmx() {
        let jmx_err = import_postman_collection("<jmeterTestPlan/>", &ImportOptions::default())
            .expect_err("JMX must be rejected");
        assert_eq!(jmx_err.code, "protocol.unsupported_format_jmx");

        let invalid_err = import_postman_collection(r#"{"foo":"bar"}"#, &ImportOptions::default())
            .expect_err("missing info/item must be rejected");
        assert_eq!(invalid_err.code, "protocol.invalid_postman_collection");

        let invalid_env = import_postman_environment(r#"{"name":"empty"}"#, EnvironmentScope::Local)
            .expect_err("missing values must be rejected");
        assert_eq!(invalid_env.code, "protocol.invalid_postman_environment");
    }

    #[test]
    fn scrubs_request_auth_and_headers_while_preserving_template_placeholders() {
        let collection = serde_json::json!({
            "info": {
                "name": "Auth Hygiene",
                "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
            },
            "item": [
                {
                    "name": "Protected Endpoint",
                    "request": {
                        "method": "POST",
                        "auth": {
                            "type": "bearer",
                            "bearer": [{"key": "token", "value": "hardcoded-jwt-abc"}]
                        },
                        "header": [
                            {"key": "X-Api-Key", "value": "plaintext-api-key"},
                            {"key": "Authorization", "value": "{{authHeader}}"}
                        ],
                        "url": {
                            "host": ["api", "example", "com"],
                            "path": ["accounts", ":accountId", "profile"]
                        }
                    },
                    "response": [
                        {
                            "name": "ok",
                            "code": 200,
                            "header": [
                                {"key": "Content-Type", "value": "application/json"},
                                {"key": "X-Session-Token", "value": "leaked-response-token"}
                            ],
                            "body": "{\"status\":\"ok\"}"
                        }
                    ]
                }
            ]
        });

        let raw = serde_json::to_string(&collection).expect("serialize");
        let report = import_postman_collection(&raw, &ImportOptions::default())
            .expect("import must succeed and scrub secrets");

        assert_eq!(report.project.apis.len(), 1);
        let api = &report.project.apis[0];
        assert_eq!(api.path, "/accounts/{accountId}/profile");
        assert_eq!(api.match_type, MatchType::Template);
        assert_eq!(
            api.examples[0].response_headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert!(
            !api.examples[0].response_headers.contains_key("X-Session-Token"),
            "plaintext secret response header must be stripped"
        );

        let neutralized: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == "protocol.secret_neutralized")
            .collect();
        // bearer token + X-Api-Key request header + X-Session-Token response header = 3
        // ({{authHeader}} placeholder must not trigger warning)
        assert_eq!(neutralized.len(), 3);
        validate_project_secrets(&report.project).expect("must pass secret validator");
    }
}
