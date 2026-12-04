//! OpenAPI 3.0/3.1 and Swagger 2.0 JSON/YAML importer and exporter.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Map, Value};
use simmock_matcher::{MatchMode, MatchType};
use simmock_template::BilingualError;

use crate::exchange::{
    compute_stats, current_rfc3339, is_secret_variable_name, sanitize_slug, unsupported_jmx_error,
    ImportDiagnostic, ImportFormat, ImportOptions, ImportReport, ImportWarningSeverity,
};
use crate::model::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentSpec, ExampleStub, ProjectMeta, ProtocolKind,
    SimMockProjectEnvelope, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

const MAX_REF_DEPTH: usize = 12;

const HTTP_METHODS: [&str; 7] = ["get", "post", "put", "delete", "patch", "head", "options"];

#[derive(Default)]
struct OpenApiImportContext {
    directories: BTreeSet<String>,
    apis: Vec<ApiSpec>,
    api_index_by_key: HashMap<(ProtocolKind, String, String), usize>,
    diagnostics: Vec<ImportDiagnostic>,
}

/// Imports an OpenAPI 3.x or Swagger 2.0 specification (JSON or YAML) into a
/// [`SimMockProjectEnvelope`] wrapped in [`ImportReport`].
pub fn import_openapi(raw: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    let root_value = parse_openapi_document(raw)?;
    let root_obj = root_value
        .as_object()
        .ok_or_else(|| invalid_openapi_error("document root must be an object"))?;

    let is_swagger_two = root_obj
        .get("swagger")
        .and_then(Value::as_str)
        .is_some_and(|spec| spec.trim().starts_with("2."));
    let is_openapi_three = root_obj
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|spec| spec.trim().starts_with("3."));

    if !is_swagger_two && !is_openapi_three {
        return Err(invalid_openapi_error(
            "missing supported `openapi` (3.x) or `swagger` (2.0) field",
        ));
    }

    if let Some(paths_val) = root_obj.get("paths") {
        if !paths_val.is_object() {
            return Err(invalid_openapi_error("`paths` must be an object"));
        }
    }

    let info_obj = root_obj.get("info").and_then(Value::as_object);
    let raw_title = info_obj
        .and_then(|info| info.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("OpenAPI Project");

    let project_name = options
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_title)
        .to_string();
    let project_code = options
        .project_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_slug(s, "openapi-project"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "openapi-project"));
    let project_description = info_obj
        .and_then(|info| info.get("description"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    let mut environments = Vec::new();
    if let Some(base_url) = extract_base_url(root_obj, is_swagger_two) {
        environments.push(EnvironmentSpec {
            slug: sanitize_slug(&format!("{project_code}-default"), "openapi-env"),
            name: format!("{project_name} Environment"),
            scope: options.environment_scope,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some(base_url),
                is_secret: false,
                description: "Base URL imported from OpenAPI/Swagger specification".to_string(),
            }],
        });
    }

    let root_produces = extract_first_produces(root_obj.get("produces"));
    let mut ctx = OpenApiImportContext::default();

    if let Some(paths_obj) = root_obj.get("paths").and_then(Value::as_object) {
        for (raw_path, raw_path_item) in paths_obj {
            let Some(resolved_path_item) = resolve_object_with_refs(
                &root_value,
                raw_path_item,
                &mut Vec::new(),
                0,
                &mut ctx.diagnostics,
                raw_path,
            ) else {
                continue;
            };

            let (normalized_path, has_template_params) = normalize_openapi_path(raw_path);

            for method_key in HTTP_METHODS {
                let Some(raw_op) = find_method_value(&resolved_path_item, method_key) else {
                    continue;
                };
                let location = format!("{} {normalized_path}", method_key.to_ascii_uppercase());
                let Some(op_obj) = resolve_object_with_refs(
                    &root_value,
                    raw_op,
                    &mut Vec::new(),
                    0,
                    &mut ctx.diagnostics,
                    &location,
                ) else {
                    continue;
                };

                import_operation(
                    &root_value,
                    &resolved_path_item,
                    &op_obj,
                    method_key,
                    &normalized_path,
                    has_template_params,
                    is_swagger_two,
                    root_produces.as_deref(),
                    &mut ctx,
                );
            }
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

    let stats = compute_stats(&project, 0, 0);
    Ok(ImportReport {
        format: ImportFormat::OpenApi,
        project,
        diagnostics: ctx.diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

/// Exports a [`SimMockProjectEnvelope`] as a pretty-printed OpenAPI `"3.0.3"` JSON document.
pub fn export_openapi_json(project: &SimMockProjectEnvelope) -> Result<String, BilingualError> {
    let doc = build_openapi_document(project)?;
    serde_json::to_string_pretty(&doc).map_err(|err| {
        BilingualError::new(
            "protocol.serialize_failed",
            format!("OpenAPI JSON 序列化失败：{err}"),
            format!("Failed to serialize OpenAPI document to JSON: {err}"),
        )
    })
}

/// Exports a [`SimMockProjectEnvelope`] as an OpenAPI `"3.0.3"` YAML document.
pub fn export_openapi_yaml(project: &SimMockProjectEnvelope) -> Result<String, BilingualError> {
    let doc = build_openapi_document(project)?;
    serde_yaml_ng::to_string(&doc).map_err(|err| {
        BilingualError::new(
            "protocol.serialize_failed",
            format!("OpenAPI YAML 序列化失败：{err}"),
            format!("Failed to serialize OpenAPI document to YAML: {err}"),
        )
    })
}

fn parse_openapi_document(raw: &str) -> Result<Value, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 OpenAPI/Swagger 数据",
            "Import input is empty; provide a valid OpenAPI/Swagger payload",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    if trimmed.starts_with('{') {
        serde_json::from_str::<Value>(trimmed).map_err(|err| invalid_openapi_error(&err.to_string()))
    } else {
        serde_yaml_ng::from_str::<Value>(trimmed)
            .map_err(|err| invalid_openapi_error(&err.to_string()))
    }
}

fn invalid_openapi_error(detail: &str) -> BilingualError {
    BilingualError::new(
        "protocol.invalid_openapi",
        format!("无效的 OpenAPI/Swagger 规范：{detail}"),
        format!("Invalid OpenAPI/Swagger specification: {detail}"),
    )
}

fn extract_base_url(root: &Map<String, Value>, is_swagger_two: bool) -> Option<String> {
    if is_swagger_two {
        let host = root
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let base_path = root
            .get("basePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scheme = root
            .get("schemes")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().find_map(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https");

        return match (host, base_path) {
            (Some(host_val), Some(bp)) => {
                let normalized_bp = normalize_swagger_base_path(bp);
                Some(format!("{scheme}://{host_val}{normalized_bp}"))
            }
            (Some(host_val), None) => Some(format!("{scheme}://{host_val}")),
            (None, Some(bp)) => Some(bp.to_string()),
            (None, None) => None,
        };
    }

    let server = root
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)?;
    let mut url = server
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    if let Some(vars) = server.get("variables").and_then(Value::as_object) {
        for (var_name, var_spec) in vars {
            if let Some(default_val) = var_spec
                .as_object()
                .and_then(|obj| obj.get("default"))
                .and_then(Value::as_str)
            {
                url = url.replace(&format!("{{{var_name}}}"), default_val);
            }
        }
    }

    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

fn normalize_swagger_base_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return String::new();
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.starts_with('/') {
        without_trailing.to_string()
    } else {
        format!("/{without_trailing}")
    }
}

fn extract_first_produces(produces: Option<&Value>) -> Option<String> {
    produces
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find_map(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn find_method_value<'a>(path_item: &'a Map<String, Value>, method: &str) -> Option<&'a Value> {
    path_item.get(method).or_else(|| {
        path_item
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(method))
            .map(|(_, val)| val)
    })
}

fn normalize_openapi_path(raw_path: &str) -> (String, bool) {
    let segments: Vec<&str> = raw_path
        .trim()
        .split('/')
        .map(str::trim)
        .filter(|seg| !seg.is_empty())
        .collect();
    let has_template = segments
        .iter()
        .any(|seg| seg.contains('{') && seg.contains('}'));
    let normalized = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    (normalized, has_template)
}

fn derive_directory_path(op_obj: &Map<String, Value>, normalized_path: &str) -> String {
    if let Some(tag) = op_obj
        .get("tags")
        .and_then(Value::as_array)
        .and_then(|tags| tags.iter().find_map(Value::as_str))
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        return format!("/{tag}");
    }

    match normalized_path
        .trim_start_matches('/')
        .split('/')
        .find(|seg| !seg.is_empty())
    {
        Some(first_seg) => format!("/{first_seg}"),
        None => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn import_operation(
    root: &Value,
    path_item: &Map<String, Value>,
    op_obj: &Map<String, Value>,
    method_key: &str,
    normalized_path: &str,
    has_template_params: bool,
    is_swagger_two: bool,
    root_produces: Option<&str>,
    ctx: &mut OpenApiImportContext,
) {
    let method = method_key.to_ascii_uppercase();
    let location = format!("{method} {normalized_path}");

    let directory_path = derive_directory_path(op_obj, normalized_path);
    if !directory_path.is_empty() {
        ctx.directories.insert(directory_path.clone());
    }

    let default_match_type = if has_template_params {
        MatchType::Template
    } else {
        MatchType::Exact
    };
    let match_type = extract_mock_match_type(op_obj, path_item, &location, &mut ctx.diagnostics)
        .unwrap_or(default_match_type);

    let priority = extract_mock_priority(op_obj, path_item).unwrap_or(10);
    let default_delay = extract_mock_delay(op_obj, path_item).unwrap_or(0);

    let summary = op_obj
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let operation_id = op_obj
        .get("operationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let name = summary
        .or(operation_id)
        .map(str::to_string)
        .unwrap_or_else(|| format!("{method} {normalized_path}"));
    let description = op_obj
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    if let Some(request_body) = op_obj.get("requestBody") {
        let _ = resolve_object_with_refs(
            root,
            request_body,
            &mut Vec::new(),
            0,
            &mut ctx.diagnostics,
            &format!("{location}.requestBody"),
        );
    }

    let op_produces = extract_first_produces(op_obj.get("produces")).or_else(|| {
        root_produces.map(str::to_string)
    });

    let mut examples = Vec::new();
    let mut used_names = BTreeSet::new();
    let mut covered_statuses = BTreeSet::new();

    if let Some(custom_examples) = op_obj
        .get("x-mock-examples")
        .or_else(|| path_item.get("x-mock-examples"))
        .and_then(Value::as_array)
    {
        for (idx, item) in custom_examples.iter().enumerate() {
            let Some(stub) = parse_x_mock_example(
                item,
                idx,
                default_delay,
                &mut used_names,
                &location,
                &mut ctx.diagnostics,
            ) else {
                continue;
            };
            covered_statuses.insert(stub.status_code);
            examples.push(stub);
        }
    }

    if let Some(responses_obj) = op_obj.get("responses").and_then(Value::as_object) {
        let synthesized = synthesize_response_stubs(
            root,
            responses_obj,
            is_swagger_two,
            op_produces.as_deref(),
            default_delay,
            &covered_statuses,
            &mut used_names,
            &location,
            &mut ctx.diagnostics,
        );
        examples.extend(synthesized);
    }

    if examples.is_empty() {
        examples.push(default_stub(default_delay));
    }

    normalize_stubs_ordering_and_default(&mut examples);

    let key = (ProtocolKind::Http, method.clone(), normalized_path.to_string());
    if let Some(&existing_idx) = ctx.api_index_by_key.get(&key) {
        merge_duplicate_api(
            &mut ctx.apis[existing_idx],
            examples,
            &name,
            &method,
            normalized_path,
            &mut ctx.diagnostics,
        );
        return;
    }

    let sort_order = i32::try_from(ctx.apis.len()).unwrap_or(i32::MAX);
    ctx.api_index_by_key.insert(key, ctx.apis.len());
    ctx.apis.push(ApiSpec {
        protocol: ProtocolKind::Http,
        directory_path,
        method,
        path: normalized_path.to_string(),
        match_type,
        priority,
        name,
        description,
        sort_order,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples,
    });
}

fn extract_mock_match_type(
    op_obj: &Map<String, Value>,
    path_item: &Map<String, Value>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> Option<MatchType> {
    let raw = op_obj
        .get("x-mock-match-type")
        .or_else(|| path_item.get("x-mock-match-type"))
        .and_then(Value::as_str)?
        .trim();

    match raw.to_ascii_lowercase().as_str() {
        "exact" => Some(MatchType::Exact),
        "template" => Some(MatchType::Template),
        "contains" => Some(MatchType::Contains),
        "regex" => Some(MatchType::Regex),
        _ => {
            diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Warning,
                code: "protocol.invalid_mock_match_type".to_string(),
                message_zh: format!(
                    "接口 `{location}` 的 `x-mock-match-type` 值 `{raw}` 无效，已回退为路径自动推导"
                ),
                message_en: format!(
                    "Invalid `x-mock-match-type` value `{raw}` on `{location}`; falling back to path-derived match type"
                ),
                location: Some(location.to_string()),
            });
            None
        }
    }
}

fn extract_mock_priority(op_obj: &Map<String, Value>, path_item: &Map<String, Value>) -> Option<i32> {
    op_obj
        .get("x-mock-priority")
        .or_else(|| path_item.get("x-mock-priority"))
        .and_then(Value::as_i64)
        .map(|val| i32::try_from(val.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(10))
}

fn extract_mock_delay(op_obj: &Map<String, Value>, path_item: &Map<String, Value>) -> Option<u64> {
    op_obj
        .get("x-mock-delay")
        .or_else(|| path_item.get("x-mock-delay"))
        .and_then(Value::as_u64)
}

fn parse_x_mock_example(
    val: &Value,
    idx: usize,
    default_delay: u64,
    used_names: &mut BTreeSet<String>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> Option<ExampleStub> {
    let obj = val.as_object()?;
    let raw_name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("mock-example-{}", idx + 1));
    let name = ensure_unique_stub_name(&raw_name, used_names);

    let status_code = obj
        .get("status_code")
        .and_then(Value::as_u64)
        .and_then(|c| u16::try_from(c).ok())
        .filter(|&c| c > 0)
        .unwrap_or(200);

    let match_headers = extract_json_map(obj.get("match_headers"));
    let match_query = extract_json_map(obj.get("match_query"));
    let match_body = extract_json_map(obj.get("match_body"));
    let match_path_params = extract_json_map(obj.get("match_path_params"));

    let match_mode = match obj
        .get("match_mode")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("any") => MatchMode::Any,
        _ => MatchMode::All,
    };

    let response_headers = extract_string_map(
        obj.get("response_headers"),
        &format!("{location}.x-mock-examples[{idx}]"),
        diagnostics,
    );

    let response_body = match obj.get("response_body") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    };

    let response_format = obj
        .get("response_format")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| infer_response_format(&response_headers, &response_body));

    let response_delay = obj
        .get("response_delay")
        .and_then(Value::as_u64)
        .unwrap_or(default_delay);
    let is_default = obj
        .get("is_default")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Some(ExampleStub {
        name,
        match_headers,
        match_query,
        match_body,
        match_mode,
        match_path_params,
        pre_steps: Vec::new(),
        status_code,
        response_headers,
        response_body,
        response_format,
        response_delay,
        delay_strategy: "fixed".to_string(),
        delay_min: 0,
        delay_max: 0,
        asset_delivery: "inline".to_string(),
        is_recorded: false,
        sort_order: 0,
        is_default,
        sse_events: None,
        ws_rules: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn synthesize_response_stubs(
    root: &Value,
    responses_obj: &Map<String, Value>,
    is_swagger_two: bool,
    op_produces: Option<&str>,
    default_delay: u64,
    covered_statuses: &BTreeSet<u16>,
    used_names: &mut BTreeSet<String>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> Vec<ExampleStub> {
    let has_explicit_2xx = responses_obj.keys().any(|k| {
        k.trim()
            .parse::<u16>()
            .is_ok_and(|code| (200..300).contains(&code))
    });

    let mut sorted_keys: Vec<&String> = responses_obj.keys().collect();
    sorted_keys.sort_by_key(|k| {
        let trimmed = k.trim();
        match trimmed.parse::<u16>() {
            Ok(code) => (0u8, code, trimmed.to_string()),
            Err(_) => (1u8, u16::MAX, trimmed.to_string()),
        }
    });

    let mut stubs = Vec::new();
    for raw_status in sorted_keys {
        let status_code = parse_status_code(raw_status, has_explicit_2xx);
        if covered_statuses.contains(&status_code) {
            continue;
        }

        let Some(raw_resp) = responses_obj.get(raw_status) else {
            continue;
        };
        let resp_location = format!("{location}.responses.{raw_status}");
        let Some(resp_obj) = resolve_object_with_refs(
            root,
            raw_resp,
            &mut Vec::new(),
            0,
            diagnostics,
            &resp_location,
        ) else {
            continue;
        };

        let mut base_headers = extract_response_header_defaults(
            root,
            resp_obj.get("headers"),
            &resp_location,
            diagnostics,
        );

        if is_swagger_two {
            let media_type = op_produces.unwrap_or("application/json");
            let mut created = false;
            if let Some(examples_map) = resp_obj.get("examples").and_then(Value::as_object) {
                if let Some((chosen_mime, example_val)) = pick_swagger_example(examples_map) {
                    let (body, format) = format_example_payload(example_val, &chosen_mime);
                    base_headers
                        .entry("Content-Type".to_string())
                        .or_insert(chosen_mime);
                    let name =
                        ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
                    stubs.push(build_stub(
                        name,
                        status_code,
                        base_headers.clone(),
                        body,
                        format,
                        default_delay,
                    ));
                    created = true;
                }
            }
            if !created {
                if let Some(schema_val) = resp_obj.get("schema") {
                    let synthesized = schema_to_stub(
                        root,
                        schema_val,
                        &mut Vec::new(),
                        0,
                        diagnostics,
                        &resp_location,
                    );
                    let (body, format) = format_example_payload(&synthesized, media_type);
                    base_headers
                        .entry("Content-Type".to_string())
                        .or_insert_with(|| media_type.to_string());
                    let name =
                        ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
                    stubs.push(build_stub(
                        name,
                        status_code,
                        base_headers,
                        body,
                        format,
                        default_delay,
                    ));
                } else {
                    let (body, format) = empty_status_payload(status_code);
                    let name =
                        ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
                    stubs.push(build_stub(
                        name,
                        status_code,
                        base_headers,
                        body,
                        format,
                        default_delay,
                    ));
                }
            }
            continue;
        }

        // OpenAPI 3.x `content`
        if let Some(content_obj) = resp_obj.get("content").and_then(Value::as_object) {
            if let Some((media_type, media_val)) = pick_openapi_media_type(content_obj) {
                let media_location = format!("{resp_location}.content.{media_type}");
                let media_obj = resolve_object_with_refs(
                    root,
                    media_val,
                    &mut Vec::new(),
                    0,
                    diagnostics,
                    &media_location,
                )
                .unwrap_or_default();

                if let Some(examples_obj) = media_obj.get("examples").and_then(Value::as_object) {
                    if !examples_obj.is_empty() {
                        let mut ex_keys: Vec<&String> = examples_obj.keys().collect();
                        ex_keys.sort();
                        for ex_key in ex_keys {
                            let Some(raw_ex) = examples_obj.get(ex_key) else {
                                continue;
                            };
                            let ex_obj = resolve_object_with_refs(
                                root,
                                raw_ex,
                                &mut Vec::new(),
                                0,
                                diagnostics,
                                &format!("{media_location}.examples.{ex_key}"),
                            )
                            .unwrap_or_default();
                            let payload = ex_obj.get("value").cloned().unwrap_or(Value::Null);
                            let (body, format) = format_example_payload(&payload, &media_type);
                            let mut headers = base_headers.clone();
                            headers
                                .entry("Content-Type".to_string())
                                .or_insert_with(|| media_type.clone());
                            let stub_name = ensure_unique_stub_name(
                                &format!("{status_code}-{ex_key}"),
                                used_names,
                            );
                            stubs.push(build_stub(
                                stub_name,
                                status_code,
                                headers,
                                body,
                                format,
                                default_delay,
                            ));
                        }
                        continue;
                    }
                }

                if let Some(example_val) = media_obj.get("example") {
                    let (body, format) = format_example_payload(example_val, &media_type);
                    base_headers
                        .entry("Content-Type".to_string())
                        .or_insert(media_type);
                    let name =
                        ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
                    stubs.push(build_stub(
                        name,
                        status_code,
                        base_headers,
                        body,
                        format,
                        default_delay,
                    ));
                    continue;
                }

                if let Some(schema_val) = media_obj.get("schema") {
                    let synthesized = schema_to_stub(
                        root,
                        schema_val,
                        &mut Vec::new(),
                        0,
                        diagnostics,
                        &media_location,
                    );
                    let (body, format) = format_example_payload(&synthesized, &media_type);
                    base_headers
                        .entry("Content-Type".to_string())
                        .or_insert(media_type);
                    let name =
                        ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
                    stubs.push(build_stub(
                        name,
                        status_code,
                        base_headers,
                        body,
                        format,
                        default_delay,
                    ));
                    continue;
                }
            }
        }

        let (body, format) = empty_status_payload(status_code);
        let name = ensure_unique_stub_name(&format!("http-{status_code}"), used_names);
        stubs.push(build_stub(
            name,
            status_code,
            base_headers,
            body,
            format,
            default_delay,
        ));
    }

    stubs
}

fn parse_status_code(raw: &str, has_explicit_2xx: bool) -> u16 {
    let trimmed = raw.trim();
    if let Ok(code) = trimmed.parse::<u16>() {
        if (100..=599).contains(&code) {
            return code;
        }
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "1XX" => 100,
        "2XX" => 200,
        "3XX" => 300,
        "4XX" => 400,
        "5XX" => 500,
        "DEFAULT" if has_explicit_2xx => 500,
        "DEFAULT" => 200,
        _ => 200,
    }
}

fn pick_openapi_media_type(content: &Map<String, Value>) -> Option<(String, &Value)> {
    if let Some(val) = content.get("application/json") {
        return Some(("application/json".to_string(), val));
    }
    let mut keys: Vec<&String> = content.keys().collect();
    keys.sort();
    if let Some(json_key) = keys
        .iter()
        .find(|key| key.to_ascii_lowercase().contains("json"))
    {
        return content
            .get(*json_key)
            .map(|val| ((*json_key).clone(), val));
    }
    keys.first()
        .and_then(|key| content.get(*key).map(|val| ((*key).clone(), val)))
}

fn pick_swagger_example(examples: &Map<String, Value>) -> Option<(String, &Value)> {
    if let Some(val) = examples.get("application/json") {
        return Some(("application/json".to_string(), val));
    }
    let mut keys: Vec<&String> = examples.keys().collect();
    keys.sort();
    if let Some(json_key) = keys
        .iter()
        .find(|key| key.to_ascii_lowercase().contains("json"))
    {
        return examples
            .get(*json_key)
            .map(|val| ((*json_key).clone(), val));
    }
    keys.first()
        .and_then(|key| examples.get(*key).map(|val| ((*key).clone(), val)))
}

fn format_example_payload(value: &Value, media_type: &str) -> (String, String) {
    let lower_media = media_type.to_ascii_lowercase();
    if lower_media.contains("json") {
        let body = match value {
            Value::Null => "{}".to_string(),
            other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
        };
        return (body, "json".to_string());
    }

    let format = if lower_media.contains("xml") {
        "xml"
    } else if lower_media.contains("html") {
        "html"
    } else {
        "text"
    };

    let body = match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    };
    (body, format.to_string())
}

fn empty_status_payload(status_code: u16) -> (String, String) {
    if status_code == 204 || status_code == 304 {
        (String::new(), "text".to_string())
    } else {
        ("{}".to_string(), "json".to_string())
    }
}

fn extract_response_header_defaults(
    root: &Value,
    headers_val: Option<&Value>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(headers_obj) = headers_val.and_then(Value::as_object) else {
        return out;
    };

    for (hdr_name, raw_hdr) in headers_obj {
        let Some(hdr_obj) = resolve_object_with_refs(
            root,
            raw_hdr,
            &mut Vec::new(),
            0,
            diagnostics,
            &format!("{location}.headers.{hdr_name}"),
        ) else {
            continue;
        };
        let candidate = hdr_obj
            .get("example")
            .or_else(|| hdr_obj.get("default"))
            .or_else(|| {
                hdr_obj
                    .get("schema")
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("example").or_else(|| s.get("default")))
            });
        if let Some(val) = candidate {
            if let Some(str_val) = scalar_to_string(val) {
                if is_secret_variable_name(hdr_name) && !str_val.is_empty() {
                    diagnostics.push(secret_header_diagnostic(
                        &format!("{location}.headers.{hdr_name}"),
                        hdr_name,
                    ));
                    continue;
                }
                out.insert(hdr_name.clone(), str_val);
            }
        }
    }
    out
}

fn scalar_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn build_stub(
    name: String,
    status_code: u16,
    response_headers: BTreeMap<String, String>,
    response_body: String,
    response_format: String,
    response_delay: u64,
) -> ExampleStub {
    ExampleStub {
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
        response_delay,
        delay_strategy: "fixed".to_string(),
        delay_min: 0,
        delay_max: 0,
        asset_delivery: "inline".to_string(),
        is_recorded: false,
        sort_order: 0,
        is_default: false,
        sse_events: None,
        ws_rules: None,
    }
}

fn default_stub(response_delay: u64) -> ExampleStub {
    let mut stub = build_stub(
        "default".to_string(),
        200,
        BTreeMap::new(),
        "{}".to_string(),
        "json".to_string(),
        response_delay,
    );
    stub.is_default = true;
    stub
}

fn normalize_stubs_ordering_and_default(stubs: &mut [ExampleStub]) {
    let mut first_default_idx = stubs.iter().position(|s| s.is_default);
    if first_default_idx.is_none() {
        first_default_idx = stubs
            .iter()
            .position(|s| (200..300).contains(&s.status_code))
            .or(if stubs.is_empty() { None } else { Some(0) });
    }

    for (idx, stub) in stubs.iter_mut().enumerate() {
        stub.sort_order = i32::try_from(idx).unwrap_or(i32::MAX);
        stub.is_default = Some(idx) == first_default_idx;
    }
}

fn merge_duplicate_api(
    existing: &mut ApiSpec,
    incoming_examples: Vec<ExampleStub>,
    incoming_name: &str,
    method: &str,
    path: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) {
    let mut used_names: BTreeSet<String> =
        existing.examples.iter().map(|ex| ex.name.clone()).collect();
    let has_default = existing.examples.iter().any(|ex| ex.is_default);

    for mut stub in incoming_examples {
        stub.name = ensure_unique_stub_name(&stub.name, &mut used_names);
        stub.sort_order = i32::try_from(existing.examples.len()).unwrap_or(i32::MAX);
        if has_default {
            stub.is_default = false;
        }
        existing.examples.push(stub);
    }

    diagnostics.push(ImportDiagnostic {
        severity: ImportWarningSeverity::Info,
        code: "protocol.duplicate_endpoint_merged".to_string(),
        message_zh: format!(
            "重复的接口 `{method} {path}`（来自 `{incoming_name}`）已与既有端点 `{}` 合并响应示例",
            existing.name
        ),
        message_en: format!(
            "Duplicate endpoint `{method} {path}` (from `{incoming_name}`) merged examples into `{}`",
            existing.name
        ),
        location: Some(format!("{method} {path}")),
    });
}

fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer == "#" {
        return Some(root);
    }
    let rest = pointer.strip_prefix("#/")?;
    let mut current = root;
    for raw_token in rest.split('/') {
        let token = raw_token.replace("~1", "/").replace("~0", "~");
        match current {
            Value::Object(map) => {
                current = map.get(&token)?;
            }
            Value::Array(arr) => {
                let index = token.parse::<usize>().ok()?;
                current = arr.get(index)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn resolve_object_with_refs(
    root: &Value,
    val: &Value,
    ref_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Option<Map<String, Value>> {
    let obj = val.as_object()?;
    let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) else {
        return Some(obj.clone());
    };

    if !ref_str.starts_with('#') {
        diagnostics.push(external_ref_diagnostic(ref_str, location));
        return None;
    }

    if depth >= MAX_REF_DEPTH || ref_stack.iter().any(|seen| seen == ref_str) {
        diagnostics.push(ref_cycle_or_depth_diagnostic(ref_str, location));
        return None;
    }

    let Some(target) = resolve_json_pointer(root, ref_str) else {
        diagnostics.push(unresolved_ref_diagnostic(ref_str, location));
        return None;
    };

    ref_stack.push(ref_str.to_string());
    let resolved = resolve_object_with_refs(
        root,
        target,
        ref_stack,
        depth + 1,
        diagnostics,
        location,
    );
    ref_stack.pop();
    let mut merged = resolved?;

    for (key, value) in obj {
        if key != "$ref" {
            merged.insert(key.clone(), value.clone());
        }
    }
    Some(merged)
}

fn schema_to_stub(
    root: &Value,
    schema: &Value,
    ref_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Value {
    if depth >= MAX_REF_DEPTH {
        diagnostics.push(ref_cycle_or_depth_diagnostic(location, location));
        return Value::Object(Map::new());
    }

    let Some(obj) = schema.as_object() else {
        return Value::Object(Map::new());
    };

    if let Some(example) = obj.get("example").filter(|v| !v.is_null()) {
        return example.clone();
    }

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        if !ref_str.starts_with('#') {
            diagnostics.push(external_ref_diagnostic(ref_str, location));
            return Value::Object(Map::new());
        }
        if ref_stack.iter().any(|seen| seen == ref_str) {
            diagnostics.push(ref_cycle_or_depth_diagnostic(ref_str, location));
            return Value::Object(Map::new());
        }
        let Some(target) = resolve_json_pointer(root, ref_str) else {
            diagnostics.push(unresolved_ref_diagnostic(ref_str, location));
            return Value::Object(Map::new());
        };
        ref_stack.push(ref_str.to_string());
        let resolved = schema_to_stub(root, target, ref_stack, depth + 1, diagnostics, location);
        ref_stack.pop();
        return resolved;
    }

    if let Some(default_val) = obj.get("default").filter(|v| !v.is_null()) {
        return default_val.clone();
    }
    if let Some(const_val) = obj.get("const") {
        return const_val.clone();
    }
    if let Some(enum_arr) = obj.get("enum").and_then(Value::as_array) {
        if let Some(first) = enum_arr.first() {
            return first.clone();
        }
    }

    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        let mut combined = Map::new();
        let mut fallback: Option<Value> = None;
        for sub in all_of {
            let val = schema_to_stub(root, sub, ref_stack, depth + 1, diagnostics, location);
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        combined.insert(k, v);
                    }
                }
                other => {
                    fallback = Some(other);
                }
            }
        }
        if !combined.is_empty() {
            return Value::Object(combined);
        }
        if let Some(val) = fallback {
            return val;
        }
    }

    if let Some(variants) = obj
        .get("oneOf")
        .or_else(|| obj.get("anyOf"))
        .and_then(Value::as_array)
    {
        let chosen = variants
            .iter()
            .find(|sub| {
                sub.as_object()
                    .and_then(|m| m.get("type"))
                    .and_then(Value::as_str)
                    != Some("null")
            })
            .or_else(|| variants.first());
        if let Some(sub) = chosen {
            return schema_to_stub(root, sub, ref_stack, depth + 1, diagnostics, location);
        }
    }

    let schema_type = extract_primary_schema_type(obj);
    match schema_type {
        Some("object") => build_object_stub(root, obj, ref_stack, depth, diagnostics, location),
        Some("array") => {
            let item = match obj.get("items") {
                Some(items_schema) => {
                    schema_to_stub(root, items_schema, ref_stack, depth + 1, diagnostics, location)
                }
                None => Value::Object(Map::new()),
            };
            Value::Array(vec![item])
        }
        Some("string") => synthesize_string_value(obj.get("format").and_then(Value::as_str)),
        Some("integer") => {
            let min_val = obj
                .get("minimum")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            Value::Number(serde_json::Number::from(min_val))
        }
        Some("number") => {
            let min_val = obj
                .get("minimum")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            serde_json::Number::from_f64(min_val)
                .map(Value::Number)
                .unwrap_or_else(|| serde_json::json!(0.0))
        }
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        _ => {
            if obj.contains_key("properties") || obj.contains_key("additionalProperties") {
                build_object_stub(root, obj, ref_stack, depth, diagnostics, location)
            } else if obj.contains_key("items") {
                let item = obj
                    .get("items")
                    .map(|s| schema_to_stub(root, s, ref_stack, depth + 1, diagnostics, location))
                    .unwrap_or_else(|| Value::Object(Map::new()));
                Value::Array(vec![item])
            } else {
                Value::Object(Map::new())
            }
        }
    }
}

fn extract_primary_schema_type(obj: &Map<String, Value>) -> Option<&str> {
    match obj.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .find(|&t| t != "null")
            .or_else(|| arr.iter().find_map(Value::as_str)),
        _ => None,
    }
}

fn build_object_stub(
    root: &Value,
    obj: &Map<String, Value>,
    ref_stack: &mut Vec<String>,
    depth: usize,
    diagnostics: &mut Vec<ImportDiagnostic>,
    location: &str,
) -> Value {
    let mut result = Map::new();
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props {
            let val = schema_to_stub(
                root,
                prop_schema,
                ref_stack,
                depth + 1,
                diagnostics,
                location,
            );
            result.insert(prop_name.clone(), val);
        }
    } else if let Some(add_props) = obj.get("additionalProperties").filter(|v| v.is_object()) {
        let val = schema_to_stub(
            root,
            add_props,
            ref_stack,
            depth + 1,
            diagnostics,
            location,
        );
        result.insert("key".to_string(), val);
    }
    Value::Object(result)
}

fn synthesize_string_value(format: Option<&str>) -> Value {
    let s = match format.map(str::trim) {
        Some("uuid") => "00000000-0000-4000-8000-000000000001",
        Some("email") => "user@example.com",
        Some("date-time") => "2026-01-01T00:00:00Z",
        Some("date") => "2026-01-01",
        Some("uri" | "url") => "https://example.com",
        Some("ipv4") => "192.0.2.1",
        Some("ipv6") => "2001:db8::1",
        _ => "string",
    };
    Value::String(s.to_string())
}

fn external_ref_diagnostic(ref_str: &str, location: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.external_ref_unsupported".to_string(),
        message_zh: format!(
            "跳过外部 `$ref` 引用 `{ref_str}`（SimMock 严禁远程拉取外部引用），已生成安全占位对象"
        ),
        message_en: format!(
            "Skipped external `$ref` `{ref_str}` (remote `$ref` fetching is forbidden); emitted safe placeholder"
        ),
        location: Some(location.to_string()),
    }
}

fn ref_cycle_or_depth_diagnostic(ref_str: &str, location: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.openapi_ref_cycle_or_depth".to_string(),
        message_zh: format!(
            "检测到 `$ref` 循环或超过最大递归深度（{MAX_REF_DEPTH}）：`{ref_str}`，已截断为安全占位对象"
        ),
        message_en: format!(
            "Detected `$ref` cycle or exceeded max depth ({MAX_REF_DEPTH}) at `{ref_str}`; truncated with safe placeholder"
        ),
        location: Some(location.to_string()),
    }
}

fn unresolved_ref_diagnostic(ref_str: &str, location: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.openapi_unresolved_ref".to_string(),
        message_zh: format!("无法解析内部 `$ref` 指针 `{ref_str}`，已回退为安全占位对象"),
        message_en: format!(
            "Could not resolve internal `$ref` pointer `{ref_str}`; fell back to safe placeholder"
        ),
        location: Some(location.to_string()),
    }
}

fn secret_header_diagnostic(location: &str, header_name: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.secret_neutralized".to_string(),
        message_zh: format!("已对敏感响应头 `{header_name}` 执行脱敏清洗，未写入明文凭据"),
        message_en: format!(
            "Neutralized sensitive response header `{header_name}` (plaintext value omitted)"
        ),
        location: Some(location.to_string()),
    }
}

fn extract_json_map(val: Option<&Value>) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            map.insert(k.clone(), v.clone());
        }
    }
    map
}

fn extract_string_map(
    val: Option<&Value>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(str_val) = scalar_to_string(v) {
                if is_secret_variable_name(k)
                    && !str_val.trim().is_empty()
                    && !(str_val.trim().starts_with("{{") && str_val.trim().ends_with("}}"))
                {
                    diagnostics.push(secret_header_diagnostic(location, k));
                    continue;
                }
                map.insert(k.clone(), str_val);
            }
        }
    }
    map
}

fn infer_response_format(headers: &BTreeMap<String, String>, body: &str) -> String {
    if let Some((_, content_type)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        let lower = content_type.to_ascii_lowercase();
        if lower.contains("json") {
            return "json".to_string();
        }
        if lower.contains("xml") {
            return "xml".to_string();
        }
        if lower.contains("html") {
            return "html".to_string();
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

fn build_openapi_document(project: &SimMockProjectEnvelope) -> Result<Value, BilingualError> {
    validate_project_secrets(project)?;

    let mut info = Map::new();
    info.insert(
        "title".to_string(),
        Value::String(project.project.name.clone()),
    );
    if !project.project.description.is_empty() {
        info.insert(
            "description".to_string(),
            Value::String(project.project.description.clone()),
        );
    }
    info.insert("version".to_string(), Value::String("1.0.0".to_string()));

    let mut doc = Map::new();
    doc.insert("openapi".to_string(), Value::String("3.0.3".to_string()));
    doc.insert("info".to_string(), Value::Object(info));

    if let Some(base_url) = find_non_secret_base_url(project) {
        let mut server_obj = Map::new();
        server_obj.insert("url".to_string(), Value::String(base_url));
        doc.insert("servers".to_string(), Value::Array(vec![Value::Object(server_obj)]));
    }

    let mut paths_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for api in &project.apis {
        let method_lower = match api.protocol {
            ProtocolKind::Http | ProtocolKind::Sse | ProtocolKind::Websocket => {
                let candidate = api.method.trim().to_ascii_lowercase();
                if HTTP_METHODS.contains(&candidate.as_str()) {
                    candidate
                } else {
                    continue;
                }
            }
            ProtocolKind::Graphql => {
                let candidate = api.method.trim().to_ascii_lowercase();
                if HTTP_METHODS.contains(&candidate.as_str()) {
                    candidate
                } else {
                    "post".to_string()
                }
            }
            ProtocolKind::Grpc => continue,
        };

        let op_value = build_export_operation(api);
        paths_map
            .entry(api.path.clone())
            .or_default()
            .insert(method_lower, op_value);
    }

    let mut paths_obj = Map::new();
    for (path, methods) in paths_map {
        let mut path_item = Map::new();
        for (method, op_val) in methods {
            path_item.insert(method, op_val);
        }
        paths_obj.insert(path, Value::Object(path_item));
    }
    doc.insert("paths".to_string(), Value::Object(paths_obj));

    Ok(Value::Object(doc))
}

fn find_non_secret_base_url(project: &SimMockProjectEnvelope) -> Option<String> {
    let mut ordered_envs = Vec::with_capacity(project.environments.len());
    ordered_envs.extend(project.environments.iter().filter(|e| e.is_default));
    ordered_envs.extend(project.environments.iter().filter(|e| !e.is_default));

    for env in ordered_envs {
        for var in &env.variables {
            if !var.is_secret && var.key.eq_ignore_ascii_case("BASE_URL") {
                if let Some(val) = var.default_value.as_deref().map(str::trim) {
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn build_export_operation(api: &ApiSpec) -> Value {
    let mut op = Map::new();
    op.insert("summary".to_string(), Value::String(api.name.clone()));
    if !api.description.is_empty() {
        op.insert(
            "description".to_string(),
            Value::String(api.description.clone()),
        );
    }

    let tag = api.directory_path.trim().trim_matches('/');
    if !tag.is_empty() {
        op.insert(
            "tags".to_string(),
            Value::Array(vec![Value::String(tag.to_string())]),
        );
    }

    let path_params = extract_path_parameter_specs(&api.path);
    if !path_params.is_empty() {
        op.insert("parameters".to_string(), Value::Array(path_params));
    }

    let match_type_str = match api.match_type {
        MatchType::Exact => "exact",
        MatchType::Template => "template",
        MatchType::Contains => "contains",
        MatchType::Regex => "regex",
    };
    op.insert(
        "x-mock-match-type".to_string(),
        Value::String(match_type_str.to_string()),
    );
    op.insert(
        "x-mock-priority".to_string(),
        Value::Number(serde_json::Number::from(api.priority)),
    );

    if !api.examples.is_empty() {
        let serialized_stubs: Vec<Value> = api
            .examples
            .iter()
            .map(serialize_stub_extension)
            .collect();
        op.insert("x-mock-examples".to_string(), Value::Array(serialized_stubs));
    }

    op.insert("responses".to_string(), build_export_responses(&api.examples));
    Value::Object(op)
}

fn extract_path_parameter_specs(path: &str) -> Vec<Value> {
    let mut params = Vec::new();
    let mut seen = BTreeSet::new();

    for segment in path.split('/') {
        let trimmed = segment.trim();
        if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let param_name = inner.trim();
            if !param_name.is_empty() && seen.insert(param_name.to_string()) {
                let mut schema = Map::new();
                schema.insert("type".to_string(), Value::String("string".to_string()));

                let mut param = Map::new();
                param.insert("name".to_string(), Value::String(param_name.to_string()));
                param.insert("in".to_string(), Value::String("path".to_string()));
                param.insert("required".to_string(), Value::Bool(true));
                param.insert("schema".to_string(), Value::Object(schema));
                params.push(Value::Object(param));
            }
        }
    }

    params
}

fn serialize_stub_extension(stub: &ExampleStub) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), Value::String(stub.name.clone()));
    obj.insert(
        "status_code".to_string(),
        Value::Number(serde_json::Number::from(stub.status_code)),
    );
    if !stub.match_headers.is_empty() {
        obj.insert(
            "match_headers".to_string(),
            Value::Object(stub.match_headers.clone().into_iter().collect()),
        );
    }
    if !stub.match_query.is_empty() {
        obj.insert(
            "match_query".to_string(),
            Value::Object(stub.match_query.clone().into_iter().collect()),
        );
    }
    if !stub.match_body.is_empty() {
        obj.insert(
            "match_body".to_string(),
            Value::Object(stub.match_body.clone().into_iter().collect()),
        );
    }
    if !stub.match_path_params.is_empty() {
        obj.insert(
            "match_path_params".to_string(),
            Value::Object(stub.match_path_params.clone().into_iter().collect()),
        );
    }
    let match_mode = match stub.match_mode {
        MatchMode::All => "all",
        MatchMode::Any => "any",
    };
    obj.insert(
        "match_mode".to_string(),
        Value::String(match_mode.to_string()),
    );
    if !stub.response_headers.is_empty() {
        let hdrs: Map<String, Value> = stub
            .response_headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        obj.insert("response_headers".to_string(), Value::Object(hdrs));
    }
    obj.insert(
        "response_body".to_string(),
        Value::String(stub.response_body.clone()),
    );
    obj.insert(
        "response_format".to_string(),
        Value::String(stub.response_format.clone()),
    );
    obj.insert(
        "response_delay".to_string(),
        Value::Number(serde_json::Number::from(stub.response_delay)),
    );
    obj.insert("is_default".to_string(), Value::Bool(stub.is_default));
    Value::Object(obj)
}

fn build_export_responses(examples: &[ExampleStub]) -> Value {
    if examples.is_empty() {
        let mut ok_resp = Map::new();
        ok_resp.insert("description".to_string(), Value::String("OK".to_string()));
        let mut responses = Map::new();
        responses.insert("200".to_string(), Value::Object(ok_resp));
        return Value::Object(responses);
    }

    let mut grouped: BTreeMap<u16, Vec<&ExampleStub>> = BTreeMap::new();
    for stub in examples {
        grouped.entry(stub.status_code).or_default().push(stub);
    }

    let mut responses = Map::new();
    for (status_code, stubs) in grouped {
        let mut resp_obj = Map::new();
        resp_obj.insert(
            "description".to_string(),
            Value::String(format!("HTTP {status_code}")),
        );

        let mut content_by_media: BTreeMap<String, Vec<(&str, Value)>> = BTreeMap::new();
        for stub in stubs {
            let media_type = stub_media_type(stub);
            let parsed_body = parse_stub_body_value(stub);
            content_by_media
                .entry(media_type)
                .or_default()
                .push((&stub.name, parsed_body));
        }

        let mut content_map = Map::new();
        for (media_type, entries) in content_by_media {
            let mut media_obj = Map::new();
            if entries.len() == 1 {
                let (_, body_val) = &entries[0];
                media_obj.insert("example".to_string(), body_val.clone());
            } else {
                let mut ex_map = Map::new();
                for (name, body_val) in entries {
                    let mut ex_item = Map::new();
                    ex_item.insert("value".to_string(), body_val);
                    ex_map.insert(name.to_string(), Value::Object(ex_item));
                }
                media_obj.insert("examples".to_string(), Value::Object(ex_map));
            }
            content_map.insert(media_type, Value::Object(media_obj));
        }
        resp_obj.insert("content".to_string(), Value::Object(content_map));
        responses.insert(status_code.to_string(), Value::Object(resp_obj));
    }

    Value::Object(responses)
}

fn stub_media_type(stub: &ExampleStub) -> String {
    if let Some((_, ct)) = stub
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        let trimmed = ct.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    match stub.response_format.to_ascii_lowercase().as_str() {
        "json" => "application/json".to_string(),
        "xml" => "application/xml".to_string(),
        "html" => "text/html".to_string(),
        _ => "text/plain".to_string(),
    }
}

fn parse_stub_body_value(stub: &ExampleStub) -> Value {
    if stub.response_format.eq_ignore_ascii_case("json") {
        let trimmed = stub.response_body.trim();
        if !trimmed.is_empty() {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                return parsed;
            }
        }
    }
    Value::String(stub.response_body.clone())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;
    use simmock_matcher::{MatchMode, MatchType};

    use super::*;
    use crate::exchange::{ImportFormat, ImportWarningSeverity};
    use crate::model::{
        ApiSpec, BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, ExampleStub,
        ProjectMeta, ProtocolKind, PROJECT_FORMAT,
    };

    #[test]
    fn imports_openapi_three_yaml_with_servers_tags_refs_and_schemas() {
        let yaml = r##"
openapi: "3.0.3"
info:
  title: Order Service API
  description: Orders management contract
  version: "1.0.0"
servers:
  - url: https://api.example.com/shop
paths:
  /orders:
    get:
      tags:
        - orders
      summary: List Orders
      responses:
        "200":
          description: Ok
          content:
            application/json:
              schema:
                type: array
                items:
                  $ref: "#/components/schemas/Order"
  /orders/{order_id}:
    get:
      tags:
        - orders
      summary: Get Order
      responses:
        "200":
          description: Order detail
          content:
            application/json:
              examples:
                paid:
                  value:
                    id: "ord-100"
                    status: "paid"
                pending:
                  value:
                    id: "ord-101"
                    status: "pending"
        "404":
          description: Not found
          content:
            application/json:
              example:
                error: "not_found"
components:
  schemas:
    Order:
      type: object
      properties:
        id:
          type: string
          format: uuid
        email:
          type: string
          format: email
        created_at:
          type: string
          format: date-time
        amount:
          type: number
        count:
          type: integer
        active:
          type: boolean
        state:
          type: string
          enum:
            - created
            - paid
"##;

        let report = import_openapi(yaml, &ImportOptions::default())
            .expect("OpenAPI YAML import must succeed");
        assert_eq!(report.format, ImportFormat::OpenApi);
        assert_eq!(report.project.project.name, "Order Service API");
        assert_eq!(report.project.project.code, "order-service-api");
        assert_eq!(
            report.project.project.description,
            "Orders management contract"
        );
        assert_eq!(report.project.directories, vec!["/orders"]);

        assert_eq!(report.project.environments.len(), 1);
        assert_eq!(report.project.environments[0].scope, EnvironmentScope::Local);
        assert_eq!(report.project.environments[0].variables[0].key, "BASE_URL");
        assert_eq!(
            report.project.environments[0].variables[0]
                .default_value
                .as_deref(),
            Some("https://api.example.com/shop")
        );

        let list_api = report
            .project
            .apis
            .iter()
            .find(|a| a.path == "/orders" && a.method == "GET")
            .expect("GET /orders must exist");
        assert_eq!(list_api.match_type, MatchType::Exact);
        assert_eq!(list_api.directory_path, "/orders");
        assert_eq!(list_api.examples.len(), 1);
        assert!(list_api.examples[0].is_default);
        let arr: Value = serde_json::from_str(&list_api.examples[0].response_body)
            .expect("synthesized array body must be valid JSON");
        let first_item = &arr.as_array().expect("array")[0];
        assert!(first_item["id"].as_str().is_some());
        assert_eq!(first_item["email"], "user@example.com");
        assert!(first_item["created_at"].as_str().is_some());
        assert!(first_item["amount"].is_number());
        assert!(first_item["count"].is_i64());
        assert!(first_item["active"].is_boolean());
        assert_eq!(first_item["state"], "created");

        let detail_api = report
            .project
            .apis
            .iter()
            .find(|a| a.path == "/orders/{order_id}" && a.method == "GET")
            .expect("GET /orders/{order_id} must exist");
        assert_eq!(detail_api.match_type, MatchType::Template);
        assert_eq!(detail_api.examples.len(), 3);
        assert!(detail_api
            .examples
            .iter()
            .any(|e| e.status_code == 200 && e.is_default));
        assert!(detail_api.examples.iter().any(|e| e.status_code == 404));
    }

    #[test]
    fn imports_swagger_two_json_with_base_path_definitions_and_produces() {
        let json = r##"{
  "swagger": "2.0",
  "info": {
    "title": "Legacy Catalog",
    "version": "1.0.0"
  },
  "host": "catalog.example.com",
  "schemes": ["https"],
  "basePath": "/catalog",
  "produces": ["application/json"],
  "paths": {
    "/items": {
      "get": {
        "summary": "List Items",
        "responses": {
          "200": {
            "description": "Items",
            "schema": {
              "$ref": "#/definitions/ItemPage"
            }
          }
        }
      }
    }
  },
  "definitions": {
    "ItemPage": {
      "allOf": [
        {
          "type": "object",
          "properties": {
            "total": { "type": "integer" }
          }
        },
        {
          "type": "object",
          "properties": {
            "items": {
              "type": "array",
              "items": {
                "oneOf": [
                  { "type": "object", "properties": { "sku": { "type": "string" } } }
                ]
              }
            }
          }
        }
      ]
    }
  }
}"##;

        let opts = ImportOptions {
            environment_scope: EnvironmentScope::Server,
            ..ImportOptions::default()
        };
        let report = import_openapi(json, &opts).expect("Swagger 2.0 import must succeed");
        assert_eq!(report.project.environments.len(), 1);
        assert_eq!(
            report.project.environments[0].scope,
            EnvironmentScope::Server
        );
        assert_eq!(
            report.project.environments[0].variables[0]
                .default_value
                .as_deref(),
            Some("https://catalog.example.com/catalog")
        );
        assert_eq!(report.project.directories, vec!["/items"]);
        let api = &report.project.apis[0];
        assert_eq!(api.directory_path, "/items");
        let parsed: Value = serde_json::from_str(&api.examples[0].response_body)
            .expect("synthesized Swagger response must be valid JSON");
        assert!(parsed.get("total").is_some());
        assert!(parsed.get("items").and_then(Value::as_array).is_some());
    }

    #[test]
    fn supports_x_mock_extensions_and_duplicate_paths() {
        let json = r#"{
  "openapi": "3.1.0",
  "info": { "title": "Mock Extensions", "version": "1.0.0" },
  "paths": {
    "/checkout": {
      "post": {
        "tags": ["payments"],
        "summary": "Checkout",
        "x-mock-match-type": "contains",
        "x-mock-priority": 99,
        "x-mock-delay": 120,
        "x-mock-examples": [
          {
            "name": "vip-fast",
            "status_code": 201,
            "match_headers": { "X-Tier": "vip" },
            "match_query": { "dry": "false" },
            "match_body": { "$.currency": "CNY" },
            "match_mode": "any",
            "response_headers": { "X-Mock": "true" },
            "response_body": { "approved": true },
            "response_format": "json",
            "response_delay": 45,
            "is_default": true
          }
        ],
        "responses": {
          "201": {
            "description": "Created"
          },
          "400": {
            "description": "Bad Request",
            "content": {
              "application/json": {
                "example": { "code": "invalid_cart" }
              }
            }
          }
        }
      }
    },
    "/checkout/": {
      "post": {
        "tags": ["payments"],
        "summary": "Checkout Duplicate",
        "responses": {
          "429": {
            "description": "Rate limited",
            "content": {
              "application/json": {
                "example": { "code": "too_many_requests" }
              }
            }
          }
        }
      }
    }
  }
}"#;

        let report = import_openapi(json, &ImportOptions::default()).expect("import must succeed");
        assert_eq!(report.project.apis.len(), 1);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.severity == ImportWarningSeverity::Info
                && d.code == "protocol.duplicate_endpoint_merged"));

        let api = &report.project.apis[0];
        assert_eq!(api.match_type, MatchType::Contains);
        assert_eq!(api.priority, 99);
        assert_eq!(api.examples.len(), 3);

        let vip = &api.examples[0];
        assert_eq!(vip.name, "vip-fast");
        assert_eq!(vip.status_code, 201);
        assert_eq!(vip.match_mode, MatchMode::Any);
        assert_eq!(vip.response_delay, 45);
        assert!(vip.is_default);
        assert_eq!(
            vip.match_headers.get("X-Tier").and_then(Value::as_str),
            Some("vip")
        );

        let err_stub = &api.examples[1];
        assert_eq!(err_stub.status_code, 400);
        assert_eq!(err_stub.response_delay, 120);
        assert!(!err_stub.is_default);

        let merged_stub = &api.examples[2];
        assert_eq!(merged_stub.status_code, 429);
        assert!(!merged_stub.is_default);
    }

    #[test]
    fn protects_against_circular_and_deep_refs_and_external_refs() {
        let mut deep_schemas = Map::new();
        for idx in 0..=15 {
            let next_prop = if idx < 15 {
                serde_json::json!({ "$ref": format!("#/components/schemas/Layer{}", idx + 1) })
            } else {
                serde_json::json!({ "type": "string" })
            };
            deep_schemas.insert(
                format!("Layer{idx}"),
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "child": next_prop
                    }
                }),
            );
        }
        let deep_doc = serde_json::json!({
            "openapi": "3.0.3",
            "info": { "title": "Depth Guard", "version": "1.0.0" },
            "paths": {
                "/deep": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "Deep",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Layer0" }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "components": { "schemas": deep_schemas }
        });
        let deep_report = import_openapi(&deep_doc.to_string(), &ImportOptions::default())
            .expect("deep ref chain must truncate cleanly");
        assert!(deep_report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.openapi_ref_cycle_or_depth"));

        let yaml = r##"
openapi: "3.0.3"
info:
  title: Cycle Test
  version: "1.0.0"
paths:
  /nodes:
    get:
      responses:
        "200":
          description: Node tree
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Node"
  /external:
    get:
      responses:
        "200":
          description: External ref
          content:
            application/json:
              schema:
                $ref: "https://example.com/schemas/External.json"
components:
  schemas:
    Node:
      type: object
      properties:
        name:
          type: string
        next:
          $ref: "#/components/schemas/Node"
        diamond_left:
          $ref: "#/components/schemas/Leaf"
        diamond_right:
          $ref: "#/components/schemas/Leaf"
    Leaf:
      type: object
      properties:
        code:
          type: integer
"##;

        let report = import_openapi(yaml, &ImportOptions::default())
            .expect("circular and external refs must not panic or fail");
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.openapi_ref_cycle_or_depth"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.external_ref_unsupported"));

        let nodes_api = report
            .project
            .apis
            .iter()
            .find(|a| a.path == "/nodes")
            .expect("/nodes api");
        let parsed: Value = serde_json::from_str(&nodes_api.examples[0].response_body)
            .expect("node body must be valid JSON");
        assert_eq!(parsed["name"], "string");
        assert_eq!(parsed["diamond_left"]["code"], 0);
        assert_eq!(parsed["diamond_right"]["code"], 0);
    }

    #[test]
    fn rejects_empty_jmx_and_invalid_openapi() {
        assert_eq!(
            import_openapi("  \n", &ImportOptions::default())
                .expect_err("empty")
                .code,
            "protocol.empty_input"
        );
        assert_eq!(
            import_openapi("<jmeterTestPlan/>", &ImportOptions::default())
                .expect_err("jmx")
                .code,
            "protocol.unsupported_format_jmx"
        );
        assert_eq!(
            import_openapi("not: [valid: yaml", &ImportOptions::default())
                .expect_err("bad yaml")
                .code,
            "protocol.invalid_openapi"
        );
        assert_eq!(
            import_openapi(r#"{"hello": "world"}"#, &ImportOptions::default())
                .expect_err("missing openapi/swagger key")
                .code,
            "protocol.invalid_openapi"
        );
    }

    #[test]
    fn exports_openapi_json_and_yaml_with_secret_guard_and_roundtrip() {
        let mut project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "shop".to_string(),
                name: "Shop API".to_string(),
                description: "Shop endpoints".to_string(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: vec!["/orders".to_string()],
            environments: vec![EnvironmentSpec {
                slug: "local".to_string(),
                name: "Local".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![
                    EnvVariableSpec {
                        key: "BASE_URL".to_string(),
                        default_value: Some("https://shop.example.com".to_string()),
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
                directory_path: "/orders".to_string(),
                method: "GET".to_string(),
                path: "/orders/{id}".to_string(),
                match_type: MatchType::Template,
                priority: 25,
                name: "Fetch Order".to_string(),
                description: "Gets one order".to_string(),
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
                    response_headers: BTreeMap::new(),
                    response_body: r#"{"id":"ord-1"}"#.to_string(),
                    response_format: "json".to_string(),
                    response_delay: 15,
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
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let exported_json = export_openapi_json(&project).expect("json export must succeed");
        let exported_yaml = export_openapi_yaml(&project).expect("yaml export must succeed");
        assert!(exported_json.contains("3.0.3"));
        assert!(exported_yaml.contains("3.0.3"));

        let reimported = import_openapi(&exported_yaml, &ImportOptions::default())
            .expect("yaml roundtrip import must succeed");
        assert_eq!(reimported.project.apis.len(), 1);
        assert_eq!(reimported.project.apis[0].priority, 25);
        assert_eq!(reimported.project.apis[0].match_type, MatchType::Template);
        assert_eq!(reimported.project.apis[0].examples.len(), 1);
        assert_eq!(reimported.project.apis[0].examples[0].response_delay, 15);
        assert_eq!(
            reimported.project.environments[0].variables[0]
                .default_value
                .as_deref(),
            Some("https://shop.example.com")
        );

        project.environments[0].variables[1].default_value = Some("leaked-secret".to_string());
        assert_eq!(
            export_openapi_json(&project)
                .expect_err("must reject plaintext secret")
                .code,
            "protocol.secret_plaintext_forbidden"
        );
        assert_eq!(
            export_openapi_yaml(&project)
                .expect_err("must reject plaintext secret")
                .code,
            "protocol.secret_plaintext_forbidden"
        );
    }
}
