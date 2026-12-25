//! HTTP Archive (HAR) batch importer with static-asset filtering and Base64 decoding.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{Map, Value};
use simmock_matcher::{MatchMode, MatchType};
use simmock_template::BilingualError;
use url::Url;

use crate::exchange::{
    compute_stats, current_rfc3339, sanitize_slug, unsupported_jmx_error, ImportDiagnostic,
    ImportFormat, ImportOptions, ImportReport, ImportWarningSeverity,
};
use crate::importers::curl::{
    derive_directory_path, ensure_unique_stub_name, extract_base_url, extract_safe_match_body,
    is_hop_by_hop_header, is_placeholder_value, is_sensitive_header, secret_neutralized_diagnostic,
};
use crate::model::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentSpec, ExampleStub, ProjectMeta, ProtocolKind,
    SimMockProjectEnvelope, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

const STATIC_ASSET_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".map",
];

#[derive(Default)]
struct HarImportContext {
    directories: BTreeSet<String>,
    apis: Vec<ApiSpec>,
    api_index_by_key: HashMap<(String, String), usize>,
    used_stub_names: Vec<BTreeSet<String>>,
    primary_base_url: Option<String>,
    diagnostics: Vec<ImportDiagnostic>,
    skipped_items: usize,
}

/// Imports an HTTP Archive (HAR) JSON capture into an [`ImportReport`].
///
/// Filters static assets into `stats.skipped_items`, strips hop-by-hop and HTTP/2
/// pseudo headers, neutralizes sensitive credentials, decodes Base64 response bodies,
/// and groups captured exchanges by `(method, path)` into recorded stubs.
pub fn import_har(raw: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 HAR JSON 数据",
            "Import input is empty; provide a valid HAR JSON payload",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let root: Value = serde_json::from_str(trimmed).map_err(|err| {
        BilingualError::new(
            "protocol.invalid_har",
            format!("无效的 HAR JSON 格式：{err}"),
            format!("Invalid HAR JSON payload: {err}"),
        )
    })?;

    let entries = root
        .get("log")
        .and_then(|log| log.get("entries"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            BilingualError::new(
                "protocol.invalid_har",
                "HAR 数据缺少必需的 `log.entries` 数组",
                "HAR payload is missing required `log.entries` array",
            )
        })?;

    let mut ctx = HarImportContext::default();
    for entry in entries {
        process_har_entry(entry, &mut ctx);
    }

    let project_name = options
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("HAR Import")
        .to_string();
    let project_code = options
        .project_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_slug(s, "har-import"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "har-import"));

    let mut environments = Vec::new();
    if let Some(base_url) = ctx.primary_base_url.filter(|s| !s.is_empty()) {
        environments.push(EnvironmentSpec {
            slug: sanitize_slug(&format!("{project_code}-default"), "har-env"),
            name: format!("{project_name} Environment"),
            scope: options.environment_scope,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some(base_url),
                is_secret: false,
                description: "Primary base URL extracted from HAR capture".to_string(),
            }],
        });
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
        directories: ctx.directories.into_iter().collect(),
        environments,
        apis: ctx.apis,
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    };

    validate_project_secrets(&project)?;
    let stats = compute_stats(&project, ctx.skipped_items, 0);

    Ok(ImportReport {
        format: ImportFormat::Har,
        project,
        diagnostics: ctx.diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

fn process_har_entry(entry: &Value, ctx: &mut HarImportContext) {
    let Some(req_obj) = entry.get("request").and_then(Value::as_object) else {
        ctx.skipped_items += 1;
        return;
    };
    let Some(resp_obj) = entry.get("response").and_then(Value::as_object) else {
        ctx.skipped_items += 1;
        return;
    };

    let raw_url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let Some(mut parsed_url) = parse_har_url(raw_url) else {
        ctx.skipped_items += 1;
        return;
    };

    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| "GET".to_string());

    let path = if parsed_url.path().is_empty() {
        "/".to_string()
    } else {
        parsed_url.path().to_string()
    };

    let content_obj = resp_obj.get("content").and_then(Value::as_object);
    let mime_type = content_obj
        .and_then(|c| c.get("mimeType"))
        .and_then(Value::as_str)
        .unwrap_or_default();

    if is_static_asset(&path, mime_type) {
        ctx.skipped_items += 1;
        return;
    }

    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
        let _ = parsed_url.set_username("");
        let _ = parsed_url.set_password(None);
        ctx.diagnostics.push(secret_neutralized_diagnostic(
            &format!("{method} {path}.url"),
            &format!("{method} {path} URL credentials"),
        ));
    }

    if ctx.primary_base_url.is_none() {
        let base_url = extract_base_url(&parsed_url);
        if !base_url.is_empty() {
            ctx.primary_base_url = Some(base_url);
        }
    }

    let match_query = extract_har_query(&parsed_url, req_obj);
    let match_headers = extract_sanitized_headers(
        req_obj.get("headers").and_then(Value::as_array),
        &format!("{method} {path}.request.header"),
        &mut ctx.diagnostics,
    )
    .into_iter()
    .map(|(k, v)| (k, Value::String(v)))
    .collect();

    let post_text = req_obj
        .get("postData")
        .and_then(Value::as_object)
        .and_then(|pd| pd.get("text"))
        .and_then(Value::as_str);
    let match_body = extract_safe_match_body(post_text);

    let status_code = resp_obj
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|code| u16::try_from(code).ok())
        .filter(|&code| code > 0)
        .unwrap_or(200);

    let mut response_headers = extract_sanitized_headers(
        resp_obj.get("headers").and_then(Value::as_array),
        &format!("{method} {path}.response.header"),
        &mut ctx.diagnostics,
    );
    response_headers.retain(|k, _| !k.eq_ignore_ascii_case("content-encoding"));

    let response_body = decode_har_response_body(
        content_obj,
        &format!("{method} {path}"),
        &mut ctx.diagnostics,
    );
    let response_format = detect_har_response_format(mime_type, &response_headers, &response_body);

    let key = (method.clone(), path.clone());
    let api_idx = if let Some(&idx) = ctx.api_index_by_key.get(&key) {
        idx
    } else {
        let directory_path = derive_directory_path(&path);
        if !directory_path.is_empty() {
            ctx.directories.insert(directory_path.clone());
        }
        let sort_order = i32::try_from(ctx.apis.len()).unwrap_or(i32::MAX);
        let idx = ctx.apis.len();
        ctx.api_index_by_key.insert(key, idx);
        ctx.used_stub_names.push(BTreeSet::new());
        ctx.apis.push(ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path,
            method: method.clone(),
            path: path.clone(),
            match_type: MatchType::Exact,
            priority: 10,
            name: format!("{method} {path}"),
            description: String::new(),
            sort_order,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: Vec::new(),
        });
        idx
    };

    let api = &mut ctx.apis[api_idx];
    let used_names = &mut ctx.used_stub_names[api_idx];
    let stub_name = ensure_unique_stub_name(&format!("recorded-{status_code}"), used_names);
    let is_default = api.examples.is_empty();
    let sort_order = i32::try_from(api.examples.len()).unwrap_or(i32::MAX);

    api.examples.push(ExampleStub {
        name: stub_name,
        match_headers,
        match_query,
        match_body,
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
        is_recorded: true,
        sort_order,
        is_default,
        sse_events: None,
        ws_rules: None,
    });
}

fn parse_har_url(raw_url: &str) -> Option<Url> {
    if raw_url.is_empty() {
        return None;
    }
    if raw_url.contains("://") {
        return Url::parse(raw_url).ok();
    }
    if raw_url.starts_with('/') {
        return Url::parse(&format!("https://example.com{raw_url}")).ok();
    }
    Url::parse(&format!("http://{raw_url}")).ok()
}

fn is_static_asset(path: &str, mime_type: &str) -> bool {
    let lower_path = path.to_ascii_lowercase();
    if STATIC_ASSET_EXTENSIONS
        .iter()
        .any(|ext| lower_path.ends_with(ext))
    {
        return true;
    }

    let mime_base = mime_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    matches!(
        mime_base.as_str(),
        "text/css" | "application/javascript" | "text/javascript" | "application/x-javascript"
    ) || mime_base.starts_with("image/")
        || mime_base.starts_with("font/")
}

fn extract_har_query(parsed_url: &Url, req_obj: &Map<String, Value>) -> BTreeMap<String, Value> {
    let mut query = BTreeMap::new();
    for (k, v) in parsed_url.query_pairs() {
        query.insert(k.into_owned(), Value::String(v.into_owned()));
    }
    if let Some(items) = req_obj.get("queryString").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(name) = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let value = obj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default();
            query.insert(name.to_string(), Value::String(value.to_string()));
        }
    }
    query
}

fn extract_sanitized_headers(
    headers_arr: Option<&Vec<Value>>,
    location_prefix: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(items) = headers_arr else {
        return out;
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if name.is_empty() || is_hop_by_hop_header(name) {
            continue;
        }
        let value = obj
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        if is_sensitive_header(name) {
            if !value.is_empty() && !is_placeholder_value(value) {
                diagnostics.push(secret_neutralized_diagnostic(
                    &format!("{location_prefix}.{name}"),
                    &format!("header `{name}`"),
                ));
                continue;
            }
            if value.is_empty() {
                continue;
            }
        }
        out.insert(name.to_string(), value.to_string());
    }

    out
}

fn decode_har_response_body(
    content_obj: Option<&Map<String, Value>>,
    location: &str,
    diagnostics: &mut Vec<ImportDiagnostic>,
) -> String {
    let Some(content) = content_obj else {
        return String::new();
    };
    let text = content
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let encoding = content
        .get("encoding")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();

    if !encoding.eq_ignore_ascii_case("base64") {
        return text.to_string();
    }

    match STANDARD.decode(text.trim()) {
        Ok(bytes) => String::from_utf8(bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()),
        Err(err) => {
            diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Warning,
                code: "protocol.har_invalid_base64".to_string(),
                message_zh: format!("HAR 响应 Base64 解码失败（已保留原始文本）：{err}"),
                message_en: format!(
                    "Failed to decode Base64 HAR response body (kept raw text): {err}"
                ),
                location: Some(location.to_string()),
            });
            text.to_string()
        }
    }
}

fn detect_har_response_format(
    mime_type: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> String {
    let effective_mime = if !mime_type.trim().is_empty() {
        mime_type.to_ascii_lowercase()
    } else {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default()
    };

    if effective_mime.contains("json") {
        return "json".to_string();
    }
    if effective_mime.contains("html") {
        return "html".to_string();
    }
    if effective_mime.contains("xml") {
        return "xml".to_string();
    }
    if effective_mime.contains("text/plain") {
        return "text".to_string();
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

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::*;
    use crate::exchange::{export_native_json, ImportFormat, ImportWarningSeverity};
    use crate::model::EnvironmentScope;
    use crate::validate::validate_project_secrets;

    #[test]
    fn filters_static_assets_and_records_skipped_items() {
        let har = json!({
            "log": {
                "entries": [
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/assets/app.js" },
                        "response": { "status": 200, "content": { "mimeType": "application/javascript", "text": "console.log(1)" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/styles/main.css?hash=abc" },
                        "response": { "status": 200, "content": { "mimeType": "text/css; charset=utf-8", "text": "body{}" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/img/logo.webp" },
                        "response": { "status": 200, "content": { "mimeType": "image/webp", "text": "" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/fonts/inter.woff2" },
                        "response": { "status": 200, "content": { "mimeType": "font/woff2", "text": "" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/static/bundle" },
                        "response": { "status": 200, "content": { "mimeType": "text/javascript", "text": "var x=1;" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.example.com/orders/list" },
                        "response": { "status": 200, "content": { "mimeType": "application/json", "text": "[]" } }
                    }
                ]
            }
        })
        .to_string();

        let report = import_har(&har, &ImportOptions::default()).expect("import_har should succeed");
        assert_eq!(report.format, ImportFormat::Har);
        assert_eq!(report.stats.skipped_items, 5);
        assert_eq!(report.stats.apis, 1);
        assert_eq!(report.project.apis[0].path, "/orders/list");
    }

    #[test]
    fn strips_hop_by_hop_pseudo_and_sensitive_headers_with_diagnostics() {
        let har = json!({
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://alice:topsecret@api.example.com/orders/pay",
                            "headers": [
                                { "name": ":method", "value": "POST" },
                                { "name": ":path", "value": "/orders/pay" },
                                { "name": "Host", "value": "api.example.com" },
                                { "name": "Content-Length", "value": "12" },
                                { "name": "Connection", "value": "keep-alive" },
                                { "name": "Transfer-Encoding", "value": "chunked" },
                                { "name": "Authorization", "value": "Bearer live_tok_123" },
                                { "name": "Proxy-Authorization", "value": "Basic YWRtaW46cGFzcw==" },
                                { "name": "Cookie", "value": "session=abc123" },
                                { "name": "X-Api-Key", "value": "key_secret_99" },
                                { "name": "X-Request-Id", "value": "req-42" }
                            ]
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                { "name": "Set-Cookie", "value": "sid=xyz; HttpOnly" },
                                { "name": "Content-Length", "value": "15" },
                                { "name": "Content-Type", "value": "application/json" }
                            ],
                            "content": {
                                "mimeType": "application/json",
                                "text": "{\"paid\":true}"
                            }
                        }
                    }
                ]
            }
        })
        .to_string();

        let report = import_har(&har, &ImportOptions::default()).expect("import_har should succeed");
        validate_project_secrets(&report.project).expect("secret validator must pass");
        let stub = &report.project.apis[0].examples[0];

        assert!(!stub.match_headers.contains_key(":method"));
        assert!(!stub.match_headers.contains_key(":path"));
        assert!(!stub.match_headers.contains_key("Host"));
        assert!(!stub.match_headers.contains_key("Content-Length"));
        assert!(!stub.match_headers.contains_key("Connection"));
        assert!(!stub.match_headers.contains_key("Transfer-Encoding"));
        assert!(!stub.match_headers.contains_key("Authorization"));
        assert!(!stub.match_headers.contains_key("Proxy-Authorization"));
        assert!(!stub.match_headers.contains_key("Cookie"));
        assert!(!stub.match_headers.contains_key("X-Api-Key"));
        assert_eq!(stub.match_headers.get("X-Request-Id"), Some(&json!("req-42")));

        assert!(!stub.response_headers.contains_key("Set-Cookie"));
        assert!(!stub.response_headers.contains_key("Content-Length"));
        assert_eq!(
            stub.response_headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );

        assert!(report
            .diagnostics
            .iter()
            .filter(|d| {
                d.severity == ImportWarningSeverity::Warning
                    && d.code == "protocol.secret_neutralized"
            })
            .count()
            >= 5);

        let exported = export_native_json(&report.project, false).expect("export must succeed");
        assert!(!exported.contains("topsecret"));
        assert!(!exported.contains("live_tok_123"));
        assert!(!exported.contains("session=abc123"));
        assert!(!exported.contains("key_secret_99"));
        assert!(!exported.contains("sid=xyz"));
    }

    #[test]
    fn decodes_base64_response_and_handles_invalid_base64_gracefully() {
        let encoded_json = STANDARD.encode(r#"{"ok":true,"msg":"你好"}"#);
        let har = json!({
            "log": {
                "entries": [
                    {
                        "request": { "method": "GET", "url": "https://api.example.com/orders/b64" },
                        "response": {
                            "status": 200,
                            "content": {
                                "mimeType": "application/json",
                                "encoding": "base64",
                                "text": encoded_json
                            }
                        }
                    },
                    {
                        "request": { "method": "GET", "url": "https://api.example.com/orders/bad-b64" },
                        "response": {
                            "status": 200,
                            "content": {
                                "mimeType": "text/plain",
                                "encoding": "base64",
                                "text": "%%%not-valid-base64%%%"
                            }
                        }
                    }
                ]
            }
        })
        .to_string();

        let report = import_har(&har, &ImportOptions::default()).expect("import_har should succeed");
        assert_eq!(report.project.apis.len(), 2);
        assert_eq!(
            report.project.apis[0].examples[0].response_body,
            r#"{"ok":true,"msg":"你好"}"#
        );
        assert_eq!(report.project.apis[0].examples[0].response_format, "json");
        assert_eq!(
            report.project.apis[1].examples[0].response_body,
            "%%%not-valid-base64%%%"
        );
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.har_invalid_base64"));
    }

    #[test]
    fn groups_entries_by_method_and_path_into_recorded_stubs() {
        let har = json!({
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/orders/detail?id=1",
                            "queryString": [{ "name": "id", "value": "1" }]
                        },
                        "response": {
                            "status": 200,
                            "content": { "mimeType": "application/json", "text": "{\"id\":1}" }
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/orders/detail?id=999",
                            "queryString": [{ "name": "id", "value": "999" }]
                        },
                        "response": {
                            "status": 404,
                            "content": { "mimeType": "application/json", "text": "{\"error\":\"missing\"}" }
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/orders/detail?id=2"
                        },
                        "response": {
                            "status": 200,
                            "content": { "mimeType": "application/json", "text": "{\"id\":2}" }
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/health"
                        },
                        "response": {
                            "status": 200,
                            "content": { "mimeType": "text/plain", "text": "ok" }
                        }
                    }
                ]
            }
        })
        .to_string();

        let opts = ImportOptions {
            environment_scope: EnvironmentScope::Server,
            ..ImportOptions::default()
        };
        let report = import_har(&har, &opts).expect("import_har should succeed");
        assert_eq!(report.stats.apis, 2);
        assert_eq!(report.stats.examples, 4);
        assert_eq!(report.project.directories, vec!["/orders".to_string()]);
        assert_eq!(report.project.environments.len(), 1);
        assert_eq!(
            report.project.environments[0].variables[0]
                .default_value
                .as_deref(),
            Some("https://api.example.com")
        );

        let detail_api = &report.project.apis[0];
        assert_eq!(detail_api.directory_path, "/orders");
        assert_eq!(detail_api.examples.len(), 3);
        assert!(detail_api.examples.iter().all(|ex| ex.is_recorded));
        assert!(detail_api.examples[0].is_default);
        assert!(!detail_api.examples[1].is_default);
        assert!(!detail_api.examples[2].is_default);
        assert_ne!(detail_api.examples[0].name, detail_api.examples[2].name);
        assert_eq!(detail_api.examples[0].match_query.get("id"), Some(&json!("1")));
        assert_eq!(detail_api.examples[2].match_query.get("id"), Some(&json!("2")));

        let health_api = &report.project.apis[1];
        assert_eq!(health_api.directory_path, "");
    }

    #[test]
    fn rejects_empty_jmx_and_invalid_har() {
        assert_eq!(
            import_har("  ", &ImportOptions::default())
                .unwrap_err()
                .code,
            "protocol.empty_input"
        );
        assert_eq!(
            import_har("<jmeterTestPlan></jmeterTestPlan>", &ImportOptions::default())
                .unwrap_err()
                .code,
            "protocol.unsupported_format_jmx"
        );
        assert_eq!(
            import_har("{not json", &ImportOptions::default())
                .unwrap_err()
                .code,
            "protocol.invalid_har"
        );
        assert_eq!(
            import_har(r#"{"log":{}}"#, &ImportOptions::default())
                .unwrap_err()
                .code,
            "protocol.invalid_har"
        );
    }

    #[test]
    fn strips_content_encoding_from_imported_har_response_headers() {
        let har = json!({
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/page"
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                { "name": "Content-Encoding", "value": "gzip" },
                                { "name": "Content-Type", "value": "text/html; charset=utf-8" }
                            ],
                            "content": {
                                "mimeType": "text/html",
                                "text": "<html>ok</html>"
                            }
                        }
                    }
                ]
            }
        })
        .to_string();

        let report = import_har(&har, &ImportOptions::default()).expect("import_har should succeed");
        let headers = &report.project.apis[0].examples[0].response_headers;
        assert!(
            !headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-encoding")),
            "HAR importer must strip content-encoding when storing decoded text body"
        );
        assert_eq!(
            headers.get("Content-Type").map(String::as_str),
            Some("text/html; charset=utf-8")
        );
    }
}
