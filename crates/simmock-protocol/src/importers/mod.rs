//! External format importers and exporters for SimMock project contracts.

pub mod curl;
pub mod har;
pub mod openapi;
pub mod postman;
pub mod proto;
pub mod websocat;

use serde_json::Value;
use simmock_template::BilingualError;

use crate::exchange::{unsupported_jmx_error, ImportFormat, ImportOptions, ImportReport};
use crate::model::PROJECT_FORMAT;

pub use curl::{export_api_to_curl, import_curl, parse_curl, ParsedCurlRequest};
pub use har::import_har;
pub use openapi::{export_openapi_json, export_openapi_yaml, import_openapi};
pub use postman::{
    export_postman_collection, import_postman_collection, import_postman_environment,
};
pub use proto::{export_proto, import_proto};
pub use websocat::{import_websocat, parse_websocat, ParsedWebsocatCommand};

/// Detects the source format of a raw import payload.
///
/// Explicitly rejects empty inputs (`protocol.empty_input`) and JMeter `.jmx`
/// documents (`protocol.unsupported_format_jmx`).
pub fn detect_import_format(raw: &str) -> Result<ImportFormat, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的导入数据",
            "Import input is empty; provide a valid payload to import",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    if starts_with_curl_command(trimmed) {
        return Ok(ImportFormat::Curl);
    }

    if starts_with_websocat_command(trimmed) {
        return Ok(ImportFormat::Websocat);
    }

    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
        if obj.get("format").and_then(Value::as_str) == Some(PROJECT_FORMAT) {
            return Ok(ImportFormat::Native);
        }
        if obj.get("info").is_some_and(Value::is_object)
            && obj.get("item").is_some_and(Value::is_array)
        {
            return Ok(ImportFormat::PostmanCollection);
        }
        if obj
            .get("log")
            .and_then(Value::as_object)
            .is_some_and(|log| log.get("entries").is_some_and(Value::is_array))
        {
            return Ok(ImportFormat::Har);
        }
        if obj.contains_key("openapi")
            || obj.contains_key("swagger")
            || obj.get("paths").is_some_and(Value::is_object)
        {
            return Ok(ImportFormat::OpenApi);
        }

        return Err(unknown_import_format_error());
    }

    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        if let Ok(Value::Object(obj)) = serde_yaml_ng::from_str::<Value>(trimmed) {
            if obj.contains_key("openapi")
                || obj.contains_key("swagger")
                || (obj.get("info").is_some_and(Value::is_object)
                    && obj.get("paths").is_some_and(Value::is_object))
            {
                return Ok(ImportFormat::OpenApi);
            }
        }
    }

    if looks_like_proto(trimmed) {
        return Ok(ImportFormat::Proto);
    }

    Err(unknown_import_format_error())
}

/// Automatically detects the source format and dispatches to the matching importer.
pub fn import_auto(raw: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    match detect_import_format(raw)? {
        ImportFormat::Native => crate::exchange::import_native_json(raw),
        ImportFormat::PostmanCollection => import_postman_collection(raw, options),
        ImportFormat::OpenApi => import_openapi(raw, options),
        ImportFormat::Curl => import_curl(raw, options),
        ImportFormat::Har => import_har(raw, options),
        ImportFormat::Proto => import_proto(raw, options),
        ImportFormat::Websocat => import_websocat(raw, options),
    }
}

fn first_command_name(trimmed: &str) -> &str {
    for line in trimmed.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let raw_tok = line.split_whitespace().next().unwrap_or("");
        let no_cont = raw_tok.trim_end_matches('\\');
        let unquoted = no_cont
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| no_cont.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(no_cont);
        return unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted);
    }
    ""
}

fn starts_with_curl_command(trimmed: &str) -> bool {
    let name = first_command_name(trimmed);
    name.eq_ignore_ascii_case("curl") || name.eq_ignore_ascii_case("curl.exe")
}

fn starts_with_websocat_command(trimmed: &str) -> bool {
    let name = first_command_name(trimmed);
    name.eq_ignore_ascii_case("websocat") || name.eq_ignore_ascii_case("websocat.exe")
}

fn contains_proto_keyword(text: &str, keyword: &str, allow_equals_after: bool) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel_idx) = text[offset..].find(keyword) {
        let start = offset + rel_idx;
        let end = start + keyword.len();
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_ok = text[end..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_whitespace() || (allow_equals_after && ch == '='));
        if prev_ok && next_ok {
            return true;
        }
        offset = start + keyword.len();
    }
    false
}

fn looks_like_proto(trimmed: &str) -> bool {
    let clean = proto::strip_proto_comments(trimmed).unwrap_or_else(|_| trimmed.to_string());
    let has_syntax = contains_proto_keyword(&clean, "syntax", true) && clean.contains('=');
    let has_package = contains_proto_keyword(&clean, "package", false) && clean.contains(';');
    let has_service = contains_proto_keyword(&clean, "service", false) && clean.contains('{');
    let has_rpc_or_msg = contains_proto_keyword(&clean, "rpc", false)
        || contains_proto_keyword(&clean, "message", false);
    has_syntax || has_package || (has_service && has_rpc_or_msg)
}

fn unknown_import_format_error() -> BilingualError {
    BilingualError::new(
        "protocol.unknown_import_format",
        "无法识别导入内容格式，支持的格式包括：SimMock 原生 JSON、Postman Collection、OpenAPI/Swagger、cURL、HAR、`.proto` 与 websocat 命令",
        "Unable to detect import format; supported formats are SimMock native JSON, Postman Collection, OpenAPI/Swagger, cURL, HAR, `.proto`, and websocat commands",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::export_native_json;
    use crate::model::{BankSpec, ProjectMeta, SimMockProjectEnvelope, PROJECT_FORMAT};
    use std::collections::BTreeMap;

    #[test]
    fn detect_import_format_distinguishes_all_six_formats_and_rejects_jmx() {
        let native_envelope = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "demo".to_string(),
                name: "Demo".to_string(),
                description: String::new(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: Vec::new(),
            apis: Vec::new(),
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };
        let native_json = export_native_json(&native_envelope, false).unwrap();
        assert_eq!(
            detect_import_format(&native_json).unwrap(),
            ImportFormat::Native
        );

        let postman = r#"{"info":{"name":"Orders"},"item":[{"name":"List","request":{"method":"GET","url":"https://api.example.com/orders"}}]}"#;
        assert_eq!(
            detect_import_format(postman).unwrap(),
            ImportFormat::PostmanCollection
        );

        let openapi_json = r#"{"openapi":"3.0.3","info":{"title":"T"},"paths":{}}"#;
        assert_eq!(
            detect_import_format(openapi_json).unwrap(),
            ImportFormat::OpenApi
        );

        let swagger_json = r#"{"swagger":"2.0","info":{"title":"Legacy"},"paths":{}}"#;
        assert_eq!(
            detect_import_format(swagger_json).unwrap(),
            ImportFormat::OpenApi
        );

        let bom_curl = "\u{feff}  curl.exe https://api.example.com/ping";
        assert_eq!(detect_import_format(bom_curl).unwrap(), ImportFormat::Curl);

        let comment_proto = "// openapi: comment mention\nservice Bare { rpc Ping (Req) returns (Resp); }";
        assert_eq!(
            detect_import_format(comment_proto).unwrap(),
            ImportFormat::Proto
        );

        let multiline_ws_proto = "service\nMultilineSvc\t{\n\trpc\tPing (Req) returns (Resp);\n}";
        assert_eq!(
            detect_import_format(multiline_ws_proto).unwrap(),
            ImportFormat::Proto
        );

        let bom_proto = "\u{feff}syntax=\"proto3\";\nservice BomSvc { rpc Ping (Req) returns (Resp); }";
        assert_eq!(
            detect_import_format(bom_proto).unwrap(),
            ImportFormat::Proto
        );

        let openapi_yaml = "openapi: 3.0.3\ninfo:\n  title: Orders\npaths:\n  /orders:\n    get:\n      responses:\n        '200':\n          description: ok\n";
        assert_eq!(
            detect_import_format(openapi_yaml).unwrap(),
            ImportFormat::OpenApi
        );

        let curl = "curl -X POST https://api.example.com/orders -H 'Content-Type: application/json' -d '{\"a\":1}'";
        assert_eq!(detect_import_format(curl).unwrap(), ImportFormat::Curl);

        let har = r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/ping","headers":[]},"response":{"status":200,"headers":[],"content":{"text":"{}","mimeType":"application/json"}}}]}}"#;
        assert_eq!(detect_import_format(har).unwrap(), ImportFormat::Har);

        let proto = "syntax = \"proto3\";\npackage ping;\nmessage Req {}\nservice Ping { rpc Call (Req) returns (Req); }\n";
        assert_eq!(detect_import_format(proto).unwrap(), ImportFormat::Proto);

        let jmx = "<?xml version=\"1.0\"?>\n<jmeterTestPlan properties=\"5.0\"><hashTree/></jmeterTestPlan>";
        let jmx_err = detect_import_format(jmx).expect_err("jmx must be rejected");
        assert_eq!(jmx_err.code, "protocol.unsupported_format_jmx");

        let empty_err = detect_import_format("  \n ").expect_err("empty must fail");
        assert_eq!(empty_err.code, "protocol.empty_input");

        let unknown_err =
            detect_import_format("not a supported payload at all").expect_err("unknown must fail");
        assert_eq!(unknown_err.code, "protocol.unknown_import_format");
    }

    #[test]
    fn import_auto_dispatches_across_all_formats() {
        let opts = ImportOptions::default();

        let curl = "curl https://api.example.com/health";
        let curl_rep = import_auto(curl, &opts).unwrap();
        assert_eq!(curl_rep.format, ImportFormat::Curl);

        let openapi_yaml = "openapi: 3.0.3\ninfo:\n  title: Demo\npaths:\n  /items:\n    get:\n      responses:\n        '200':\n          description: ok\n";
        let oa_rep = import_auto(openapi_yaml, &opts).unwrap();
        assert_eq!(oa_rep.format, ImportFormat::OpenApi);

        let proto = "syntax = \"proto3\";\npackage demo;\nmessage Ping {}\nservice Health { rpc Check (Ping) returns (Ping); }\n";
        let proto_rep = import_auto(proto, &opts).unwrap();
        assert_eq!(proto_rep.format, ImportFormat::Proto);
        assert_eq!(proto_rep.project.apis.len(), 1);
    }
}
