//! Shell-free `websocat` command parser and WebSocket Mock importer.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use simmock_matcher::{MatchMode, MatchType};
use simmock_template::BilingualError;
use url::Url;

use crate::exchange::{
    compute_stats, current_rfc3339, is_secret_variable_name, sanitize_slug, unsupported_jmx_error,
    ImportDiagnostic, ImportFormat, ImportOptions, ImportReport,
};
use crate::importers::curl::{
    derive_directory_path, is_hop_by_hop_header, is_placeholder_value, is_sensitive_header,
    redact_url_userinfo_for_error, remove_header_case_insensitive, secret_neutralized_diagnostic,
    set_header_case_insensitive, tokenize_posix_shell_for,
};
use crate::model::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentSpec, ExampleStub, ProjectMeta, ProtocolKind,
    SimMockProjectEnvelope, WsRulesSpec, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

/// Structured WebSocket request parsed from a shell-free `websocat` command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ParsedWebsocatCommand {
    /// Sanitized target WebSocket URL.
    pub url: String,
    /// Scheme + host + optional port extracted from the target URL (e.g. `ws://localhost:5173`).
    pub base_url: String,
    /// Normalized request path (defaults to `"/"`).
    pub path: String,
    /// Query parameters extracted from the URL.
    pub query: BTreeMap<String, String>,
    /// Non-sensitive request headers (`-H` / `--header`).
    pub headers: BTreeMap<String, String>,
    /// Audit list of sensitive fields neutralized during parsing.
    pub redacted_secrets: Vec<String>,
}

/// Parses a `websocat` command line into [`ParsedWebsocatCommand`] using a pure-Rust POSIX tokenizer.
///
/// Never spawns a shell or external process.
pub fn parse_websocat(command: &str) -> Result<ParsedWebsocatCommand, BilingualError> {
    let trimmed = command.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 websocat 命令",
            "Import input is empty; provide a valid websocat command",
        ));
    }
    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let tokens =
        tokenize_posix_shell_for(trimmed, "protocol.websocat_syntax", "websocat")?;
    if tokens.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 websocat 命令",
            "Import input is empty; provide a valid websocat command",
        ));
    }
    let cmd_name = tokens[0]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(tokens[0].as_str());
    if !cmd_name.eq_ignore_ascii_case("websocat")
        && !cmd_name.eq_ignore_ascii_case("websocat.exe")
    {
        return Err(BilingualError::new(
            "protocol.not_websocat",
            format!("输入命令 `{cmd_name}` 不是 websocat 命令"),
            format!("Input command `{cmd_name}` is not a websocat invocation"),
        ));
    }

    let mut raw_url: Option<String> = None;
    let mut raw_headers: Vec<String> = Vec::new();
    let mut fallback_url: Option<String> = None;
    let mut redacted_set: BTreeSet<String> = BTreeSet::new();
    let mut after_double_dash = false;
    let mut i = 1usize;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if !after_double_dash {
            if token == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if token == "-H" || token == "--header" {
                let Some(value) = tokens.get(i + 1) else {
                    return Err(BilingualError::new(
                        "protocol.websocat_missing_header",
                        "websocat `-H/--header` 缺少参数值",
                        "websocat `-H/--header` is missing its value",
                    ));
                };
                raw_headers.push(value.clone());
                i += 2;
                continue;
            }
            if let Some(value) = token.strip_prefix("--header=") {
                raw_headers.push(value.to_string());
                i += 1;
                continue;
            }
            if token.starts_with("-H") && token.len() > 2 && token.is_char_boundary(2) {
                raw_headers.push(token[2..].to_string());
                i += 1;
                continue;
            }
            if let Some((opt, _)) = token.split_once('=') {
                if matches!(opt, "--basic-auth" | "--socks5-user-pass" | "--pkcs12-passwd") {
                    redacted_set.insert(format!("option:{opt}"));
                }
                if token.starts_with('-') {
                    i += 1;
                    continue;
                }
            }
            if token.starts_with('-') && token != "-" {
                if matches!(token, "--basic-auth" | "--socks5-user-pass" | "--pkcs12-passwd") {
                    redacted_set.insert(format!("option:{token}"));
                    i += 2;
                } else if matches!(
                    token,
                    "--protocol"
                        | "--origin"
                        | "--socks5"
                        | "--autoreconnect-delay-millis"
                        | "--ping-interval"
                        | "--ping-timeout"
                        | "--max-messages"
                        | "--max-messages-rev"
                        | "--ws-c-uri"
                        | "--basic-auth-file"
                        | "--http-proxy"
                        | "--restrict-uri"
                        | "--server-header"
                        | "-B"
                        | "--buffer-size"
                        | "--pkcs12-der"
                ) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }
        if token.contains("://") {
            let scheme = token.split("://").next().unwrap_or("").to_ascii_lowercase();
            if scheme == "ws" || scheme == "wss" {
                if raw_url.is_none() {
                    raw_url = Some(token.to_string());
                }
            } else if fallback_url.is_none() {
                fallback_url = Some(token.to_string());
            }
        }
        i += 1;
    }

    let Some(raw_url) = raw_url.or_else(|| fallback_url.map(|_| String::new())) else {
        return Err(BilingualError::new(
            "protocol.websocat_missing_url",
            "websocat 命令缺少 `ws://` 或 `wss://` 目标地址",
            "websocat command is missing a `ws://` or `wss://` target URL",
        ));
    };
    if raw_url.is_empty() {
        return Err(BilingualError::new(
            "protocol.websocat_unsupported_scheme",
            "websocat 目标地址仅支持 `ws://` 或 `wss://`",
            "websocat target URL only supports `ws://` or `wss://`",
        ));
    }

    let safe_raw_url = redact_url_userinfo_for_error(&raw_url);
    let mut parsed_url = Url::parse(&raw_url).map_err(|err| {
        BilingualError::new(
            "protocol.websocat_invalid_url",
            format!("无效的 WebSocket 目标地址 `{safe_raw_url}`：{err}"),
            format!("Invalid WebSocket target URL `{safe_raw_url}`: {err}"),
        )
    })?;
    if parsed_url.scheme() != "ws" && parsed_url.scheme() != "wss" {
        return Err(BilingualError::new(
            "protocol.websocat_unsupported_scheme",
            "websocat 目标地址仅支持 `ws://` 或 `wss://`",
            "websocat target URL only supports `ws://` or `wss://`",
        ));
    }
    if parsed_url.host_str().is_none_or(str::is_empty) {
        return Err(BilingualError::new(
            "protocol.websocat_invalid_url",
            format!("WebSocket 目标地址缺少主机名：`{safe_raw_url}`"),
            format!("WebSocket target URL is missing a host: `{safe_raw_url}`"),
        ));
    }

    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
        let _ = parsed_url.set_username("");
        let _ = parsed_url.set_password(None);
        redacted_set.insert("url_credentials".to_string());
    }

    let mut query = BTreeMap::new();
    let mut sanitized_query_pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in parsed_url.query_pairs() {
        let key = k.into_owned();
        let val = v.into_owned();
        if is_secret_variable_name(&key) {
            if !val.is_empty() && !is_placeholder_value(&val) {
                redacted_set.insert(format!("query:{}", key.to_ascii_lowercase()));
                continue;
            }
            // Keep placeholder/empty secret key out of query matching too.
            continue;
        }
        query.insert(key.clone(), val.clone());
        sanitized_query_pairs.push((key, val));
    }
    if sanitized_query_pairs.is_empty() {
        parsed_url.set_query(None);
    } else {
        let mut qp = parsed_url.query_pairs_mut();
        qp.clear();
        for (k, v) in &sanitized_query_pairs {
            qp.append_pair(k, v);
        }
    }

    let mut base_url = format!("{}://{}", parsed_url.scheme(), parsed_url.host_str().unwrap_or(""));
    if let Some(port) = parsed_url.port() {
        base_url.push(':');
        base_url.push_str(&port.to_string());
    }
    let path = if parsed_url.path().is_empty() {
        "/".to_string()
    } else {
        parsed_url.path().to_string()
    };
    let final_url = parsed_url.to_string();

    let mut headers = BTreeMap::new();
    for raw_header in raw_headers {
        let Some((name, value)) = raw_header.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || is_hop_by_hop_header(name) {
            continue;
        }
        if is_sensitive_header(name) {
            remove_header_case_insensitive(&mut headers, name);
            if value.is_empty() {
                continue;
            }
            if !is_placeholder_value(value) {
                redacted_set.insert(format!("header:{}", name.to_ascii_lowercase()));
                continue;
            }
            continue;
        }
        set_header_case_insensitive(&mut headers, name, value);
    }

    Ok(ParsedWebsocatCommand {
        url: final_url,
        base_url,
        path,
        query,
        headers,
        redacted_secrets: redacted_set.into_iter().collect(),
    })
}

/// Imports a `websocat` command line into a secret-validated WebSocket Mock [`ImportReport`].
pub fn import_websocat(command: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    let parsed = parse_websocat(command)?;
    let default_name = format!("GET {}", parsed.path);
    let project_name = options
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&default_name)
        .to_string();
    let project_code = options
        .project_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_slug(s, "websocat-import"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "websocat-import"));

    let directory_path = derive_directory_path(&parsed.path);
    let directories = if directory_path.is_empty() {
        Vec::new()
    } else {
        vec![directory_path.clone()]
    };

    let mut environments = Vec::new();
    if !parsed.base_url.is_empty() {
        environments.push(EnvironmentSpec {
            slug: sanitize_slug(&format!("{project_code}-default"), "websocat-env"),
            name: format!("{project_name} Environment"),
            scope: options.environment_scope,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some(parsed.base_url.clone()),
                is_secret: false,
                description: "Base WebSocket URL extracted from websocat command".to_string(),
            }],
        });
    }

    let diagnostics: Vec<ImportDiagnostic> = parsed
        .redacted_secrets
        .iter()
        .map(|secret_loc| secret_neutralized_diagnostic(secret_loc, secret_loc))
        .collect();

    let match_headers = parsed
        .headers
        .iter()
        .filter(|(k, _)| !is_sensitive_header(k) && !is_hop_by_hop_header(k))
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let match_query = parsed
        .query
        .iter()
        .filter(|(k, _)| !is_secret_variable_name(k))
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();

    let stub = ExampleStub {
        name: "default".to_string(),
        match_headers,
        match_query,
        match_body: BTreeMap::new(),
        match_mode: MatchMode::All,
        match_path_params: BTreeMap::new(),
        pre_steps: Vec::new(),
        status_code: 101,
        response_headers: BTreeMap::new(),
        response_body: String::new(),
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
        ws_rules: Some(WsRulesSpec {
            on_connect: Vec::new(),
            on_message: Vec::new(),
            interval_push: None,
        }),
    };

    let api = ApiSpec {
        protocol: ProtocolKind::Websocket,
        directory_path,
        method: "GET".to_string(),
        path: parsed.path.clone(),
        match_type: MatchType::Exact,
        priority: 10,
        name: default_name,
        description: String::new(),
        sort_order: 0,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples: vec![stub],
    };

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
        directories,
        environments,
        apis: vec![api],
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    };

    validate_project_secrets(&project)?;
    let stats = compute_stats(&project, 0, 0);

    Ok(ImportReport {
        format: ImportFormat::Websocat,
        project,
        diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::importers::{detect_import_format, import_auto};

    #[test]
    fn parses_simple_websocat_command() {
        let parsed = parse_websocat("websocat 'ws://localhost:5173/mock/ecommerce-demo/ws/chat'")
            .expect("parse websocat");
        assert_eq!(parsed.url, "ws://localhost:5173/mock/ecommerce-demo/ws/chat");
        assert_eq!(parsed.base_url, "ws://localhost:5173");
        assert_eq!(parsed.path, "/mock/ecommerce-demo/ws/chat");
        assert!(parsed.query.is_empty());
        assert!(parsed.headers.is_empty());
        assert!(parsed.redacted_secrets.is_empty());
    }

    #[test]
    fn parses_headers_query_and_wss() {
        let parsed = parse_websocat(
            "websocat -H 'X-Trace: abc' --header 'X-Other: y' 'wss://example.com:8443/ws/chat?room=1&u=2'",
        )
        .expect("parse websocat");
        assert_eq!(parsed.base_url, "wss://example.com:8443");
        assert_eq!(parsed.path, "/ws/chat");
        assert_eq!(parsed.query.get("room").map(String::as_str), Some("1"));
        assert_eq!(parsed.query.get("u").map(String::as_str), Some("2"));
        assert_eq!(parsed.headers.get("X-Trace").map(String::as_str), Some("abc"));
        assert_eq!(parsed.headers.get("X-Other").map(String::as_str), Some("y"));
    }

    #[test]
    fn redacts_sensitive_header_and_url_credentials() {
        let parsed = parse_websocat(
            "websocat -H 'Authorization: Bearer secret' -H 'X-Trace: 1' 'ws://user:pass@localhost:9000/ws'",
        )
        .expect("parse websocat");
        assert!(!parsed.headers.contains_key("Authorization"));
        assert_eq!(parsed.headers.get("X-Trace").map(String::as_str), Some("1"));
        assert!(parsed.url.contains("ws://localhost:9000/ws"));
        assert!(!parsed.url.contains("pass"));
        assert!(parsed.redacted_secrets.iter().any(|s| s == "header:authorization"));
        assert!(parsed.redacted_secrets.iter().any(|s| s == "url_credentials"));
    }

    #[test]
    fn redacts_query_secrets_merges_case_headers_and_supports_attached_flags() {
        let report = import_websocat(
            "websocat -H'X-Trace: 1' -H 'x-trace: 2' -H 'Authorization: Bearer ${vars.T}' -H 'authorization: Bearer REAL' --ws-c-uri ws://spoofed/ignore -- 'wss://api.example.com/ws/chat?token=smp_live_secret&room=vip'",
            &ImportOptions::default(),
        )
        .expect("import websocat");
        let stub = &report.project.apis[0].examples[0];
        assert_eq!(stub.delay_strategy, "fixed");
        assert_eq!(report.project.apis[0].path, "/ws/chat");
        assert!(!stub.match_query.contains_key("token"));
        assert_eq!(stub.match_query.get("room"), Some(&Value::String("vip".to_string())));
        assert_eq!(stub.match_headers.len(), 1);
        assert_eq!(
            stub.match_headers.get("x-trace"),
            Some(&Value::String("2".to_string()))
        );
        assert!(!stub.match_headers.contains_key("Authorization"));
        assert!(report.diagnostics.iter().any(|d| d.code == "protocol.secret_neutralized"));

        let err = parse_websocat("websocat 'ws://localhost:8080/ws").unwrap_err();
        assert_eq!(err.code, "protocol.websocat_syntax");
        assert!(err.en.to_lowercase().contains("websocat"));

        let invalid = parse_websocat("websocat 'ws://admin:TopSecret123@bad host/ws'").unwrap_err();
        assert!(!invalid.zh.contains("TopSecret123"));
        assert!(!invalid.en.contains("TopSecret123"));
    }

    #[test]
    fn rejects_non_websocat_and_invalid_commands() {
        assert_eq!(
            parse_websocat("curl https://example.com").unwrap_err().code,
            "protocol.not_websocat"
        );
        assert_eq!(
            parse_websocat("websocat --protocol chat").unwrap_err().code,
            "protocol.websocat_missing_url"
        );
        assert_eq!(
            parse_websocat("websocat http://example.com/ws").unwrap_err().code,
            "protocol.websocat_unsupported_scheme"
        );
        assert_eq!(
            parse_websocat("websocat -H").unwrap_err().code,
            "protocol.websocat_missing_header"
        );
    }

    #[test]
    fn import_websocat_builds_websocket_mock_api() {
        let opts = ImportOptions::default();
        let report = import_websocat(
            "websocat 'ws://localhost:5173/mock/ecommerce-demo/ws/chat?user=alice'",
            &opts,
        )
        .expect("import websocat");
        assert_eq!(report.format, ImportFormat::Websocat);
        assert_eq!(report.stats.apis, 1);
        assert_eq!(report.stats.examples, 1);
        let api = &report.project.apis[0];
        assert_eq!(api.protocol, ProtocolKind::Websocket);
        assert_eq!(api.method, "GET");
        assert_eq!(api.path, "/mock/ecommerce-demo/ws/chat");
        let stub = &api.examples[0];
        assert_eq!(stub.status_code, 101);
        assert_eq!(stub.delay_strategy, "fixed");
        assert!(stub.is_default);
        assert!(stub.ws_rules.is_some());
        assert_eq!(
            stub.match_query.get("user"),
            Some(&Value::String("alice".to_string()))
        );
        let env = &report.project.environments[0];
        assert_eq!(
            env.variables[0].default_value.as_deref(),
            Some("ws://localhost:5173")
        );
    }

    #[test]
    fn detects_and_dispatches_websocat_in_auto_import() {
        let raw = "websocat 'ws://localhost:5173/ws/chat'";
        assert_eq!(detect_import_format(raw).expect("detect"), ImportFormat::Websocat);
        let report = import_auto(raw, &ImportOptions::default()).expect("auto import");
        assert_eq!(report.format, ImportFormat::Websocat);
        assert_eq!(
            detect_import_format("# comment\n\"/usr/local/bin/websocat\"\\\n'ws://localhost:5173/ws'")
                .expect("detect quoted"),
            ImportFormat::Websocat
        );
    }
}
