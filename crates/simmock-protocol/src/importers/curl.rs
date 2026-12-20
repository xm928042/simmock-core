//! Shell-free POSIX cURL command parser, importer, and POSIX-safe cURL exporter.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use simmock_matcher::{MatchMode, MatchType};
use simmock_template::BilingualError;
use url::Url;

use crate::exchange::{
    compute_stats, current_rfc3339, is_secret_variable_name, sanitize_slug, unsupported_jmx_error,
    ImportDiagnostic, ImportFormat, ImportOptions, ImportReport, ImportWarningSeverity,
};
use crate::model::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentSpec, ExampleStub, ProjectMeta, ProtocolKind,
    SimMockProjectEnvelope, PROJECT_FORMAT,
};
use crate::validate::validate_project_secrets;

/// Structured HTTP request parsed from a shell-free cURL command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ParsedCurlRequest {
    /// HTTP method in uppercase (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Sanitized full target URL (with inline `user:pass@` stripped).
    pub url: String,
    /// Scheme + host + optional port extracted from the target URL.
    pub base_url: String,
    /// Normalized request path (defaults to `"/"`).
    pub path: String,
    /// Query parameters extracted from the URL and `-G` data flags.
    pub query: BTreeMap<String, String>,
    /// Sanitized request headers.
    pub headers: BTreeMap<String, String>,
    /// Request body payload when present (and not moved to query by `-G`).
    pub body_text: Option<String>,
    /// Effective `Content-Type` header if provided or implied by `--json`.
    pub content_type: Option<String>,
    /// Audit list of sensitive fields neutralized during parsing.
    pub redacted_secrets: Vec<String>,
}

/// Parses a cURL command line into [`ParsedCurlRequest`] using a pure-Rust POSIX tokenizer.
///
/// Never spawns a shell or external process.
pub fn parse_curl(command: &str) -> Result<ParsedCurlRequest, BilingualError> {
    let trimmed = command.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 cURL 命令",
            "Import input is empty; provide a valid cURL command",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let tokens = tokenize_posix_shell(trimmed)?;
    if tokens.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 cURL 命令",
            "Import input is empty; provide a valid cURL command",
        ));
    }

    let cmd_name = tokens[0]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(tokens[0].as_str());
    if !cmd_name.eq_ignore_ascii_case("curl") && !cmd_name.eq_ignore_ascii_case("curl.exe") {
        return Err(BilingualError::new(
            "protocol.not_curl",
            format!("输入命令 `{cmd_name}` 不是 cURL 命令"),
            format!("Input command `{cmd_name}` is not a cURL invocation"),
        ));
    }

    let mut state = CurlParseState::default();
    parse_curl_tokens(&tokens[1..], &mut state)?;

    let raw_url = state.url.ok_or_else(|| {
        BilingualError::new(
            "protocol.curl_missing_url",
            "cURL 命令缺少目标 URL",
            "cURL command is missing a target URL",
        )
    })?;

    let (mut parsed_url, is_relative) = parse_target_url(&raw_url)?;
    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
        let _ = parsed_url.set_username("");
        let _ = parsed_url.set_password(None);
        state.redacted_secrets.push("url_credentials".to_string());
    }

    let mut query = BTreeMap::new();
    for (k, v) in parsed_url.query_pairs() {
        query.insert(k.into_owned(), v.into_owned());
    }

    let method = if state.force_get {
        "GET".to_string()
    } else if let Some(explicit) = state.explicit_method {
        explicit
    } else if !state.data_parts.is_empty() || state.has_json_flag {
        "POST".to_string()
    } else {
        "GET".to_string()
    };

    let joined_data = if state.data_parts.is_empty() {
        None
    } else {
        Some(state.data_parts.join("&"))
    };

    let body_text = if state.force_get {
        if let Some(data_query) = joined_data {
            for (k, v) in url::form_urlencoded::parse(data_query.as_bytes()) {
                query.insert(k.into_owned(), v.into_owned());
            }
            let mut pairs = parsed_url.query_pairs_mut();
            for (k, v) in url::form_urlencoded::parse(data_query.as_bytes()) {
                pairs.append_pair(&k, &v);
            }
        }
        None
    } else {
        joined_data
    };

    let base_url = if is_relative {
        String::new()
    } else {
        extract_base_url(&parsed_url)
    };
    let path = if parsed_url.path().is_empty() {
        "/".to_string()
    } else {
        parsed_url.path().to_string()
    };
    let final_url = if is_relative {
        let mut relative = path.clone();
        if let Some(q) = parsed_url.query() {
            relative.push('?');
            relative.push_str(q);
        }
        relative
    } else {
        parsed_url.to_string()
    };

    let content_type = lookup_header_case_insensitive(&state.headers, "content-type")
        .map(str::to_string);

    Ok(ParsedCurlRequest {
        method,
        url: final_url,
        base_url,
        path,
        query,
        headers: state.headers,
        body_text,
        content_type,
        redacted_secrets: state.redacted_secrets,
    })
}

/// Imports a cURL command line into a secret-validated [`ImportReport`].
pub fn import_curl(command: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    let parsed = parse_curl(command)?;

    let default_name = format!("{} {}", parsed.method, parsed.path);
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
        .map(|s| sanitize_slug(s, "curl-import"))
        .unwrap_or_else(|| sanitize_slug(&project_name, "curl-import"));

    let directory_path = derive_directory_path(&parsed.path);
    let directories = if directory_path.is_empty() {
        Vec::new()
    } else {
        vec![directory_path.clone()]
    };

    let mut environments = Vec::new();
    if !parsed.base_url.is_empty() {
        environments.push(EnvironmentSpec {
            slug: sanitize_slug(&format!("{project_code}-default"), "curl-env"),
            name: format!("{project_name} Environment"),
            scope: options.environment_scope,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_string(),
                default_value: Some(parsed.base_url.clone()),
                is_secret: false,
                description: "Base URL extracted from cURL command".to_string(),
            }],
        });
    }

    let mut diagnostics = Vec::new();
    for secret_loc in &parsed.redacted_secrets {
        diagnostics.push(secret_neutralized_diagnostic(
            secret_loc,
            secret_loc,
        ));
    }

    let mut match_headers = BTreeMap::new();
    for (k, v) in &parsed.headers {
        if is_sensitive_header(k) || is_hop_by_hop_header(k) {
            continue;
        }
        match_headers.insert(k.clone(), Value::String(v.clone()));
    }

    let match_query = parsed
        .query
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();

    let match_body = extract_safe_match_body(parsed.body_text.as_deref());

    let stub = ExampleStub {
        name: "default".to_string(),
        match_headers,
        match_query,
        match_body,
        match_mode: MatchMode::All,
        match_path_params: BTreeMap::new(),
        pre_steps: Vec::new(),
        status_code: 200,
        response_headers: BTreeMap::from([(
            "Content-Type".to_string(),
            "application/json".to_string(),
        )]),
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
    };

    let api = ApiSpec {
        protocol: ProtocolKind::Http,
        directory_path,
        method: parsed.method.clone(),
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
        format: ImportFormat::Curl,
        project,
        diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

/// Exports an [`ApiSpec`] and base URL into a POSIX single-quote-safe `curl` command.
#[must_use]
pub fn export_api_to_curl(api: &ApiSpec, base_url: &str) -> String {
    let method = api.method.trim().to_ascii_uppercase();
    let method = if method.is_empty() {
        "GET".to_string()
    } else {
        method
    };

    let default_stub = api
        .examples
        .iter()
        .find(|stub| stub.is_default)
        .or_else(|| api.examples.first());

    let trimmed_base = base_url.trim().trim_end_matches('/');
    let normalized_path = if api.path.starts_with('/') {
        api.path.clone()
    } else if api.path.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", api.path)
    };
    let mut full_url = if trimmed_base.is_empty() {
        normalized_path
    } else {
        format!("{trimmed_base}{normalized_path}")
    };

    if let Some(stub) = default_stub {
        if !stub.match_query.is_empty() {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            let mut has_pairs = false;
            for (k, v) in &stub.match_query {
                if let Some(scalar) = json_scalar_as_string(v) {
                    serializer.append_pair(k, &scalar);
                    has_pairs = true;
                }
            }
            if has_pairs {
                let qs = serializer.finish();
                if full_url.contains('?') {
                    full_url.push('&');
                } else {
                    full_url.push('?');
                }
                full_url.push_str(&qs);
            }
        }
    }

    let method_token = if method
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        method.clone()
    } else {
        shell_single_quote(&method)
    };

    let mut parts = vec![
        "curl".to_string(),
        "-X".to_string(),
        method_token,
        shell_single_quote(&full_url),
    ];

    let mut has_content_type = false;
    if let Some(stub) = default_stub {
        for (k, v) in &stub.match_headers {
            if is_sensitive_header(k) {
                continue;
            }
            if let Some(scalar) = json_scalar_as_string(v) {
                if k.eq_ignore_ascii_case("content-type") {
                    has_content_type = true;
                }
                parts.push("-H".to_string());
                parts.push(shell_single_quote(&format!("{k}: {scalar}")));
            }
        }

        if !stub.match_body.is_empty() && !matches!(method.as_str(), "GET" | "HEAD") {
            let body_obj: Map<String, Value> = stub
                .match_body
                .iter()
                .filter(|(k, _)| !is_secret_variable_name(k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if !body_obj.is_empty() {
                if !has_content_type {
                    parts.push("-H".to_string());
                    parts.push(shell_single_quote("Content-Type: application/json"));
                }
                if let Ok(json_body) = serde_json::to_string(&Value::Object(body_obj)) {
                    parts.push("-d".to_string());
                    parts.push(shell_single_quote(&json_body));
                }
            }
        }
    }

    parts.join(" ")
}

#[derive(Default)]
struct CurlParseState {
    explicit_method: Option<String>,
    url: Option<String>,
    headers: BTreeMap<String, String>,
    data_parts: Vec<String>,
    has_json_flag: bool,
    force_get: bool,
    redacted_secrets: Vec<String>,
}

pub(crate) fn tokenize_posix_shell_for(
    input: &str,
    code: &str,
    tool_label: &str,
) -> Result<Vec<String>, BilingualError> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if let Some(next_idx) = skip_line_continuation(&chars, i) {
            i = next_idx;
            continue;
        }

        if ch.is_ascii_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
            i += 1;
            continue;
        }

        if ch == '#' && !in_token {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if ch == '\'' {
            in_token = true;
            i = consume_single_quoted(&chars, i + 1, &mut current, code, tool_label)?;
            continue;
        }

        if ch == '"' {
            in_token = true;
            i = consume_double_quoted(&chars, i + 1, &mut current, code, tool_label)?;
            continue;
        }

        if ch == '$' && chars.get(i + 1) == Some(&'\'') {
            in_token = true;
            i = consume_ansi_c_quoted(&chars, i + 2, &mut current, code, tool_label)?;
            continue;
        }

        if ch == '\\' {
            if i + 1 >= chars.len() {
                return Err(shell_syntax_error(
                    code,
                    format!("{tool_label} 命令行末尾存在未闭合的反斜杠转义"),
                    format!("Trailing unescaped backslash at end of {tool_label} command"),
                ));
            }
            in_token = true;
            current.push(chars[i + 1]);
            i += 2;
            continue;
        }

        in_token = true;
        current.push(ch);
        i += 1;
    }

    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}

fn tokenize_posix_shell(input: &str) -> Result<Vec<String>, BilingualError> {
    tokenize_posix_shell_for(input, "protocol.curl_syntax", "cURL")
}

fn skip_line_continuation(chars: &[char], idx: usize) -> Option<usize> {
    if chars.get(idx) != Some(&'\\') {
        return None;
    }
    let mut cursor = idx + 1;
    while matches!(chars.get(cursor), Some(' ' | '\t')) {
        cursor += 1;
    }
    match (chars.get(cursor), chars.get(cursor + 1)) {
        (Some('\r'), Some('\n')) => Some(cursor + 2),
        (Some('\n'), _) => Some(cursor + 1),
        _ => None,
    }
}

fn consume_single_quoted(
    chars: &[char],
    start: usize,
    out: &mut String,
    code: &str,
    tool_label: &str,
) -> Result<usize, BilingualError> {
    let mut i = start;
    while i < chars.len() {
        if chars[i] == '\'' {
            return Ok(i + 1);
        }
        out.push(chars[i]);
        i += 1;
    }
    Err(shell_syntax_error(
        code,
        format!("{tool_label} 命令中存在未闭合的单引号"),
        format!("Unclosed single quote in {tool_label} command"),
    ))
}

fn consume_double_quoted(
    chars: &[char],
    start: usize,
    out: &mut String,
    code: &str,
    tool_label: &str,
) -> Result<usize, BilingualError> {
    let mut i = start;
    while i < chars.len() {
        if let Some(next_idx) = skip_line_continuation(chars, i) {
            i = next_idx;
            continue;
        }
        let ch = chars[i];
        if ch == '"' {
            return Ok(i + 1);
        }
        if ch == '\\' {
            let Some(&next) = chars.get(i + 1) else {
                return Err(shell_syntax_error(
                    code,
                    format!("{tool_label} 双引号内存在未闭合的反斜杠"),
                    format!("Unclosed escape inside double quotes in {tool_label} command"),
                ));
            };
            if matches!(next, '"' | '\\' | '$' | '`') {
                out.push(next);
            } else {
                out.push('\\');
                out.push(next);
            }
            i += 2;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    Err(shell_syntax_error(
        code,
        format!("{tool_label} 命令中存在未闭合的双引号"),
        format!("Unclosed double quote in {tool_label} command"),
    ))
}

fn consume_ansi_c_quoted(
    chars: &[char],
    start: usize,
    out: &mut String,
    code: &str,
    tool_label: &str,
) -> Result<usize, BilingualError> {
    let mut i = start;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            return Ok(i + 1);
        }
        if ch != '\\' {
            out.push(ch);
            i += 1;
            continue;
        }

        let Some(&esc) = chars.get(i + 1) else {
            return Err(shell_syntax_error(
                code,
                format!("{tool_label} $'...' 字符串中存在未闭合的转义"),
                format!("Unclosed escape inside $'...' ANSI-C string in {tool_label} command"),
            ));
        };
        match esc {
            'n' => {
                out.push('\n');
                i += 2;
            }
            'r' => {
                out.push('\r');
                i += 2;
            }
            't' => {
                out.push('\t');
                i += 2;
            }
            'a' => {
                out.push('\x07');
                i += 2;
            }
            'b' => {
                out.push('\x08');
                i += 2;
            }
            'e' | 'E' => {
                out.push('\x1b');
                i += 2;
            }
            'f' => {
                out.push('\x0c');
                i += 2;
            }
            'v' => {
                out.push('\x0b');
                i += 2;
            }
            '\\' => {
                out.push('\\');
                i += 2;
            }
            '\'' => {
                out.push('\'');
                i += 2;
            }
            '"' => {
                out.push('"');
                i += 2;
            }
            '?' => {
                out.push('?');
                i += 2;
            }
            'x' => {
                let (decoded, consumed) = parse_hex_escape(chars, i + 2, 2, code)?;
                let ch = char::from_u32(decoded).ok_or_else(|| {
                    shell_syntax_error(
                        code,
                        "$'...' 中的 \\x 转义码点无效",
                        "Invalid \\x hex escape in $'...' string",
                    )
                })?;
                out.push(ch);
                i += 2 + consumed;
            }
            'u' => {
                let (decoded, consumed) = parse_hex_escape(chars, i + 2, 4, code)?;
                let ch = char::from_u32(decoded).ok_or_else(|| {
                    shell_syntax_error(
                        code,
                        "$'...' 中的 \\u Unicode 转义无效",
                        "Invalid \\u Unicode escape in $'...' string",
                    )
                })?;
                out.push(ch);
                i += 2 + consumed;
            }
            'U' => {
                let (decoded, consumed) = parse_hex_escape(chars, i + 2, 8, code)?;
                let ch = char::from_u32(decoded).ok_or_else(|| {
                    shell_syntax_error(
                        code,
                        "$'...' 中的 \\U Unicode 转义无效",
                        "Invalid \\U Unicode escape in $'...' string",
                    )
                })?;
                out.push(ch);
                i += 2 + consumed;
            }
            '0'..='7' => {
                let mut val = 0u32;
                let mut consumed = 0usize;
                while consumed < 3 {
                    let Some(&digit) = chars.get(i + 1 + consumed) else {
                        break;
                    };
                    if !('0'..='7').contains(&digit) {
                        break;
                    }
                    val = val * 8 + u32::from(digit as u8 - b'0');
                    consumed += 1;
                }
                if let Some(c) = char::from_u32(val & 0xff) {
                    out.push(c);
                }
                i += 1 + consumed;
            }
            other => {
                out.push(other);
                i += 2;
            }
        }
    }
    Err(shell_syntax_error(
        code,
        format!("{tool_label} 命令中存在未闭合的 $'...' 字符串"),
        format!("Unclosed $'...' ANSI-C quoted string in {tool_label} command"),
    ))
}

fn parse_hex_escape(
    chars: &[char],
    start: usize,
    max_digits: usize,
    code: &str,
) -> Result<(u32, usize), BilingualError> {
    let mut hex_str = String::new();
    let mut consumed = 0usize;
    while consumed < max_digits {
        let Some(&c) = chars.get(start + consumed) else {
            break;
        };
        if !c.is_ascii_hexdigit() {
            break;
        }
        hex_str.push(c);
        consumed += 1;
    }
    if hex_str.is_empty() {
        return Err(shell_syntax_error(
            code,
            "$'...' 中缺少十六进制转义数字",
            "Missing hex digits in $'...' escape sequence",
        ));
    }
    let code_point = u32::from_str_radix(&hex_str, 16).map_err(|_| {
        shell_syntax_error(
            code,
            "$'...' 中的十六进制转义无效",
            "Invalid hex escape sequence in $'...' string",
        )
    })?;
    Ok((code_point, consumed))
}

fn parse_curl_tokens(tokens: &[String], state: &mut CurlParseState) -> Result<(), BilingualError> {
    let mut idx = 0usize;
    while idx < tokens.len() {
        let token = &tokens[idx];

        if let Some((flag, value)) = split_long_equals_flag(token) {
            apply_value_flag(flag, value, state);
            idx += 1;
            continue;
        }

        if let Some((short_flag, attached)) = split_attached_short_value_flag(token) {
            apply_value_flag(short_flag, attached, state);
            idx += 1;
            continue;
        }

        match token.as_str() {
            "-X" | "--request" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--request", val, state);
            }
            "-H" | "--header" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--header", val, state);
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--data", val, state);
            }
            "--data-urlencode" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--data-urlencode", val, state);
            }
            "--json" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--json", val, state);
            }
            "--url" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--url", val, state);
            }
            "-A" | "--user-agent" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--user-agent", val, state);
            }
            "-b" | "--cookie" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--cookie", val, state);
            }
            "-u" | "--user" => {
                let val = take_next_arg(tokens, &mut idx, token)?;
                apply_value_flag("--user", val, state);
            }
            "-G" | "--get" => {
                state.force_get = true;
            }
            "-k" | "--insecure" | "-L" | "--location" | "-s" | "--silent" | "-i"
            | "--include" | "-v" | "--verbose" | "--compressed" | "-S" | "--show-error"
            | "-f" | "--fail" | "-N" | "--no-buffer" | "--raw" | "-4" | "--ipv4" | "-6"
            | "--ipv6" | "--http1.1" | "--http2" | "--http3" => {}
            "-F" | "--form" | "--form-string" | "-o" | "--output" | "-m" | "--max-time"
            | "--connect-timeout" | "--retry" | "-w" | "--write-out" | "-e" | "--referer"
            | "-x" | "--proxy" | "--resolve" | "--cacert" | "--cert" | "--key" | "-E"
            | "--interface" | "--proto" => {
                let _ = take_next_arg(tokens, &mut idx, token)?;
            }
            "--" => {
                if let Some(next_url) = tokens.get(idx + 1) {
                    if state.url.is_none() {
                        state.url = Some(next_url.clone());
                    }
                    idx += 2;
                    continue;
                }
            }
            other if other.starts_with('-') && other.len() > 2 && !other.starts_with("--") => {
                if handle_bundled_short_flags(&other[1..], state) {
                    idx += 1;
                    continue;
                }
            }
            other if !other.starts_with('-') && state.url.is_none() => {
                state.url = Some(other.to_string());
            }
            _ => {}
        }

        idx += 1;
    }
    Ok(())
}

fn split_long_equals_flag(token: &str) -> Option<(&str, &str)> {
    if !token.starts_with("--") {
        return None;
    }
    token.split_once('=')
}

fn split_attached_short_value_flag(token: &str) -> Option<(&str, &str)> {
    if !token.starts_with('-')
        || token.starts_with("--")
        || token.len() <= 2
        || !token.is_char_boundary(2)
    {
        return None;
    }
    let prefix = &token[..2];
    if matches!(prefix, "-X" | "-H" | "-d" | "-u" | "-A" | "-b") {
        Some((prefix, &token[2..]))
    } else {
        None
    }
}

fn handle_bundled_short_flags(flags: &str, state: &mut CurlParseState) -> bool {
    let all_known = flags
        .chars()
        .all(|c| matches!(c, 'k' | 'L' | 's' | 'S' | 'i' | 'v' | 'G' | 'f' | 'N'));
    if !all_known {
        return false;
    }
    if flags.contains('G') {
        state.force_get = true;
    }
    true
}

fn take_next_arg<'a>(
    tokens: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, BilingualError> {
    let next = *idx + 1;
    let Some(val) = tokens.get(next) else {
        return Err(BilingualError::new(
            "protocol.curl_missing_arg",
            format!("cURL 参数 `{flag}` 缺少必需的值"),
            format!("cURL flag `{flag}` is missing its required argument"),
        ));
    };
    *idx = next;
    Ok(val.as_str())
}

fn apply_value_flag(flag: &str, value: &str, state: &mut CurlParseState) {
    match flag {
        "-X" | "--request" => {
            let method = value.trim().to_ascii_uppercase();
            if !method.is_empty() {
                state.explicit_method = Some(method);
            }
        }
        "-H" | "--header" => {
            if let Some((raw_name, raw_val)) = value.split_once(':') {
                let name = raw_name.trim();
                if name.is_empty() {
                    return;
                }
                let val = raw_val.trim();
                insert_sanitized_header(name, val, state);
            }
        }
        "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii" => {
            state.data_parts.push(value.to_string());
        }
        "--data-urlencode" => {
            state.data_parts.push(urlencode_data_arg(value));
        }
        "--json" => {
            state.has_json_flag = true;
            set_header_if_absent(&mut state.headers, "Content-Type", "application/json");
            set_header_if_absent(&mut state.headers, "Accept", "application/json");
            state.data_parts.push(value.to_string());
        }
        "--url" => {
            state.url = Some(value.to_string());
        }
        "-A" | "--user-agent" => {
            set_header_case_insensitive(&mut state.headers, "User-Agent", value);
        }
        "-b" | "--cookie" => {
            if is_placeholder_value(value) {
                set_header_case_insensitive(&mut state.headers, "Cookie", value);
            } else if !value.trim().is_empty() {
                state.redacted_secrets.push("cookie".to_string());
            }
        }
        "-u" | "--user" => {
            state.redacted_secrets.push("basic_auth".to_string());
            set_header_case_insensitive(
                &mut state.headers,
                "Authorization",
                "Basic ${vars.BASIC_AUTH}",
            );
        }
        _ => {}
    }
}

fn insert_sanitized_header(name: &str, value: &str, state: &mut CurlParseState) {
    if is_sensitive_header(name) && !value.is_empty() && !is_placeholder_value(value) {
        state.redacted_secrets.push(format!("header:{name}"));
        if name.eq_ignore_ascii_case("authorization") {
            let masked = if value.to_ascii_lowercase().starts_with("bearer ") {
                "Bearer ${vars.AUTH_TOKEN}"
            } else if value.to_ascii_lowercase().starts_with("basic ") {
                "Basic ${vars.BASIC_AUTH}"
            } else {
                "${vars.AUTHORIZATION}"
            };
            set_header_case_insensitive(&mut state.headers, "Authorization", masked);
        } else {
            remove_header_case_insensitive(&mut state.headers, name);
        }
        return;
    }

    set_header_case_insensitive(&mut state.headers, name, value);
}

fn urlencode_data_arg(raw: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    if let Some((k, v)) = raw.split_once('=') {
        serializer.append_pair(k, v);
        serializer.finish()
    } else {
        url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
    }
}

fn parse_target_url(raw_url: &str) -> Result<(Url, bool), BilingualError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.curl_missing_url",
            "cURL 命令中的 URL 不能为空",
            "Target URL in cURL command must not be empty",
        ));
    }

    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).map_err(|err| {
            BilingualError::new(
                "protocol.invalid_url",
                format!("无效的 URL `{trimmed}`：{err}"),
                format!("Invalid URL `{trimmed}`: {err}"),
            )
        })?;
        return Ok((parsed, false));
    }

    if trimmed.starts_with('/') {
        let synthetic = format!("https://example.com{trimmed}");
        let parsed = Url::parse(&synthetic).map_err(|err| {
            BilingualError::new(
                "protocol.invalid_url",
                format!("无效的相对路径 `{trimmed}`：{err}"),
                format!("Invalid relative URL path `{trimmed}`: {err}"),
            )
        })?;
        return Ok((parsed, true));
    }

    let with_scheme = format!("http://{trimmed}");
    let parsed = Url::parse(&with_scheme).map_err(|err| {
        BilingualError::new(
            "protocol.invalid_url",
            format!("无效的 URL `{trimmed}`：{err}"),
            format!("Invalid URL `{trimmed}`: {err}"),
        )
    })?;
    Ok((parsed, false))
}

pub(crate) fn extract_base_url(parsed: &Url) -> String {
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let mut base = format!("{}://{host}", parsed.scheme());
    if let Some(port) = parsed.port() {
        base.push(':');
        base.push_str(&port.to_string());
    }
    base
}

pub(crate) fn derive_directory_path(path: &str) -> String {
    let segments: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();
    if segments.len() >= 2 {
        format!("/{}", segments[0])
    } else {
        String::new()
    }
}

pub(crate) fn is_placeholder_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    let target = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .or_else(|| trimmed.strip_prefix("Basic "))
        .or_else(|| trimmed.strip_prefix("basic "))
        .map(str::trim)
        .unwrap_or(trimmed);
    (target.starts_with("${") && target.ends_with('}') && target.len() > 3)
        || (target.starts_with("{{") && target.ends_with("}}") && target.len() > 4)
}

pub(crate) fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    ) || is_secret_variable_name(name)
}

pub(crate) fn is_hop_by_hop_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(':')
        || matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "host"
        )
}

pub(crate) fn secret_neutralized_diagnostic(location: &str, label: &str) -> ImportDiagnostic {
    ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "protocol.secret_neutralized".to_string(),
        message_zh: format!(
            "已对敏感字段 `{label}` 执行脱敏清洗（不落盘明文凭据，请在系统钥匙串或 Server 密钥库中配置）"
        ),
        message_en: format!(
            "Neutralized sensitive field `{label}` (plaintext credential dropped; configure via OS keyring or Server vault)"
        ),
        location: Some(location.to_string()),
    }
}

pub(crate) fn extract_safe_match_body(body_text: Option<&str>) -> BTreeMap<String, Value> {
    let Some(raw) = body_text.map(str::trim).filter(|s| !s.is_empty()) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if !is_secret_variable_name(&k) {
            out.insert(k, v);
        }
    }
    out
}

pub(crate) fn ensure_unique_stub_name(base: &str, used_names: &mut BTreeSet<String>) -> String {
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

fn lookup_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn set_header_if_absent(headers: &mut BTreeMap<String, String>, name: &str, value: &str) {
    if lookup_header_case_insensitive(headers, name).is_none() {
        headers.insert(name.to_string(), value.to_string());
    }
}

pub(crate) fn set_header_case_insensitive(
    headers: &mut BTreeMap<String, String>,
    name: &str,
    value: &str,
) {
    remove_header_case_insensitive(headers, name);
    headers.insert(name.to_string(), value.to_string());
}

pub(crate) fn remove_header_case_insensitive(headers: &mut BTreeMap<String, String>, name: &str) {
    let existing: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for key in existing {
        headers.remove(&key);
    }
}

pub(crate) fn redact_url_userinfo_for_error(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if let Some((_, host)) = authority.rsplit_once('@') {
        format!("{scheme}://***@{host}{tail}")
    } else {
        raw.to_string()
    }
}

fn shell_syntax_error(
    code: &str,
    zh: impl Into<String>,
    en: impl Into<String>,
) -> BilingualError {
    BilingualError::new(code, zh, en)
}

fn json_scalar_as_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;
    use simmock_matcher::{MatchMode, MatchType};

    use super::*;
    use crate::exchange::{export_native_json, ImportFormat, ImportWarningSeverity};
    use crate::model::{EnvironmentScope, ExampleStub, ProtocolKind};
    use crate::validate::validate_project_secrets;

    #[test]
    fn parses_multiline_posix_quotes_ansic_and_data_flags() {
        let cmd = concat!(
            "curl -sSLk --compressed \\\n",
            "  -XPOST \\\r\n",
            "  --header='X-Note: hello\\world' \\\n",
            "  -H \"X-Quoted: say \\\"hi\\\" and \\$price and \\`ok\\`\" \\\n",
            "  -H $'X-Ansi: line1\\nline2\\t\\x41\\u0042\\'\\\\' \\\n",
            "  -d 'a=1' --data-raw 'b=2' --data-binary 'c=3' \\\n",
            "  'https://api.example.com:8443/orders/create?source=cli'"
        );

        let parsed = parse_curl(cmd).expect("should parse multiline cURL");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.base_url, "https://api.example.com:8443");
        assert_eq!(parsed.path, "/orders/create");
        assert_eq!(parsed.query.get("source").map(String::as_str), Some("cli"));
        assert_eq!(
            parsed.headers.get("X-Note").map(String::as_str),
            Some("hello\\world")
        );
        assert_eq!(
            parsed.headers.get("X-Quoted").map(String::as_str),
            Some("say \"hi\" and $price and `ok`")
        );
        assert_eq!(
            parsed.headers.get("X-Ansi").map(String::as_str),
            Some("line1\nline2\tAB'\\")
        );
        assert_eq!(parsed.body_text.as_deref(), Some("a=1&b=2&c=3"));
        assert!(parsed.redacted_secrets.is_empty());
    }

    #[test]
    fn supports_json_get_urlencode_cookie_and_user_agent_flags() {
        let json_cmd = r#"curl --json '{"orderId":101}' https://api.example.com/orders"#;
        let parsed_json = parse_curl(json_cmd).expect("should parse --json");
        assert_eq!(parsed_json.method, "POST");
        assert_eq!(
            parsed_json.content_type.as_deref(),
            Some("application/json")
        );
        assert_eq!(
            parsed_json.headers.get("Accept").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(parsed_json.body_text.as_deref(), Some(r#"{"orderId":101}"#));

        let get_cmd = concat!(
            "curl -G -A 'SimMockAgent/1.0' -b 'sid=secret_cookie' ",
            "--data-urlencode 'q=hello world' --data-urlencode 'tag=a&b' ",
            "--url api.example.com/search"
        );
        let parsed_get = parse_curl(get_cmd).expect("should parse -G with urlencoded data");
        assert_eq!(parsed_get.method, "GET");
        assert_eq!(parsed_get.base_url, "http://api.example.com");
        assert_eq!(parsed_get.path, "/search");
        assert_eq!(parsed_get.body_text, None);
        assert_eq!(
            parsed_get.query.get("q").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(parsed_get.query.get("tag").map(String::as_str), Some("a&b"));
        assert_eq!(
            parsed_get.headers.get("User-Agent").map(String::as_str),
            Some("SimMockAgent/1.0")
        );
        assert!(!parsed_get.headers.contains_key("Cookie"));
        assert!(!parsed_get.redacted_secrets.is_empty());

        let rel_cmd = "curl /health";
        let parsed_rel = parse_curl(rel_cmd).expect("should parse relative URL");
        assert_eq!(parsed_rel.method, "GET");
        assert_eq!(parsed_rel.base_url, "");
        assert_eq!(parsed_rel.path, "/health");
    }

    #[test]
    fn redacts_basic_auth_inline_credentials_and_sensitive_headers() {
        let basic_only = "curl -u alice:supersecret https://api.example.com/auth-check";
        let parsed_basic = parse_curl(basic_only).expect("should parse -u basic auth");
        assert_eq!(
            parsed_basic.headers.get("Authorization").map(String::as_str),
            Some("Basic ${vars.BASIC_AUTH}")
        );
        assert_eq!(parsed_basic.redacted_secrets, vec!["basic_auth".to_string()]);
        let serialized_basic = serde_json::to_string(&parsed_basic).expect("serialize basic");
        assert!(!serialized_basic.contains("supersecret"));
        assert!(!serialized_basic.contains("YWxpY2U6c3VwZXJzZWNyZXQ="));

        let cmd = concat!(
            "curl -u alice:supersecret ",
            "-H 'Authorization: Bearer tok_live_999' ",
            "-H 'X-Api-Key: secret_key_abc' ",
            "-H 'Proxy-Authorization: Basic dXNlcjpwYXNz' ",
            "-H 'X-Custom-Placeholder: ${vars.SAFE}' ",
            "-H 'X-Trace-Id: trace-1' ",
            "'https://bob:s3cr3t@api.example.com/orders/list'"
        );

        let parsed = parse_curl(cmd).expect("should parse and sanitize secrets");
        assert!(!parsed.url.contains("bob"));
        assert!(!parsed.url.contains("s3cr3t"));
        assert_eq!(parsed.base_url, "https://api.example.com");
        assert_eq!(
            parsed.headers.get("Authorization").map(String::as_str),
            Some("Bearer ${vars.AUTH_TOKEN}")
        );
        assert!(!parsed.headers.contains_key("X-Api-Key"));
        assert!(!parsed.headers.contains_key("Proxy-Authorization"));
        assert_eq!(
            parsed.headers.get("X-Trace-Id").map(String::as_str),
            Some("trace-1")
        );
        assert!(parsed.redacted_secrets.len() >= 4);

        let serialized_parsed = serde_json::to_string(&parsed).expect("serialize parsed");
        assert!(!serialized_parsed.contains("supersecret"));
        assert!(!serialized_parsed.contains("s3cr3t"));
        assert!(!serialized_parsed.contains("tok_live_999"));
        assert!(!serialized_parsed.contains("secret_key_abc"));
        assert!(!serialized_parsed.contains("dXNlcjpwYXNz"));
        assert!(!serialized_parsed.contains("YWxpY2U6c3VwZXJzZWNyZXQ="));

        let report = import_curl(cmd, &ImportOptions::default()).expect("import_curl should pass");
        validate_project_secrets(&report.project).expect("secret validator must pass");
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == ImportWarningSeverity::Warning && d.code == "protocol.secret_neutralized"
        }));
        let exported = export_native_json(&report.project, false).expect("export must pass");
        assert!(!exported.contains("supersecret"));
        assert!(!exported.contains("s3cr3t"));
        assert!(!exported.contains("tok_live_999"));
        assert!(!exported.contains("secret_key_abc"));
    }

    #[test]
    fn preserves_already_templated_sensitive_headers_without_warning() {
        let cmd = concat!(
            "curl -H 'Authorization: Bearer ${vars.API_TOKEN}' ",
            "-H 'X-Api-Key: {{apiKey}}' ",
            "https://api.example.com/orders"
        );
        let parsed = parse_curl(cmd).expect("should parse templated auth");
        assert_eq!(
            parsed.headers.get("Authorization").map(String::as_str),
            Some("Bearer ${vars.API_TOKEN}")
        );
        assert_eq!(
            parsed.headers.get("X-Api-Key").map(String::as_str),
            Some("{{apiKey}}")
        );
        assert!(parsed.redacted_secrets.is_empty());
    }

    #[test]
    fn rejects_empty_non_curl_unclosed_quotes_missing_args_and_jmx() {
        assert_eq!(
            parse_curl("   ").unwrap_err().code,
            "protocol.empty_input"
        );
        assert_eq!(
            parse_curl("<jmeterTestPlan version=\"1.2\"></jmeterTestPlan>")
                .unwrap_err()
                .code,
            "protocol.unsupported_format_jmx"
        );
        assert_eq!(
            parse_curl("wget https://example.com").unwrap_err().code,
            "protocol.not_curl"
        );
        assert_eq!(
            parse_curl("curl 'https://example.com").unwrap_err().code,
            "protocol.curl_syntax"
        );
        assert_eq!(
            parse_curl("curl \"https://example.com").unwrap_err().code,
            "protocol.curl_syntax"
        );
        assert_eq!(
            parse_curl("curl $'hello\\").unwrap_err().code,
            "protocol.curl_syntax"
        );
        assert_eq!(
            parse_curl("curl -H").unwrap_err().code,
            "protocol.curl_missing_arg"
        );
        assert_eq!(
            parse_curl("curl -X GET").unwrap_err().code,
            "protocol.curl_missing_url"
        );
    }

    #[test]
    fn import_curl_builds_project_and_export_api_to_curl_escapes_single_quotes() {
        let cmd = concat!(
            "curl -X POST 'https://api.example.com/orders/create?dry_run=true' ",
            "-H 'Content-Type: application/json' ",
            "-H 'X-Tenant: tenant-a' ",
            "-d '{\"customer\":\"O'\\''Reilly\"}'"
        );
        let opts = ImportOptions {
            project_name: Some("Order CLI".to_string()),
            environment_scope: EnvironmentScope::Server,
            ..ImportOptions::default()
        };
        let report = import_curl(cmd, &opts).expect("import_curl should succeed");
        assert_eq!(report.format, ImportFormat::Curl);
        assert_eq!(report.project.project.name, "Order CLI");
        assert_eq!(report.project.directories, vec!["/orders".to_string()]);
        assert_eq!(report.project.environments.len(), 1);
        assert_eq!(
            report.project.environments[0].scope,
            EnvironmentScope::Server
        );
        assert_eq!(
            report.project.environments[0].variables[0]
                .default_value
                .as_deref(),
            Some("https://api.example.com")
        );
        assert_eq!(report.project.apis.len(), 1);
        let api = &report.project.apis[0];
        assert_eq!(api.method, "POST");
        assert_eq!(api.path, "/orders/create");
        assert_eq!(api.directory_path, "/orders");
        assert_eq!(
            api.examples[0].match_query.get("dry_run"),
            Some(&json!("true"))
        );
        assert_eq!(
            api.examples[0].match_headers.get("X-Tenant"),
            Some(&json!("tenant-a"))
        );
        assert_eq!(
            api.examples[0].match_body.get("customer"),
            Some(&json!("O'Reilly"))
        );

        let manual_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: "/books".to_string(),
            method: "POST".to_string(),
            path: "/books/search".to_string(),
            match_type: MatchType::Exact,
            priority: 10,
            name: "Search Books".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ExampleStub {
                name: "default".to_string(),
                match_headers: BTreeMap::from([
                    ("X-Author".to_string(), json!("O'Reilly")),
                    ("Authorization".to_string(), json!("Bearer secret")),
                ]),
                match_query: BTreeMap::from([("q".to_string(), json!("$(whoami) 'test'"))]),
                match_body: BTreeMap::from([("title".to_string(), json!("Alice's Book"))]),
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
            }],
        };

        let exported = export_api_to_curl(&manual_api, "https://api.example.com/");
        assert!(!exported.contains("Bearer secret"));
        let reparsed = parse_curl(&exported).expect("exported curl must roundtrip cleanly");
        assert_eq!(reparsed.method, "POST");
        assert_eq!(reparsed.path, "/books/search");
        assert_eq!(
            reparsed.query.get("q").map(String::as_str),
            Some("$(whoami) 'test'")
        );
        assert_eq!(
            reparsed.headers.get("X-Author").map(String::as_str),
            Some("O'Reilly")
        );
        assert_eq!(
            reparsed.body_text.as_deref(),
            Some(r#"{"title":"Alice's Book"}"#)
        );
    }

    #[test]
    fn guards_non_ascii_short_flags_and_quotes_unusual_export_methods() {
        let cjk_flag = parse_curl("curl -中 https://example.com/ping")
            .expect("malformed CJK short flag must not panic");
        assert_eq!(cjk_flag.method, "GET");
        assert_eq!(cjk_flag.path, "/ping");

        let latin_flag = parse_curl("curl -é https://example.com/ping")
            .expect("malformed accented short flag must not panic");
        assert_eq!(latin_flag.method, "GET");
        assert_eq!(latin_flag.path, "/ping");

        let mut weird_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "POST; $(whoami) 'test'".to_string(),
            path: "/ping".to_string(),
            match_type: MatchType::Exact,
            priority: 10,
            name: "Weird Method".to_string(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: Vec::new(),
        };
        let exported = export_api_to_curl(&weird_api, "https://api.example.com");
        assert!(exported.contains("-X 'POST; $(WHOAMI) '\\''TEST'\\'''"));
        let reparsed = parse_curl(&exported).expect("quoted unusual method should roundtrip");
        assert_eq!(reparsed.method, "POST; $(WHOAMI) 'TEST'");

        weird_api.method = "   ".to_string();
        let fallback_exported = export_api_to_curl(&weird_api, "https://api.example.com");
        assert!(fallback_exported.starts_with("curl -X GET "));
    }
}
