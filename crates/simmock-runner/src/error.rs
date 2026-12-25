//! Bilingual error constructors and secret redaction helpers for `simmock-runner`.

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

pub use simmock_template::BilingualError;

/// Sanitizes an arbitrary string so it is guaranteed pure printable ASCII for English error text.
#[must_use]
pub fn sanitize_ascii(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else if matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                '?'
            }
        })
        .collect()
}

/// Redacts any occurrence of a non-empty `secret` (including URL percent-encoded variants) from `text`.
#[must_use]
pub fn scrub_secret(text: &str, secret: Option<&str>) -> String {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else {
        return text.to_owned();
    };

    let mut candidates = Vec::with_capacity(5);
    candidates.push(secret.to_owned());

    let non_alnum = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
    candidates.push(lowercase_percent_hex(&non_alnum));
    candidates.push(non_alnum);

    if let Ok(mut parsed) = url::Url::parse("http://user@localhost") {
        if parsed.set_password(Some(secret)).is_ok() {
            if let Some(url_encoded) = parsed.password() {
                candidates.push(lowercase_percent_hex(url_encoded));
                candidates.push(url_encoded.to_owned());
            }
        }
    }

    // Replace longer encodings before shorter substrings (e.g. `a%25` before `a%`).
    candidates.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    candidates.dedup();

    let mut scrubbed = text.to_owned();
    for candidate in candidates {
        if !candidate.is_empty() && scrubbed.contains(&candidate) {
            scrubbed = scrubbed.replace(&candidate, "[REDACTED]");
        }
    }
    scrubbed
}

fn lowercase_percent_hex(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(encoded.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && bytes[idx + 1].is_ascii_hexdigit()
            && bytes[idx + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push((bytes[idx + 1] as char).to_ascii_lowercase());
            out.push((bytes[idx + 2] as char).to_ascii_lowercase());
            idx += 3;
        } else if let Some(ch) = encoded[idx..].chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Creates a `"runner.invalid_url"` error.
#[must_use]
pub fn invalid_url(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.invalid_url",
        format!("无效的目标 URL：{}", detail_zh.as_ref()),
        format!("Invalid target URL: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.connect_failed"` error.
#[must_use]
pub fn connect_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.connect_failed",
        format!("网络连接失败：{}", detail_zh.as_ref()),
        format!("Network connection failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.timeout"` error.
#[must_use]
pub fn timeout(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.timeout",
        format!("请求或操作超时：{}", detail_zh.as_ref()),
        format!("Request or operation timed out: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.protocol_error"` error.
#[must_use]
pub fn protocol_error(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.protocol_error",
        format!("协议处理错误：{}", detail_zh.as_ref()),
        format!("Protocol error: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.proto_compile_failed"` error.
#[must_use]
pub fn proto_compile_failed(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.proto_compile_failed",
        format!("Proto 定义编译失败：{}", detail_zh.as_ref()),
        format!("Proto schema compilation failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.grpc_encode_failed"` error.
#[must_use]
pub fn grpc_encode_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.grpc_encode_failed",
        format!("gRPC 消息编码失败：{}", detail_zh.as_ref()),
        format!("gRPC message encoding failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.grpc_decode_failed"` error.
#[must_use]
pub fn grpc_decode_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.grpc_decode_failed",
        format!("gRPC 消息解码失败：{}", detail_zh.as_ref()),
        format!("gRPC message decoding failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.mock_bind_failed"` error.
#[must_use]
pub fn mock_bind_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.mock_bind_failed",
        format!("Mock 服务端口绑定失败：{}", detail_zh.as_ref()),
        format!("Mock server bind failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.body_too_large"` error when a response exceeds `limit_bytes`.
#[must_use]
pub fn body_too_large(limit_bytes: usize, observed_bytes: usize) -> BilingualError {
    BilingualError::new(
        "runner.body_too_large",
        format!("响应体大小（{observed_bytes} 字节）超出上限（{limit_bytes} 字节）"),
        format!("Response body size ({observed_bytes} bytes) exceeds limit ({limit_bytes} bytes)"),
    )
}

/// Creates a `"runner.invalid_http_config"` error when an `http_call` bank operation is misconfigured.
#[must_use]
pub fn invalid_http_config(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.invalid_http_config",
        format!("HTTP 操作配置无效：{}", detail_zh.as_ref()),
        format!(
            "Invalid HTTP operation config: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.invalid_regex"` error when a capture rule regex fails to compile.
#[must_use]
pub fn invalid_regex(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.invalid_regex",
        format!("捕获规则正则表达式无效：{}", detail_zh.as_ref()),
        format!(
            "Invalid capture rule regex: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.write_not_allowed"` error when a write operation is attempted in read-only mode.
#[must_use]
pub fn write_not_allowed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.write_not_allowed",
        format!("只读模式下禁止写操作：{}", detail_zh.as_ref()),
        format!(
            "Write operation is not allowed in read-only mode: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.sql_multi_statement_forbidden"` error when multiple SQL statements are detected.
#[must_use]
pub fn sql_multi_statement_forbidden(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.sql_multi_statement_forbidden",
        format!("禁止执行多条 SQL 语句：{}", detail_zh.as_ref()),
        format!(
            "Multi-statement SQL is forbidden: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.sql_compile_failed"` error when SQL lexical analysis or template compilation fails.
#[must_use]
pub fn sql_compile_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.sql_compile_failed",
        format!("SQL 编译或词法解析失败：{}", detail_zh.as_ref()),
        format!(
            "SQL compilation or lexical analysis failed: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.invalid_redis_command"` error when a Redis command name is empty or malformed.
#[must_use]
pub fn invalid_redis_command(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.invalid_redis_command",
        format!("无效的 Redis 命令：{}", detail_zh.as_ref()),
        format!(
            "Invalid Redis command: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.invalid_datasource"` error when a data source configuration is invalid.
#[must_use]
pub fn invalid_datasource(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.invalid_datasource",
        format!("无效的数据源配置：{}", detail_zh.as_ref()),
        format!(
            "Invalid datasource configuration: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.datasource_disabled"` error when a referenced data source is disabled.
#[must_use]
pub fn datasource_disabled(key: impl AsRef<str>) -> BilingualError {
    let raw = key.as_ref();
    BilingualError::new(
        "runner.datasource_disabled",
        format!("数据源 `{raw}` 已被禁用"),
        format!("Datasource `{}` is disabled", sanitize_ascii(raw)),
    )
}

/// Creates a `"runner.datasource_server_managed"` error when a server-managed placeholder is invoked locally.
#[must_use]
pub fn datasource_server_managed(key: impl AsRef<str>) -> BilingualError {
    let raw = key.as_ref();
    BilingualError::new(
        "runner.datasource_server_managed",
        format!("数据源 `{raw}` 为服务端托管占位配置，无法直接本地连接"),
        format!(
            "Datasource `{}` is a server-managed placeholder and cannot be connected locally",
            sanitize_ascii(raw)
        ),
    )
}

/// Creates a `"runner.datasource_type_mismatch"` error when an operation does not match the data source type.
#[must_use]
pub fn datasource_type_mismatch(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.datasource_type_mismatch",
        format!("数据源类型与操作不匹配：{}", detail_zh.as_ref()),
        format!(
            "Datasource type mismatch: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.db_connect_failed"` error when opening a SQL database connection fails.
#[must_use]
pub fn db_connect_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.db_connect_failed",
        format!("数据库连接失败：{}", detail_zh.as_ref()),
        format!(
            "Database connection failed: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.db_query_failed"` error when executing a SQL statement fails.
#[must_use]
pub fn db_query_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.db_query_failed",
        format!("数据库查询执行失败：{}", detail_zh.as_ref()),
        format!(
            "Database query execution failed: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.redis_failed"` error when connecting to or executing a command on Redis fails.
#[must_use]
pub fn redis_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.redis_failed",
        format!("Redis 操作失败：{}", detail_zh.as_ref()),
        format!(
            "Redis operation failed: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.dataset_error"` error when loading, parsing, or partitioning a dataset fails.
#[must_use]
pub fn dataset_error(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.dataset_error",
        format!("数据集处理失败：{}", detail_zh.as_ref()),
        format!("Dataset error: {}", sanitize_ascii(detail_en.as_ref())),
    )
}

/// Creates a `"runner.scenario_failed"` error when scenario configuration or step execution fails.
#[must_use]
pub fn scenario_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.scenario_failed",
        format!("场景执行失败：{}", detail_zh.as_ref()),
        format!(
            "Scenario execution failed: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.assertion_failed"` error when assertion configuration or evaluation fails.
#[must_use]
pub fn assertion_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.assertion_failed",
        format!("断言校验失败：{}", detail_zh.as_ref()),
        format!("Assertion failed: {}", sanitize_ascii(detail_en.as_ref())),
    )
}

/// Creates a `"runner.load_config_invalid"` error when a load-test plan or profile is invalid.
#[must_use]
pub fn load_config_invalid(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.load_config_invalid",
        format!("压测配置无效：{}", detail_zh.as_ref()),
        format!(
            "Invalid load test configuration: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

/// Creates a `"runner.load_aborted"` error when an active load run is aborted.
#[must_use]
pub fn load_aborted(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.load_aborted",
        format!("压测已中止：{}", detail_zh.as_ref()),
        format!("Load test aborted: {}", sanitize_ascii(detail_en.as_ref())),
    )
}

/// Creates a `"runner.histogram_error"` error when recording, encoding, or merging latency histograms fails.
#[must_use]
pub fn histogram_error(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.histogram_error",
        format!("延迟直方图处理失败：{}", detail_zh.as_ref()),
        format!(
            "Latency histogram error: {}",
            sanitize_ascii(detail_en.as_ref())
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bilingual_error_constructors_produce_expected_codes_and_pure_messages() {
        let cases = [
            (invalid_url("缺少主机名", "missing host"), "runner.invalid_url"),
            (
                connect_failed("连接被拒绝", "connection refused"),
                "runner.connect_failed",
            ),
            (
                timeout("已超过 30000 ms", "30000 ms elapsed"),
                "runner.timeout",
            ),
            (
                protocol_error("响应格式错误", "malformed response"),
                "runner.protocol_error",
            ),
            (
                proto_compile_failed("service.proto 存在语法错误", "syntax error in service.proto"),
                "runner.proto_compile_failed",
            ),
            (
                grpc_encode_failed("存在未知字段", "unknown field"),
                "runner.grpc_encode_failed",
            ),
            (
                grpc_decode_failed("不支持压缩帧", "compressed frame unsupported"),
                "runner.grpc_decode_failed",
            ),
            (
                mock_bind_failed("端口已被占用", "address already in use"),
                "runner.mock_bind_failed",
            ),
            (body_too_large(1024, 2048), "runner.body_too_large"),
            (
                write_not_allowed("检测到写关键字 DELETE", "detected write keyword DELETE"),
                "runner.write_not_allowed",
            ),
            (
                sql_multi_statement_forbidden("分号后存在多余语句", "trailing statement after semicolon"),
                "runner.sql_multi_statement_forbidden",
            ),
            (
                sql_compile_failed("未闭合的字符串字面量", "unclosed string literal"),
                "runner.sql_compile_failed",
            ),
            (
                invalid_redis_command("命令名为空", "command name is empty"),
                "runner.invalid_redis_command",
            ),
            (
                invalid_datasource("路径越界", "path escapes sqlite_root"),
                "runner.invalid_datasource",
            ),
            (datasource_disabled("生产库-mysql"), "runner.datasource_disabled"),
            (
                datasource_server_managed("预发库-pg"),
                "runner.datasource_server_managed",
            ),
            (
                datasource_type_mismatch("Redis 不支持 SQL 查询", "Redis does not support SQL query"),
                "runner.datasource_type_mismatch",
            ),
            (
                db_connect_failed("认证失败", "authentication failed for user 生产"),
                "runner.db_connect_failed",
            ),
            (
                db_query_failed("语法错误", "syntax error near 订单"),
                "runner.db_query_failed",
            ),
            (
                redis_failed("连接超时", "connection timed out"),
                "runner.redis_failed",
            ),
            (
                dataset_error("CSV 文件为空", "CSV file is empty: 数据"),
                "runner.dataset_error",
            ),
            (
                scenario_failed("步骤提取源未知", "unknown extract source 类型"),
                "runner.scenario_failed",
            ),
            (
                assertion_failed("不支持的断言目标", "unsupported assertion target 目标"),
                "runner.assertion_failed",
            ),
            (
                load_config_invalid("并发数不能为 0", "max_vus must be positive 数量"),
                "runner.load_config_invalid",
            ),
            (
                load_aborted("触发 SLA 熔断阈值", "SLA threshold breached 阈值"),
                "runner.load_aborted",
            ),
            (
                histogram_error("直方图快照损坏", "corrupted histogram snapshot 快照"),
                "runner.histogram_error",
            ),
        ];

        for (err, expected_code) in cases {
            assert_eq!(err.code, expected_code);
            assert!(!err.zh.trim().is_empty(), "empty zh for {expected_code}");
            assert!(!err.en.trim().is_empty(), "empty en for {expected_code}");
            assert!(
                err.en.is_ascii(),
                "expected pure ASCII English message for {expected_code}, got `{}`",
                err.en
            );
            assert!(
                !err.zh.is_ascii(),
                "expected Chinese characters in zh message for {expected_code}, got `{}`",
                err.zh
            );
        }
    }

    #[test]
    fn sanitize_ascii_replaces_non_ascii_and_control_chars() {
        assert_eq!(sanitize_ascii("prod_db-01"), "prod_db-01");
        assert_eq!(sanitize_ascii("line1\nline2\r\tend"), "line1 line2  end");
        assert_eq!(sanitize_ascii("数据源\0key"), "????key");
        assert!(sanitize_ascii("中文-用户\x07").is_ascii());
    }

    #[test]
    fn scrub_secret_redacts_plain_and_percent_encoded_forms() {
        assert_eq!(scrub_secret("no secret here", None), "no secret here");
        assert_eq!(scrub_secret("no secret here", Some("")), "no secret here");

        let raw_secret = "p@ss:w/rd#1?a=b%20!-_";
        let non_alnum = utf8_percent_encode(raw_secret, NON_ALPHANUMERIC).to_string();
        let mut parsed = url::Url::parse("http://user@localhost").expect("valid base url");
        parsed.set_password(Some(raw_secret)).expect("valid password");
        let url_encoded = parsed.password().expect("password set").to_owned();
        let lower_encoded = lowercase_percent_hex(&url_encoded);

        let msg = format!(
            "plain={raw_secret} url={url_encoded} non_alnum={non_alnum} lower={lower_encoded}"
        );
        let scrubbed = scrub_secret(&msg, Some(raw_secret));
        assert!(!scrubbed.contains(raw_secret));
        assert!(!scrubbed.contains(&non_alnum));
        assert!(!scrubbed.contains(&url_encoded));
        assert!(!scrubbed.contains(&lower_encoded));
        assert_eq!(
            scrubbed,
            "plain=[REDACTED] url=[REDACTED] non_alnum=[REDACTED] lower=[REDACTED]"
        );

        // Longer encoded variant (`a%25`) must be scrubbed before prefix (`a%`).
        assert_eq!(
            scrub_secret("url=a%25 raw=a%", Some("a%")),
            "url=[REDACTED] raw=[REDACTED]"
        );
    }
}
