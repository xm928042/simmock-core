//! Contract and secret-hygiene validators for SimMock envelopes.

use serde_json::Value;
use simmock_template::BilingualError;

use crate::model::{
    LoadReportEnvelope, SimMockProjectEnvelope, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};

const ALLOWED_SECRET_REF_SCHEMES: [&str; 4] = [
    "keychain://",
    "server-preset://",
    "env://",
    "vault://",
];

const FORBIDDEN_DATASOURCE_SECRET_KEYS: [&str; 8] = [
    "password",
    "passwd",
    "plaintext_password",
    "password_plain",
    "secret",
    "connection_string",
    "dsn",
    "token",
];

fn has_inline_uri_credentials(raw_ref: &str) -> bool {
    let Some((_, after_scheme)) = raw_ref.split_once("://") else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let Some((userinfo, _host)) = authority.rsplit_once('@') else {
        return false;
    };
    userinfo.contains(':')
}

/// Inspects raw project JSON before typed deserialization so unauthorized plaintext
/// credential keys on `bank.datasources[]` cannot be silently ignored by Serde.
pub fn validate_project_json_secrets(raw: &Value) -> Result<(), BilingualError> {
    let Some(datasources) = raw
        .get("bank")
        .and_then(|bank| bank.get("datasources"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    for (idx, item) in datasources.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ds_name = obj
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                obj.get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("datasources[{idx}]"));

        for key in obj.keys() {
            let normalized = key.to_ascii_lowercase();
            if FORBIDDEN_DATASOURCE_SECRET_KEYS.contains(&normalized.as_str()) {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "数据源 `{ds_name}` 包含未受保护的明文凭据字段 `{key}`，请改用 secret_ref 引用凭据"
                    ),
                    format!(
                        "Datasource `{ds_name}` contains forbidden plaintext credential field `{key}`; use secret_ref instead"
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Validates that a [`SimMockProjectEnvelope`] uses the canonical `"simmock-project"`
/// format marker and contains zero plaintext secrets in environment variables,
/// bank variables, or datasource `secret_ref` entries.
///
/// Rejects any secret variable carrying `Some(...)` plaintext values and any datasource
/// `secret_ref` that is blank, embeds inline `user:pass@` URI credentials, or lacks a
/// recognized scheme (`keychain://`, `server-preset://`, `env://`, `vault://`) with
/// [`BilingualError`] code `"protocol.secret_plaintext_forbidden"`.
pub fn validate_project_secrets(project: &SimMockProjectEnvelope) -> Result<(), BilingualError> {
    if project.format != PROJECT_FORMAT {
        return Err(BilingualError::new(
            "protocol.invalid_format",
            format!(
                "项目契约 format 非法：期望 `{PROJECT_FORMAT}`，实际为 `{}`",
                project.format
            ),
            format!(
                "Invalid project contract format: expected `{PROJECT_FORMAT}`, got `{}`",
                project.format
            ),
        ));
    }

    for env in &project.environments {
        for var in &env.variables {
            if var.is_secret && var.default_value.is_some() {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "环境变量 `{}.{}` 标记为密钥，禁止包含明文 default_value",
                        env.slug, var.key
                    ),
                    format!(
                        "Environment variable `{}.{}` is marked as secret and must not carry a plaintext default_value",
                        env.slug, var.key
                    ),
                ));
            }
        }
    }

    for var in &project.bank.variables {
        if var.is_secret && var.value.is_some() {
            return Err(BilingualError::new(
                "protocol.secret_plaintext_forbidden",
                format!(
                    "数据银行变量 `{}` 标记为密钥，禁止包含明文 value",
                    var.key
                ),
                format!(
                    "Bank variable `{}` is marked as secret and must not carry a plaintext value",
                    var.key
                ),
            ));
        }
    }

    for ds in &project.bank.datasources {
        if let Some(raw_ref) = &ds.secret_ref {
            if raw_ref.trim().is_empty() {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("数据源 `{}` 的 secret_ref 不能为空白字符串", ds.key),
                    format!(
                        "Datasource `{}` secret_ref must not be empty or whitespace-only",
                        ds.key
                    ),
                ));
            }
            if has_inline_uri_credentials(raw_ref) {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "数据源 `{}` 的 secret_ref 禁止内联明文凭据 URI",
                        ds.key
                    ),
                    format!(
                        "Datasource `{}` secret_ref must not contain inline URI credentials (user:pass@)",
                        ds.key
                    ),
                ));
            }
            let matched_scheme = ALLOWED_SECRET_REF_SCHEMES
                .iter()
                .find(|scheme| raw_ref.starts_with(**scheme));
            match matched_scheme {
                Some(scheme) if !raw_ref[scheme.len()..].trim().is_empty() => {}
                _ => {
                    return Err(BilingualError::new(
                        "protocol.secret_plaintext_forbidden",
                        format!(
                            "数据源 `{}` 的 secret_ref 必须以受支持的密钥引用协议前缀开头（keychain://、server-preset://、env://、vault://），禁止直接填写明文",
                            ds.key
                        ),
                        format!(
                            "Datasource `{}` secret_ref must start with a recognized scheme (keychain://, server-preset://, env://, vault://); unreferenced plaintext values are forbidden",
                            ds.key
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Validates that a [`LoadReportEnvelope`] carries the canonical `"simmock-load-report"`
/// format marker.
pub fn validate_load_report(report: &LoadReportEnvelope) -> Result<(), BilingualError> {
    if report.format != LOAD_REPORT_FORMAT {
        return Err(BilingualError::new(
            "protocol.invalid_format",
            format!(
                "压测报告 format 非法：期望 `{LOAD_REPORT_FORMAT}`，实际为 `{}`",
                report.format
            ),
            format!(
                "Invalid load report format: expected `{LOAD_REPORT_FORMAT}`, got `{}`",
                report.format
            ),
        ));
    }

    Ok(())
}
