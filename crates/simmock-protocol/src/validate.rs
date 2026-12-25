//! Contract and secret-hygiene validators for SimMock envelopes.

use std::collections::BTreeSet;

use serde_json::Value;
use simmock_template::BilingualError;

use crate::model::{
    BankSpec, EnvironmentSpec, LoadReportEnvelope, PersonalSpaceEnvelope, ScenarioStepSpec,
    SimMockProjectEnvelope, BANK_SET_RESERVED_SLUGS, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};

/// Canonical contract validation error type for `simmock-protocol`.
pub type ProtocolError = BilingualError;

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

fn is_template_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn validate_steps_target_sets(steps: &[ScenarioStepSpec]) -> Result<(), ProtocolError> {
    for step in steps {
        if let Some(slug) = step.target_set_slug.as_deref() {
            validate_bank_set_slug(slug)?;
        }
        for rule in &step.extract {
            if let Some(slug) = rule.target_set_slug.as_deref() {
                validate_bank_set_slug(slug)?;
            }
        }
    }
    Ok(())
}

/// Validates that a variable set slug matches `^[a-z_][a-z0-9_]*$` and is not a
/// reserved top-level template namespace.
///
/// `"global"` is permitted here for built-in set validation; callers remain responsible
/// for preventing duplicate `"global"` sets or deleting `is_builtin = true` sets.
pub fn validate_bank_set_slug(slug: &str) -> Result<(), ProtocolError> {
    let bytes = slug.as_bytes();
    let valid_format = !bytes.is_empty()
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');

    if !valid_format {
        return Err(ProtocolError::new(
            "protocol.invalid_bank_set_slug",
            format!("变量集 slug `{slug}` 非法，仅允许匹配 ^[a-z_][a-z0-9_]*$"),
            format!("Invalid bank variable set slug `{slug}`; must match ^[a-z_][a-z0-9_]*$"),
        ));
    }

    if BANK_SET_RESERVED_SLUGS.contains(&slug) {
        return Err(ProtocolError::new(
            "protocol.invalid_bank_set_slug",
            format!("变量集 slug `{slug}` 属于保留命名空间，禁止使用"),
            format!("Bank variable set slug `{slug}` is a reserved namespace and cannot be used"),
        ));
    }

    Ok(())
}

fn validate_environment_secrets(environments: &[EnvironmentSpec]) -> Result<(), ProtocolError> {
    for env in environments {
        for var in &env.variables {
            if var.is_secret && var.default_value.is_some() {
                return Err(ProtocolError::new(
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
    Ok(())
}

fn validate_bank_secrets(bank: &BankSpec) -> Result<(), ProtocolError> {
    let mut seen_slugs = BTreeSet::new();
    for set in &bank.sets {
        validate_bank_set_slug(&set.slug)?;
        if (set.slug == "global") != set.is_builtin {
            return Err(ProtocolError::new(
                "protocol.invalid_bank_set_builtin",
                format!(
                    "变量集 `{}` 的 is_builtin（{}）与内置名称 `global` 不一致",
                    set.slug, set.is_builtin
                ),
                format!(
                    "Bank variable set `{}` has is_builtin={} which violates the builtin `global` invariant",
                    set.slug, set.is_builtin
                ),
            ));
        }
        if !seen_slugs.insert(set.slug.as_str()) {
            return Err(ProtocolError::new(
                "protocol.duplicate_bank_set_slug",
                format!("检测到重复的变量集 slug：`{}`", set.slug),
                format!("Duplicate bank variable set slug detected: `{}`", set.slug),
            ));
        }
        for var in &set.variables {
            if var.is_secret && var.value.is_some() {
                return Err(ProtocolError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "数据银行变量 `{}.{}` 标记为密钥，禁止包含明文 value",
                        set.slug, var.key
                    ),
                    format!(
                        "Bank variable `{}.{}` is marked as secret and must not carry a plaintext value",
                        set.slug, var.key
                    ),
                ));
            }
        }
        for op in &set.operations {
            for rule in &op.capture_rules {
                if let Some(slug) = rule.target_set_slug.as_deref() {
                    validate_bank_set_slug(slug)?;
                }
            }
        }
    }

    for ds in &bank.datasources {
        if let Some(raw_ref) = &ds.secret_ref {
            if raw_ref.trim().is_empty() {
                return Err(ProtocolError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!("数据源 `{}` 的 secret_ref 不能为空白字符串", ds.key),
                    format!(
                        "Datasource `{}` secret_ref must not be empty or whitespace-only",
                        ds.key
                    ),
                ));
            }
            if has_inline_uri_credentials(raw_ref) {
                return Err(ProtocolError::new(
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
                    return Err(ProtocolError::new(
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

fn validate_auth_credential_ref(
    request_id: &str,
    field: &str,
    value: Option<&str>,
) -> Result<(), ProtocolError> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Some(expr) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let parts: Vec<&str> = expr.split('.').collect();
        match parts.as_slice() {
            ["env", key] if is_template_ident(key) => return Ok(()),
            ["vars", key] if is_template_ident(key) => return Ok(()),
            ["vars", set_slug, key] if is_template_ident(key) => {
                validate_bank_set_slug(set_slug)?;
                return Ok(());
            }
            _ => {}
        }
    }
    Err(ProtocolError::new(
        "protocol.secret_plaintext_forbidden",
        format!(
            "个人请求 `{request_id}` 的鉴权字段 `{field}` 禁止保存明文凭据，请改用 ${{env.*}} 或 ${{vars.*}} 引用"
        ),
        format!(
            "Personal request `{request_id}` auth field `{field}` must not contain plaintext credentials; use ${{env.*}} or ${{vars.*}} references"
        ),
    ))
}

/// Validates that a [`SimMockProjectEnvelope`] uses the canonical `"simmock-project"`
/// format marker, valid unique bank variable set slugs, and zero plaintext secrets in
/// environment variables, bank variables, or datasource `secret_ref` entries.
pub fn validate_project_secrets(project: &SimMockProjectEnvelope) -> Result<(), ProtocolError> {
    if project.format != PROJECT_FORMAT {
        return Err(ProtocolError::new(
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

    validate_environment_secrets(&project.environments)?;
    validate_bank_secrets(&project.bank)?;
    for api in &project.apis {
        validate_steps_target_sets(&api.pre_steps)?;
        validate_steps_target_sets(&api.post_steps)?;
        for ex in &api.examples {
            validate_steps_target_sets(&ex.pre_steps)?;
        }
    }
    for scenario in &project.scenarios {
        validate_steps_target_sets(&scenario.setup_steps)?;
        validate_steps_target_sets(&scenario.main_steps)?;
        validate_steps_target_sets(&scenario.teardown_steps)?;
    }
    Ok(())
}

/// Validates that a [`PersonalSpaceEnvelope`] contains zero plaintext secrets in
/// saved request authentication credentials, environment variables, bank variables,
/// or datasource `secret_ref` entries, and that all bank variable set slugs are valid.
pub fn validate_personal_space_secrets(space: &PersonalSpaceEnvelope) -> Result<(), ProtocolError> {
    for req in &space.requests {
        validate_auth_credential_ref(&req.id, "auth.token", req.auth.token.as_deref())?;
        validate_auth_credential_ref(&req.id, "auth.password", req.auth.password.as_deref())?;
        validate_auth_credential_ref(
            &req.id,
            "auth.api_key_value",
            req.auth.api_key_value.as_deref(),
        )?;
        validate_steps_target_sets(&req.pre_steps)?;
        validate_steps_target_sets(&req.post_steps)?;
    }

    validate_environment_secrets(&space.environments)?;
    validate_bank_secrets(&space.bank)?;
    Ok(())
}

/// Strips device-local fields from a [`PersonalSpaceEnvelope`] before syncing across devices.
pub fn sanitize_personal_space_for_sync(space: &mut PersonalSpaceEnvelope) {
    for req in &mut space.requests {
        req.binary_file_path = None;
    }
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
