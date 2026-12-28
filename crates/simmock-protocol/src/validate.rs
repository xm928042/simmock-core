//! Contract and secret-hygiene validators for SimMock envelopes.

use std::collections::BTreeSet;

use serde_json::Value;
use simmock_template::BilingualError;

use crate::model::{
    bank_var_symbol, BankSpec, EnvironmentSpec, LoadReportEnvelope, PersonalSpaceEnvelope,
    ScenarioStepSpec, SimMockProjectEnvelope, BANK_SET_RESERVED_SLUGS, LOAD_REPORT_FORMAT,
    PROJECT_FORMAT,
};

/// Canonical contract validation error type for `simmock-protocol`.
pub type ProtocolError = BilingualError;

/// Unified error code when plaintext credentials appear in persisted or synced payloads.
pub const ERR_SECRET_PLAINTEXT_FORBIDDEN: &str = "protocol.secret_plaintext_forbidden";
/// Unified error code for invalid bank variable set slugs.
pub const ERR_INVALID_BANK_SET_SLUG: &str = "protocol.invalid_bank_set_slug";
/// Unified error code for invalid bank variable template symbols.
pub const ERR_INVALID_BANK_VAR_SYMBOL: &str = "protocol.invalid_bank_var_symbol";
/// Unified error code for duplicate bank variable keys or symbols within the same set.
pub const ERR_DUPLICATE_BANK_VAR: &str = "protocol.duplicate_bank_var";
/// Unified error code for duplicate bank operation keys within the same set.
pub const ERR_DUPLICATE_BANK_OP: &str = "protocol.duplicate_bank_op";
/// Unified error code for invalid or reserved project codes.
pub const ERR_INVALID_PROJECT_CODE: &str = "protocol.invalid_project_code";
/// Unified error code when attempting to delete or mutate an immutable built-in set.
pub const ERR_BUILTIN_SET_IMMUTABLE: &str = "bank.builtin_set_immutable";
/// Unified error code for invalid server-side scenario/request step specifications.
pub const ERR_INVALID_STEP_SPEC: &str = "server.invalid_step_spec";
/// Unified error code when desktop sync targets a mismatched remote server identity.
pub const ERR_REMOTE_SERVER_MISMATCH: &str = "desktop.remote_server_mismatch";
/// Unified error code when incremental sync omits required base revision/hashes.
pub const ERR_SYNC_BASE_REQUIRED: &str = "server.sync_base_required";
/// Unified error code when sync deletes exceed confirmation threshold without confirmation.
pub const ERR_SYNC_CONFIRM_DELETES_REQUIRED: &str = "server.sync_confirm_deletes_required";
/// Unified error code when force-replacing personal space without explicit confirmation.
pub const ERR_SYNC_CONFIRM_REPLACE_REQUIRED: &str = "server.sync_confirm_replace_required";
/// Unified error code for three-way sync conflicts requiring explicit resolution.
pub const ERR_SYNC_CONFLICT: &str = "server.sync_conflict";
/// Unified error code when OS keychain/secret store is locked or unavailable on desktop.
pub const ERR_KEYCHAIN_LOCKED: &str = "desktop.keychain_locked";

const ALLOWED_SECRET_REF_SCHEMES: [&str; 4] = [
    "keychain://",
    "server-preset://",
    "env://",
    "vault://",
];

/// Returns `true` when `key` exactly matches a sensitive request header, metadata, or query key.
#[must_use]
pub fn is_sensitive_request_key(key: &str) -> bool {
    crate::secret_scanner::is_sensitive_request_key(key)
}

/// Removes only safe `${...}` / `{{ ... }}` variable references in a single `O(n)` pass.
#[must_use]
pub fn strip_template_placeholders(input: &str) -> String {
    crate::secret_scanner::strip_template_placeholders(input)
}

/// Strips repeated leading authentication scheme prefixes (such as `Bearer`, `Basic`,
/// `Token`, `ApiKey`, or `Digest`) and surrounding whitespace in `O(n)` time.
#[must_use]
pub fn strip_auth_scheme_prefixes(input: &str) -> String {
    crate::secret_scanner::strip_auth_scheme_prefixes(input)
}

/// Returns `true` when `s` contains a raw `smp_` or `smu_` token literal (`>= 44` chars total).
#[must_use]
pub fn contains_smp_or_smu_token_in_str(s: &str) -> bool {
    crate::secret_scanner::contains_smp_or_smu_token_in_str(s)
}

/// Recursively checks JSON keys and string values for raw `smp_` or `smu_` token literals.
#[must_use]
pub fn contains_smp_or_smu_token_in_json(value: &Value) -> bool {
    crate::secret_scanner::contains_smp_or_smu_token_in_json(value)
}

/// Returns `true` when `s` contains a PEM private key marker block (excluding `BEGIN CERTIFICATE`).
#[must_use]
pub fn contains_pem_private_key_in_str(s: &str) -> bool {
    crate::secret_scanner::contains_pem_private_key_in_str(s)
}

/// Recursively checks JSON keys and string values for PEM private key marker blocks.
#[must_use]
pub fn contains_pem_private_key_in_json(value: &Value) -> bool {
    crate::secret_scanner::contains_pem_private_key_in_json(value)
}

/// Returns `true` when `text` contains a `Bearer <token>` literal whose token is not
/// satisfied by safe template placeholder(s).
#[must_use]
pub fn has_non_templated_bearer_literal(text: &str) -> bool {
    crate::secret_scanner::has_non_templated_bearer_literal(text)
}

/// Inspects raw personal space JSON before typed deserialization so plaintext tokens,
/// PEM private keys, vendor API keys, forbidden credential keys, and non-templated auth
/// literals are rejected without ever echoing secret values in error messages.
pub fn validate_personal_space_json_secrets(raw: &Value) -> Result<(), ProtocolError> {
    crate::secret_scanner::validate_personal_space_json_secrets(raw)
}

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
/// credential keys on `bank.datasources[]` and high-confidence secrets cannot slip through.
pub fn validate_project_json_secrets(raw: &Value) -> Result<(), BilingualError> {
    crate::secret_scanner::validate_project_json_secrets(raw)
}

fn validate_steps_target_sets(steps: &[ScenarioStepSpec]) -> Result<(), ProtocolError> {
    for step in steps {
        if let Some(slug) = step.target_set_slug.as_deref() {
            validate_bank_set_slug(slug)?;
        }
        if let Some(slug) = step.operation_set_slug.as_deref() {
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

/// Validates that a bank variable template symbol matches `^[a-zA-Z_][a-zA-Z0-9_]*$` (length 1..=64).
pub fn validate_bank_var_symbol(symbol: &str) -> Result<(), ProtocolError> {
    let bytes = symbol.as_bytes();
    let valid_format = (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid_format {
        return Err(ProtocolError::new(
            ERR_INVALID_BANK_VAR_SYMBOL,
            format!("变量符号 `{symbol}` 非法，仅允许匹配 ^[a-zA-Z_][a-zA-Z0-9_]*$（长度 1..=64）"),
            format!(
                "Invalid bank variable symbol `{symbol}`; must match ^[a-zA-Z_][a-zA-Z0-9_]*$ (length 1..=64)"
            ),
        ));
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

/// Validates bank variable set slugs, built-in invariants, variable symbols, per-set
/// uniqueness (`var.key`, `bank_var_symbol(var)`, and `op.key`), and secret hygiene.
/// Duplicate `op.key` values across *different* variable sets are intentionally allowed.
pub fn validate_bank_spec(bank: &BankSpec) -> Result<(), ProtocolError> {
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
        let mut seen_var_keys = BTreeSet::new();
        let mut seen_var_symbols = BTreeSet::new();
        for var in &set.variables {
            let symbol = bank_var_symbol(var);
            validate_bank_var_symbol(symbol)?;
            let var_key = var.key.trim();
            if !seen_var_keys.insert(var_key) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_VAR,
                    format!("变量集 `{}` 内检测到重复的变量 key：`{var_key}`", set.slug),
                    format!(
                        "Duplicate bank variable key `{var_key}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
            if !seen_var_symbols.insert(symbol) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_VAR,
                    format!("变量集 `{}` 内检测到重复的变量符号：`{symbol}`", set.slug),
                    format!(
                        "Duplicate bank variable symbol `{symbol}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
            if var.is_secret && var.value.is_some() {
                return Err(ProtocolError::new(
                    ERR_SECRET_PLAINTEXT_FORBIDDEN,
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
        let mut seen_op_keys = BTreeSet::new();
        for op in &set.operations {
            let op_key = op.key.trim();
            if !seen_op_keys.insert(op_key) {
                return Err(ProtocolError::new(
                    ERR_DUPLICATE_BANK_OP,
                    format!("变量集 `{}` 内检测到重复的操作 key：`{op_key}`", set.slug),
                    format!(
                        "Duplicate bank operation key `{op_key}` detected in set `{}`",
                        set.slug
                    ),
                ));
            }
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

fn validate_bank_secrets(bank: &BankSpec) -> Result<(), ProtocolError> {
    validate_bank_spec(bank)
}

fn validate_auth_credential_ref(
    request_path: &str,
    field: &str,
    value: Option<&str>,
) -> Result<(), ProtocolError> {
    crate::secret_scanner::validate_auth_credential_ref(request_path, field, value)
}

/// Validates that a [`SimMockProjectEnvelope`] uses the canonical `"simmock-project"`
/// format marker, valid unique bank variable set slugs, and zero plaintext secrets in
/// environment variables, bank variables, `http_config`, steps, or datasource `secret_ref` entries.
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
    crate::secret_scanner::validate_typed_env_non_secret_values(&project.environments)?;
    validate_bank_secrets(&project.bank)?;
    crate::secret_scanner::validate_typed_bank_non_secret_values(&project.bank)?;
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
    crate::secret_scanner::validate_typed_project_content(project)?;
    Ok(())
}

/// Validates that a [`PersonalSpaceEnvelope`] contains zero plaintext secrets in
/// saved request authentication credentials, headers/query/url/body/steps, environment
/// variables, bank variables, or datasource `secret_ref` entries, and that all bank
/// variable set slugs are valid.
pub fn validate_personal_space_secrets(space: &PersonalSpaceEnvelope) -> Result<(), ProtocolError> {
    for (idx, req) in space.requests.iter().enumerate() {
        let req_path = format!("requests[{idx}]");
        validate_auth_credential_ref(&req_path, "auth.token", req.auth.token.as_deref())?;
        validate_auth_credential_ref(&req_path, "auth.password", req.auth.password.as_deref())?;
        validate_auth_credential_ref(
            &req_path,
            "auth.api_key_value",
            req.auth.api_key_value.as_deref(),
        )?;
        validate_steps_target_sets(&req.pre_steps)?;
        validate_steps_target_sets(&req.post_steps)?;
    }

    validate_environment_secrets(&space.environments)?;
    crate::secret_scanner::validate_typed_env_non_secret_values(&space.environments)?;
    validate_bank_secrets(&space.bank)?;
    crate::secret_scanner::validate_typed_bank_non_secret_values(&space.bank)?;
    crate::secret_scanner::validate_personal_space_typed_strict(space)?;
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
