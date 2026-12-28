//! Unified canonical `secret_ref` builders shared across Core, Desktop, CLI, and Server.

/// Returns the canonical namespace prefix for a domain (`"personal"` or `"project[/{code}]"`).
#[must_use]
pub fn personal_or_project_prefix(domain: &str, project_code: Option<&str>) -> String {
    if domain.trim().eq_ignore_ascii_case("personal") {
        return "personal".to_owned();
    }
    if let Some(code) = project_code.map(str::trim).filter(|s| !s.is_empty()) {
        format!("project/{code}")
    } else {
        "project".to_owned()
    }
}

/// Builds the canonical `secret_ref` for an environment secret variable.
#[must_use]
pub fn env_secret_ref(
    domain: &str,
    project_code: Option<&str>,
    env_slug: &str,
    var_key: &str,
) -> String {
    format!(
        "{}/env/{}/{}",
        personal_or_project_prefix(domain, project_code),
        env_slug.trim(),
        var_key.trim()
    )
}

/// Builds the canonical `secret_ref` for a data bank variable set secret.
#[must_use]
pub fn bank_set_secret_ref(
    domain: &str,
    project_code: Option<&str>,
    set_slug: &str,
    var_key: &str,
) -> String {
    format!(
        "{}/bank-set/{}/{}",
        personal_or_project_prefix(domain, project_code),
        set_slug.trim(),
        var_key.trim()
    )
}

/// Builds the canonical `secret_ref` for a data bank datasource credential.
#[must_use]
pub fn datasource_secret_ref(domain: &str, project_code: Option<&str>, ds_key: &str) -> String {
    format!(
        "{}/ds/{}",
        personal_or_project_prefix(domain, project_code),
        ds_key.trim()
    )
}

/// Builds the canonical `secret_ref` for a remote server connection profile token.
#[must_use]
pub fn server_profile_secret_ref(profile_id: &str) -> String {
    format!("server-profile/{}", profile_id.trim())
}

/// Normalizes a `secret_ref` into the canonical environment variable name
/// `SIMMOCK_SECRET_<FULL_NORMALIZED_REF>`.
#[must_use]
pub fn secret_ref_env_var_name(secret_ref: &str) -> String {
    let trimmed = secret_ref.trim();
    let mut norm = String::with_capacity(trimmed.len());
    let mut last_was_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            norm.push(ch.to_ascii_uppercase());
            last_was_underscore = false;
        } else if !last_was_underscore && !norm.is_empty() {
            norm.push('_');
            last_was_underscore = true;
        }
    }
    while norm.ends_with('_') {
        norm.pop();
    }
    if norm.is_empty() {
        String::new()
    } else {
        format!("SIMMOCK_SECRET_{norm}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_canonical_secret_refs_and_env_names() {
        assert_eq!(personal_or_project_prefix("personal", Some("ignored")), "personal");
        assert_eq!(personal_or_project_prefix("project", Some("orders")), "project/orders");
        assert_eq!(personal_or_project_prefix("project", None), "project");

        assert_eq!(
            env_secret_ref("project", Some("orders"), "staging", "API_TOKEN"),
            "project/orders/env/staging/API_TOKEN"
        );
        assert_eq!(
            env_secret_ref("personal", None, "dev", "TOKEN"),
            "personal/env/dev/TOKEN"
        );
        assert_eq!(
            bank_set_secret_ref("project", Some("orders"), "uat_auth", "client_secret"),
            "project/orders/bank-set/uat_auth/client_secret"
        );
        assert_eq!(
            datasource_secret_ref("project", Some("orders"), "pg_main"),
            "project/orders/ds/pg_main"
        );
        assert_eq!(
            server_profile_secret_ref("srv-01"),
            "server-profile/srv-01"
        );
        assert_eq!(
            secret_ref_env_var_name("project/orders/env/staging/API_TOKEN"),
            "SIMMOCK_SECRET_PROJECT_ORDERS_ENV_STAGING_API_TOKEN"
        );
        assert_eq!(
            secret_ref_env_var_name("personal/bank-set/global/api_key"),
            "SIMMOCK_SECRET_PERSONAL_BANK_SET_GLOBAL_API_KEY"
        );
        assert_eq!(secret_ref_env_var_name("   "), "");
    }
}
