//! Host-injectable runtime credential lookup trait.

use simmock_template::BilingualError;

/// Host-provided secret store abstraction (OS keychain on desktop, encrypted vault on server).
///
/// Secrets are resolved strictly at runtime and never serialized into project files.
#[async_trait::async_trait]
pub trait SecretProvider: Send + Sync {
    /// Retrieves a secret by its `secret_ref` key, returning `Ok(None)` if not configured.
    async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError>;

    /// Queries ordered candidate `secret_ref` keys and returns the first configured value.
    async fn get_secret_candidates(
        &self,
        refs: &[String],
    ) -> Result<Option<String>, BilingualError> {
        for secret_ref in refs {
            if let Some(val) = self.get_secret(secret_ref).await? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    /// Retrieves a required secret, returning a bilingual error if missing.
    async fn require_secret(&self, secret_ref: &str) -> Result<String, BilingualError> {
        match self.get_secret(secret_ref).await? {
            Some(secret) => Ok(secret),
            None => Err(BilingualError::new(
                "runner.secret_not_found",
                format!("未找到引用为 `{secret_ref}` 的凭据"),
                format!("Secret not found for reference `{secret_ref}`"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct InMemorySecretProvider {
        secrets: HashMap<String, String>,
    }

    #[async_trait::async_trait]
    impl SecretProvider for InMemorySecretProvider {
        async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
            Ok(self.secrets.get(secret_ref).cloned())
        }
    }

    #[tokio::test]
    async fn secret_provider_resolves_and_errors_on_missing_required() {
        let mut secrets = HashMap::new();
        secrets.insert("env/local/API_SECRET".to_string(), "s3cr3t".to_string());
        let provider = InMemorySecretProvider { secrets };

        assert_eq!(
            provider
                .require_secret("env/local/API_SECRET")
                .await
                .expect("secret exists"),
            "s3cr3t"
        );
        let err = provider
            .require_secret("env/local/MISSING")
            .await
            .expect_err("missing secret must error");
        assert_eq!(err.code, "runner.secret_not_found");
    }
}
