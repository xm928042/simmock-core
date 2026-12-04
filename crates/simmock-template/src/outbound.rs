//! Host-injectable outbound network policy trait and context types.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::BilingualError;

/// Identifies which core subsystem is initiating an outbound network request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutboundCaller {
    /// `http_*` built-in template function.
    TemplateHttpFn,
    /// Mock server upstream passthrough proxy.
    MockPassthrough,
    /// Scenario functional test runner step.
    RunnerStep,
    /// High-QPS load test worker.
    LoadWorker,
}

/// Execution context passed to [`OutboundPolicy::check_url`] for host-specific decisions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct OutboundContext {
    /// Subsystem initiating the request.
    pub caller: Option<OutboundCaller>,
    /// Local mock server listening port when invoked from desktop companion.
    pub local_mock_port: Option<u16>,
    /// Number of proxy hops observed via `X-SimMock-Hop`.
    pub hop_count: u32,
}

/// Error returned when a host [`OutboundPolicy`] blocks a target URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("{error}")]
pub struct OutboundBlockedError {
    /// Target URL string that was rejected.
    pub url: String,
    /// Machine-readable policy rejection category (for example `"ssrf_loopback"` or `"self_loop"`).
    pub reason: String,
    /// User-facing bilingual error payload.
    pub error: BilingualError,
}

impl OutboundBlockedError {
    /// Constructs an [`OutboundBlockedError`].
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        reason: impl Into<String>,
        error: BilingualError,
    ) -> Self {
        Self {
            url: url.into(),
            reason: reason.into(),
            error,
        }
    }
}

impl From<OutboundBlockedError> for BilingualError {
    fn from(value: OutboundBlockedError) -> Self {
        value.error
    }
}

/// Host-injectable guard controlling outbound HTTP, connector, and proxy requests.
///
/// - Server hosts inject strict SSRF and DNS-rebinding protections.
/// - Desktop hosts permit local loopback debugging while blocking mock-passthrough self-loops.
#[async_trait::async_trait]
pub trait OutboundPolicy: Send + Sync {
    /// Validates whether `url` may be contacted under `ctx`.
    async fn check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LoopbackBlockingPolicy;

    #[async_trait::async_trait]
    impl OutboundPolicy for LoopbackBlockingPolicy {
        async fn check_url(
            &self,
            url: &url::Url,
            ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            if ctx.caller == Some(OutboundCaller::MockPassthrough)
                && url.host_str() == Some("127.0.0.1")
                && url.port() == ctx.local_mock_port
            {
                return Err(OutboundBlockedError::new(
                    url.as_str(),
                    "self_loop",
                    BilingualError::new(
                        "outbound.self_loop",
                        "禁止 Mock 透传代理请求自身监听端口",
                        "Mock passthrough proxy cannot target its own listening port",
                    ),
                ));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn outbound_policy_trait_supports_async_host_checks() {
        let policy = LoopbackBlockingPolicy;
        let url = url::Url::parse("http://127.0.0.1:9001/orders").expect("valid url");

        let passthrough_ctx = OutboundContext {
            caller: Some(OutboundCaller::MockPassthrough),
            local_mock_port: Some(9001),
            hop_count: 1,
        };
        let blocked = policy
            .check_url(&url, &passthrough_ctx)
            .await
            .expect_err("self-loop must be blocked");
        assert_eq!(blocked.reason, "self_loop");
        assert_eq!(blocked.error.code, "outbound.self_loop");

        let runner_ctx = OutboundContext {
            caller: Some(OutboundCaller::RunnerStep),
            local_mock_port: Some(9001),
            hop_count: 0,
        };
        assert!(policy.check_url(&url, &runner_ctx).await.is_ok());
    }
}
