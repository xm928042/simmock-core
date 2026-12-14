//! Transport abstraction and policy-guarded HTTP client for `http_*` template built-ins.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::BilingualError;
use crate::outbound::{OutboundBlockedError, OutboundCaller, OutboundContext, OutboundPolicy};

/// Default HTTP request timeout in milliseconds when unspecified.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 10_000;

/// Hard upper bound on per-request `timeout_ms` for template `http_*` built-ins (`10 s`).
pub const MAX_TEMPLATE_HTTP_TIMEOUT_MS: u64 = 10_000;

fn shared_blocking_http_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static BLOCKING_HTTP_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    BLOCKING_HTTP_RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("simmock-tpl-http")
                .enable_all()
                .build()
                .map_err(|e| format!("failed to build shared template HTTP Tokio runtime: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Normalized outbound HTTP request passed from `http_*` built-ins to [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpRequestSpec {
    /// Uppercase HTTP method (for example `"GET"`, `"POST"`, `"PUT"`).
    pub method: String,
    /// Target URL string.
    pub url: String,
    /// Request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional raw request body.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional per-request timeout override in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Outbound HTTP response payload returned by [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HttpResponsePayload {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Raw response body text.
    #[serde(default)]
    pub body: String,
    /// Parsed JSON response body when available or valid JSON.
    #[serde(default)]
    pub json: Option<serde_json::Value>,
}

/// Host-injectable asynchronous HTTP transport executed only after [`OutboundPolicy`] approval.
#[async_trait::async_trait]
pub trait HttpTransport: Send + Sync {
    /// Executes an already policy-validated [`HttpRequestSpec`].
    async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError>;
}

/// Detailed failure category from [`GuardedHttpClient`] so `http_try` can catch transport errors
/// without ever swallowing [`OutboundPolicy`] rejections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpExecutionError {
    /// Request parameters or URL syntax were invalid prior to dispatch.
    InvalidRequest(BilingualError),
    /// Outbound request was rejected by the active [`OutboundPolicy`].
    PolicyBlocked(OutboundBlockedError),
    /// Transport-level failure returned by [`HttpTransport`].
    Transport(BilingualError),
}

impl From<HttpExecutionError> for BilingualError {
    fn from(value: HttpExecutionError) -> Self {
        match value {
            HttpExecutionError::InvalidRequest(err) | HttpExecutionError::Transport(err) => err,
            HttpExecutionError::PolicyBlocked(blocked) => blocked.error,
        }
    }
}

/// Outbound HTTP client pairing an [`OutboundPolicy`] with an [`HttpTransport`].
#[derive(Clone)]
pub struct GuardedHttpClient {
    policy: Arc<dyn OutboundPolicy>,
    transport: Arc<dyn HttpTransport>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    default_timeout_ms: u64,
}

impl fmt::Debug for GuardedHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedHttpClient")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("default_timeout_ms", &self.default_timeout_ms)
            .finish_non_exhaustive()
    }
}

impl GuardedHttpClient {
    /// Constructs a [`GuardedHttpClient`] enforcing `policy` before dispatching to `transport`.
    #[must_use]
    pub fn new(
        policy: Arc<dyn OutboundPolicy>,
        transport: Arc<dyn HttpTransport>,
        caller: OutboundCaller,
    ) -> Self {
        Self {
            policy,
            transport,
            caller,
            local_mock_port: None,
            default_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
        }
    }

    /// Sets the local mock server port forwarded inside [`OutboundContext`].
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Sets the default request timeout in milliseconds (clamped to `1..=MAX_TEMPLATE_HTTP_TIMEOUT_MS`).
    #[must_use]
    pub const fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        let clamped = if timeout_ms == 0 {
            1
        } else if timeout_ms > MAX_TEMPLATE_HTTP_TIMEOUT_MS {
            MAX_TEMPLATE_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self.default_timeout_ms = clamped;
        self
    }

    /// Returns the configured default timeout in milliseconds.
    #[must_use]
    pub const fn default_timeout_ms(&self) -> u64 {
        self.default_timeout_ms
    }

    /// Validates `spec` against [`OutboundPolicy`] and executes it asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on invalid URL, policy block, or transport failure.
    pub async fn execute(&self, spec: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
        self.execute_detailed(spec).await.map_err(Into::into)
    }

    /// Validates `spec` against [`OutboundPolicy`] and executes it asynchronously with typed errors.
    ///
    /// # Errors
    ///
    /// Distinguishes invalid arguments, [`OutboundBlockedError`], and transport errors.
    pub async fn execute_detailed(
        &self,
        spec: HttpRequestSpec,
    ) -> Result<HttpResponsePayload, HttpExecutionError> {
        let parsed_url = url::Url::parse(&spec.url).map_err(|e| {
            HttpExecutionError::InvalidRequest(BilingualError::template_invalid_argument(
                "http",
                format!("无效的目标 URL `{}`：{e}", spec.url),
                format!("invalid target URL `{}`: {e}", spec.url),
            ))
        })?;

        let ctx = OutboundContext {
            caller: Some(self.caller),
            local_mock_port: self.local_mock_port,
            hop_count: 0,
        };
        self.policy
            .check_url(&parsed_url, &ctx)
            .await
            .map_err(HttpExecutionError::PolicyBlocked)?;

        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(HttpExecutionError::InvalidRequest(
                BilingualError::template_invalid_argument(
                    "http",
                    format!("仅支持 http/https 协议，收到 `{}`", parsed_url.scheme()),
                    format!("only http/https schemes are supported, got `{}`", parsed_url.scheme()),
                ),
            ));
        }

        let mut effective_spec = spec;
        let requested_timeout = effective_spec.timeout_ms.unwrap_or(self.default_timeout_ms);
        let timeout_ms = if requested_timeout == 0 {
            self.default_timeout_ms.clamp(1, MAX_TEMPLATE_HTTP_TIMEOUT_MS)
        } else {
            requested_timeout.clamp(1, MAX_TEMPLATE_HTTP_TIMEOUT_MS)
        };
        effective_spec.timeout_ms = Some(timeout_ms);

        let send_result = match tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            self.transport.send(effective_spec),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                return Err(HttpExecutionError::Transport(
                    BilingualError::template_http_failed_bilingual(
                        0,
                        format!("HTTP 请求在 {timeout_ms} ms 后超时"),
                        format!("HTTP request timed out after {timeout_ms} ms"),
                    ),
                ));
            }
        };

        let mut response = send_result.map_err(|err| {
            if err.code.starts_with("outbound.") {
                HttpExecutionError::PolicyBlocked(OutboundBlockedError::new(
                    parsed_url.as_str(),
                    "outbound_policy",
                    err,
                ))
            } else {
                HttpExecutionError::Transport(err)
            }
        })?;

        if response.json.is_none() && !response.body.trim().is_empty() {
            response.json = serde_json::from_str::<serde_json::Value>(&response.body).ok();
        }
        Ok(response)
    }

    /// Executes [`Self::execute`] synchronously on a scoped OS thread with a dedicated
    /// `current_thread` Tokio runtime, safe from both sync callers and existing Tokio runtimes.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on invalid URL, policy block, transport failure, or runtime error.
    pub fn execute_blocking(
        &self,
        spec: HttpRequestSpec,
    ) -> Result<HttpResponsePayload, BilingualError> {
        self.execute_detailed_blocking(spec).map_err(Into::into)
    }

    /// Executes [`Self::execute_detailed`] synchronously via a shared, bounded Tokio runtime
    /// instead of spawning a new OS thread and runtime per call.
    ///
    /// # Errors
    ///
    /// Distinguishes invalid arguments, [`OutboundBlockedError`], and transport errors.
    pub fn execute_detailed_blocking(
        &self,
        spec: HttpRequestSpec,
    ) -> Result<HttpResponsePayload, HttpExecutionError> {
        let rt = shared_blocking_http_runtime().map_err(|msg| {
            HttpExecutionError::Transport(BilingualError::template_http_failed(0, msg))
        })?;
        let client = self.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let res = client.execute_detailed(spec).await;
            let _ = tx.send(res);
        });
        rx.recv().map_err(|_| {
            HttpExecutionError::Transport(BilingualError::template_http_failed(
                0,
                "HTTP execution worker channel closed unexpectedly",
            ))
        })?
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::error::BilingualError;
    use crate::outbound::{DesktopLocalPolicy, DnsResolver, OutboundCaller, ServerStrictPolicy};
    use crate::sandbox::SandboxEvaluator;

    struct StaticDnsResolver(IpAddr);

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec![self.0])
        }
    }

    type MockHandler =
        Box<dyn Fn(&HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> + Send + Sync>;

    struct MockTransport {
        calls: AtomicUsize,
        last_req: std::sync::Mutex<Option<HttpRequestSpec>>,
        handler: MockHandler,
    }

    impl MockTransport {
        fn new(
            handler: impl Fn(&HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                last_req: std::sync::Mutex::new(None),
                handler: Box::new(handler),
            })
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn last_request(&self) -> Option<HttpRequestSpec> {
            self.last_req.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for MockTransport {
        async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last_req.lock().unwrap() = Some(req.clone());
            (self.handler)(&req)
        }
    }

    fn strict_client(transport: Arc<dyn HttpTransport>) -> GuardedHttpClient {
        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(
            StaticDnsResolver("93.184.216.34".parse().unwrap()),
        )));
        GuardedHttpClient::new(policy, transport, OutboundCaller::TemplateHttpFn)
    }

    #[tokio::test]
    async fn guarded_http_client_checks_policy_before_calling_transport() {
        let transport = MockTransport::new(|_req| {
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
                body: r#"{"id":42}"#.to_owned(),
                json: None,
            })
        });
        let client = strict_client(Arc::clone(&transport) as Arc<dyn HttpTransport>);

        let blocked = client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "http://169.254.169.254/latest/meta-data".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .await
            .expect_err("metadata SSRF must be blocked");
        assert_eq!(blocked.code, "outbound.ssrf_blocked");
        assert_eq!(transport.call_count(), 0);

        let ok = client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/items/42".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .await
            .expect("public domain should pass");
        assert_eq!(transport.call_count(), 1);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.json, Some(json!({ "id": 42 })));
    }

    #[test]
    fn execute_blocking_works_outside_tokio_runtime() {
        let transport = MockTransport::new(|_| {
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"ok":true}"#.to_owned(),
                json: None,
            })
        });
        let client = strict_client(transport);
        let res = client
            .execute_blocking(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/ping".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("sync blocking call should succeed");
        assert_eq!(res.status, 200);
    }

    #[tokio::test]
    async fn execute_blocking_works_inside_current_thread_tokio_runtime() {
        let transport = MockTransport::new(|_| {
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::new(),
                body: "ok".to_owned(),
                json: None,
            })
        });
        let client = strict_client(transport);
        let res = client
            .execute_blocking(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/ping".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("current_thread runtime call should not panic");
        assert_eq!(res.status, 200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn execute_blocking_works_inside_multi_thread_tokio_runtime() {
        let transport = MockTransport::new(|_| {
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::new(),
                body: "ok".to_owned(),
                json: None,
            })
        });
        let client = strict_client(transport);
        let res = client
            .execute_blocking(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/ping".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("multi_thread runtime call should not panic");
        assert_eq!(res.status, 200);
    }

    #[test]
    fn unconfigured_sandbox_returns_http_disabled_for_all_http_builtins() {
        let evaluator = SandboxEvaluator::new();
        for expr in [
            "${http_get('https://api.example.com')}",
            "${http_post('https://api.example.com', {'a': 1})}",
            "${http_request({'method': 'GET', 'url': 'https://api.example.com'})}",
            "${http_require('https://api.example.com')}",
            "${http_try('https://api.example.com')}",
        ] {
            let err = evaluator
                .eval_string_template(expr, &json!({}))
                .expect_err("unconfigured evaluator must return template.http_disabled");
            assert_eq!(err.code, "template.http_disabled", "expr: {expr}");
        }
    }

    #[test]
    fn sandbox_http_builtins_handle_requests_require_try_and_never_swallow_policy_blocks() {
        let transport = MockTransport::new(|req| {
            if req.url.ends_with("/err500") {
                return Ok(HttpResponsePayload {
                    status: 500,
                    headers: BTreeMap::new(),
                    body: r#"{"err":"boom"}"#.to_owned(),
                    json: None,
                });
            }
            if req.url.ends_with("/transport-err") {
                return Err(BilingualError::template_http_failed(0, "connection reset"));
            }
            Ok(HttpResponsePayload {
                status: 201,
                headers: BTreeMap::from([("x-req-method".to_owned(), req.method.clone())]),
                body: r#"{"created":true,"id":7}"#.to_owned(),
                json: None,
            })
        });
        let client = strict_client(Arc::clone(&transport) as Arc<dyn HttpTransport>);
        let evaluator = SandboxEvaluator::new().with_http_client(client);

        let get_val = evaluator
            .eval_string_template(
                "${http_get('https://api.example.com/items', {'headers': {'X-Trace': 'abc'}}).json.id}",
                &json!({}),
            )
            .expect("http_get should succeed");
        assert_eq!(get_val, json!(7));
        let recorded = transport.last_request().unwrap();
        assert_eq!(recorded.method, "GET");
        assert_eq!(recorded.headers.get("X-Trace").map(String::as_str), Some("abc"));

        let post_val = evaluator
            .eval_string_template(
                "${http_post('https://api.example.com/items', {'name': 'sim'}).status}",
                &json!({}),
            )
            .expect("http_post should succeed");
        assert_eq!(post_val, json!(201));
        let recorded = transport.last_request().unwrap();
        assert_eq!(recorded.method, "POST");
        assert_eq!(recorded.body.as_deref(), Some(r#"{"name":"sim"}"#));

        let req_val = evaluator
            .eval_string_template(
                "${http_request({'method': 'put', 'url': 'https://api.example.com/items/1', 'body': 'raw', 'timeout_ms': 1500}).headers['x-req-method']}",
                &json!({}),
            )
            .expect("http_request should succeed");
        assert_eq!(req_val, json!("PUT"));
        assert_eq!(transport.last_request().unwrap().timeout_ms, Some(1500));

        // http_require errors on non-2xx with properly localized zh/en messages
        let req_err = evaluator
            .eval_string_template("${http_require('https://api.example.com/err500')}", &json!({}))
            .expect_err("http_require must fail on 500");
        assert_eq!(req_err.code, "template.http_failed");
        assert!(req_err.en.contains("2xx"));
        assert!(req_err.en.is_ascii());
        assert!(req_err.zh.contains("2xx"));

        // http_try wraps 200, 500, and transport error
        let try_200 = evaluator
            .eval_string_template(
                "${http_try({'method': 'POST', 'url': 'https://api.example.com/ok', 'body': {'x': 1}})}",
                &json!({}),
            )
            .expect("http_try 2xx should succeed");
        assert_eq!(try_200["ok"], json!(true));
        assert_eq!(try_200["status"], json!(201));
        assert_eq!(try_200["error"], json!(null));

        let try_500 = evaluator
            .eval_string_template("${http_try('https://api.example.com/err500')}", &json!({}))
            .expect("http_try catches 500");
        assert_eq!(try_500["ok"], json!(false));
        assert_eq!(try_500["status"], json!(500));
        assert_eq!(try_500["json"]["err"], json!("boom"));
        assert!(try_500["error"].is_string());

        let try_transport = evaluator
            .eval_string_template(
                "${http_try('https://api.example.com/transport-err')}",
                &json!({}),
            )
            .expect("http_try catches transport error");
        assert_eq!(try_transport["ok"], json!(false));
        assert!(try_transport["error"].is_string());

        // http_try NEVER swallows outbound.* policy rejections
        let before = transport.call_count();
        let blocked = evaluator
            .eval_string_template("${http_try('http://127.0.0.1:9001/secret')}", &json!({}))
            .expect_err("http_try must NOT swallow outbound policy block");
        assert_eq!(blocked.code, "outbound.ssrf_blocked");
        assert_eq!(transport.call_count(), before);

        // DesktopLocalPolicy permits TemplateHttpFn accessing local mock port
        let desktop_client = GuardedHttpClient::new(
            Arc::new(DesktopLocalPolicy::new()),
            Arc::clone(&transport) as Arc<dyn HttpTransport>,
            OutboundCaller::TemplateHttpFn,
        )
        .with_local_mock_port(9001);
        let desktop_eval = SandboxEvaluator::new().with_http_client(desktop_client);
        let local_ok = desktop_eval
            .eval_string_template("${http_get('http://127.0.0.1:9001/health').status}", &json!({}))
            .expect("DesktopLocalPolicy should allow TemplateHttpFn to local mock port");
        assert_eq!(local_ok, json!(201));

        // All 41 catalog functions (including 5 http_*) are bound as globals
        for doc in crate::catalog::builtin_function_catalog() {
            let probe = format!("${{{}}}", doc.name);
            assert!(
                desktop_eval.eval_string_template(&probe, &json!({})).is_ok(),
                "catalog function `{}` should be bound in SandboxEvaluator",
                doc.name
            );
        }
    }

    struct SlowTransport {
        delay: std::time::Duration,
        last_timeout_ms: std::sync::Mutex<Option<Option<u64>>>,
    }

    #[async_trait::async_trait]
    impl HttpTransport for SlowTransport {
        async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
            *self.last_timeout_ms.lock().unwrap() = Some(req.timeout_ms);
            tokio::time::sleep(self.delay).await;
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::new(),
                body: "ok".to_owned(),
                json: None,
            })
        }
    }

    #[tokio::test]
    async fn guarded_http_client_applies_default_timeout_and_enforces_elapsed_timeouts() {
        let fast_transport = Arc::new(SlowTransport {
            delay: std::time::Duration::from_millis(1),
            last_timeout_ms: std::sync::Mutex::new(None),
        });
        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(
            StaticDnsResolver("93.184.216.34".parse().unwrap()),
        )));
        let client = GuardedHttpClient::new(
            policy.clone(),
            Arc::clone(&fast_transport) as Arc<dyn HttpTransport>,
            OutboundCaller::TemplateHttpFn,
        )
        .with_default_timeout_ms(2_500);

        // Spec without timeout_ms receives default_timeout_ms
        client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/fast".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .await
            .expect("fast request should succeed");
        assert_eq!(*fast_transport.last_timeout_ms.lock().unwrap(), Some(Some(2_500)));

        // Spec with explicit timeout_ms preserves override
        client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/fast".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: Some(1_200),
            })
            .await
            .expect("fast request with explicit timeout should succeed");
        assert_eq!(*fast_transport.last_timeout_ms.lock().unwrap(), Some(Some(1_200)));

        // Slow transport times out under default_timeout_ms
        let slow_transport = Arc::new(SlowTransport {
            delay: std::time::Duration::from_millis(150),
            last_timeout_ms: std::sync::Mutex::new(None),
        });
        let short_default_client = GuardedHttpClient::new(
            policy.clone(),
            Arc::clone(&slow_transport) as Arc<dyn HttpTransport>,
            OutboundCaller::TemplateHttpFn,
        )
        .with_default_timeout_ms(20);
        let err = short_default_client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/slow".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            })
            .await
            .expect_err("slow transport should time out under default_timeout_ms");
        assert_eq!(err.code, "template.http_failed");
        assert!(err.en.contains("20 ms"));

        // Slow transport also times out under per-request timeout_ms even when default is large
        let long_default_client = GuardedHttpClient::new(
            policy,
            slow_transport,
            OutboundCaller::TemplateHttpFn,
        )
        .with_default_timeout_ms(10_000);
        let err = long_default_client
            .execute(HttpRequestSpec {
                method: "GET".to_owned(),
                url: "https://api.example.com/slow".to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: Some(20),
            })
            .await
            .expect_err("slow transport should time out under per-request timeout_ms");
        assert_eq!(err.code, "template.http_failed");
        assert!(err.en.contains("20 ms"));
    }
}
