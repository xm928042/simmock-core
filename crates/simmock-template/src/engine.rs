//! Public [`TemplateEngine`] facade combining [`SandboxEvaluator`], JSON AST directives,
//! deterministic seeding, locale selection, [`GuardedHttpClient`], and [`RenderBudget`].

use std::sync::{Arc, Mutex};

use crate::ast::{evaluate_json_ast, evaluate_string_with_budget, evaluate_text_with_budget};
use crate::budget::RenderBudget;
use crate::error::BilingualError;
use crate::functions::TemplateRuntimeState;
use crate::http::GuardedHttpClient;
use crate::sandbox::SandboxEvaluator;
use crate::vars_expand::{expand_context_vars, VarExpandOptions};

/// Stateful SimMock template engine executing sandboxed `${...}` expressions and JSON AST directives.
#[derive(Debug)]
pub struct TemplateEngine {
    locale: Option<String>,
    seed: Option<u64>,
    budget: RenderBudget,
    http_client: Option<GuardedHttpClient>,
    evaluator: SandboxEvaluator,
}

impl Default for TemplateEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateEngine {
    /// Creates a new [`TemplateEngine`] with default `zh_CN` locale and default [`RenderBudget`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            locale: None,
            seed: None,
            budget: RenderBudget::default(),
            http_client: None,
            evaluator: SandboxEvaluator::new(),
        }
    }

    fn rebuild_evaluator(&mut self) {
        let mut evaluator = SandboxEvaluator::with_locale_seed_and_budget(
            self.locale.as_deref(),
            self.seed,
            self.budget,
        );
        if let Some(client) = &self.http_client {
            evaluator = evaluator.with_http_client(client.clone());
        }
        self.evaluator = evaluator;
    }

    /// Configures the default Faker locale for this engine.
    #[must_use]
    pub fn with_locale<'a>(mut self, locale: impl Into<Option<&'a str>>) -> Self {
        self.locale = locale.into().map(str::to_owned);
        self.rebuild_evaluator();
        self
    }

    /// Configures a deterministic PRNG seed for Faker and `random_*` built-in functions.
    #[must_use]
    pub fn with_seed(mut self, seed: impl Into<Option<u64>>) -> Self {
        self.seed = seed.into();
        self.rebuild_evaluator();
        self
    }

    /// Configures the [`RenderBudget`] enforced across JSON AST and string renders.
    #[must_use]
    pub fn with_budget(mut self, budget: RenderBudget) -> Self {
        self.budget = budget;
        if let Ok(mut guard) = self.evaluator.runtime_state().lock() {
            guard.set_budget(budget);
        }
        self
    }

    /// Attaches a [`GuardedHttpClient`] for `http_*` built-in template functions.
    #[must_use]
    pub fn with_http_client(mut self, client: GuardedHttpClient) -> Self {
        self.http_client = Some(client.clone());
        self.evaluator.set_http_client(Some(client));
        self
    }

    /// Returns the active normalized Faker locale code.
    #[must_use]
    pub fn locale_code(&self) -> &'static str {
        self.evaluator
            .faker()
            .lock()
            .map_or("zh_CN", |guard| guard.locale_code())
    }

    /// Returns the active [`RenderBudget`].
    #[must_use]
    pub const fn budget(&self) -> RenderBudget {
        self.budget
    }

    /// Returns the shared [`TemplateRuntimeState`] handle.
    #[must_use]
    pub fn runtime_state(&self) -> &Arc<Mutex<TemplateRuntimeState>> {
        self.evaluator.runtime_state()
    }

    /// Renders a JSON AST template value against `context`, enforcing directives and [`RenderBudget`].
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on directive errors, sandbox violations, or budget exhaustion.
    pub fn render_json(
        &mut self,
        template: &serde_json::Value,
        context: &serde_json::Value,
    ) -> Result<serde_json::Value, BilingualError> {
        evaluate_json_ast(&self.evaluator, template, context, self.budget)
    }

    /// Renders a string template against `context`, preserving native JSON types for single `${expr}` values.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on syntax errors, undefined variables, or budget exhaustion.
    pub fn render_string(
        &mut self,
        template: &str,
        context: &serde_json::Value,
    ) -> Result<serde_json::Value, BilingualError> {
        evaluate_string_with_budget(&self.evaluator, template, context, self.budget)
    }

    /// Renders a string template against `context` into a plain UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on syntax errors, undefined variables, or budget exhaustion.
    pub fn render_text(
        &mut self,
        template: &str,
        context: &serde_json::Value,
    ) -> Result<String, BilingualError> {
        evaluate_text_with_budget(&self.evaluator, template, context, self.budget)
    }

    /// Expands `${...}` expressions inside `context["vars"]` with cycle detection and bounded depth.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on reference cycles (`"template.var_cycle_detected"`) or strict
    /// evaluation errors.
    pub fn expand_context_vars(
        &mut self,
        context: &serde_json::Value,
        options: VarExpandOptions,
    ) -> Result<serde_json::Value, BilingualError> {
        expand_context_vars(self, context, options)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::http::{HttpRequestSpec, HttpResponsePayload, HttpTransport};
    use crate::outbound::{DnsResolver, OutboundCaller, ServerStrictPolicy};

    struct StaticDnsResolver(IpAddr);

    #[async_trait::async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
            Ok(vec![self.0])
        }
    }

    struct MockTransport;

    #[async_trait::async_trait]
    impl HttpTransport for MockTransport {
        async fn send(&self, _req: HttpRequestSpec) -> Result<HttpResponsePayload, BilingualError> {
            Ok(HttpResponsePayload {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"ok":true}"#.to_owned(),
                json: None,
            })
        }
    }

    #[test]
    fn engine_builders_and_accessors_work_in_any_order() {
        let custom_budget = RenderBudget {
            timeout_ms: 2_500,
            max_output_bytes: 65_536,
            max_depth: 32,
            max_repeat_items: 500,
        };

        let mut a = TemplateEngine::new()
            .with_locale("en_US")
            .with_seed(2026)
            .with_budget(custom_budget);
        let mut b = TemplateEngine::new()
            .with_budget(custom_budget)
            .with_seed(2026)
            .with_locale("en_US");

        assert_eq!(a.locale_code(), "en_US");
        assert_eq!(b.locale_code(), "en_US");
        assert_eq!(a.budget(), custom_budget);
        assert_eq!(a.runtime_state().lock().unwrap().budget(), custom_budget);

        let tpl = json!({
            "name": "${faker.name()}",
            "num": "${random_int(1, 1000)}"
        });
        assert_eq!(
            a.render_json(&tpl, &json!({})).unwrap(),
            b.render_json(&tpl, &json!({})).unwrap()
        );
    }

    #[test]
    fn render_json_render_string_and_render_text_preserve_types_and_escaping() {
        let mut engine = TemplateEngine::new().with_locale("zh_CN").with_seed(42);
        let ctx = json!({
            "vars": { "token": "secret" },
            "req": { "body": { "vip": true } }
        });

        assert_eq!(
            engine.render_string("${1 + 2}", &ctx).unwrap(),
            json!(3)
        );
        assert_eq!(
            engine
                .render_string("Use $${vars.token} in header", &ctx)
                .unwrap(),
            json!("Use ${vars.token} in header")
        );
        assert_eq!(
            engine
                .render_text("{% if true %}hack{% endif %}", &ctx)
                .unwrap(),
            "{% if true %}hack{% endif %}"
        );
        assert_eq!(
            engine.render_text("vip=${req.body.vip}", &ctx).unwrap(),
            "vip=true"
        );
        assert_eq!(
            engine
                .render_json(
                    &json!({
                        "$if": "${req.body.vip}",
                        "$then": { "ok": true, "id": "${incr('ord')}" },
                        "$else": { "ok": false }
                    }),
                    &ctx
                )
                .unwrap(),
            json!({ "ok": true, "id": 1 })
        );
    }

    #[test]
    fn render_string_and_text_enforce_budget_and_http_client() {
        let policy = Arc::new(ServerStrictPolicy::with_resolver(Arc::new(
            StaticDnsResolver("93.184.216.34".parse().unwrap()),
        )));
        let client = GuardedHttpClient::new(
            policy,
            Arc::new(MockTransport),
            OutboundCaller::TemplateHttpFn,
        );

        let mut engine = TemplateEngine::new()
            .with_http_client(client)
            .with_budget(RenderBudget {
                max_output_bytes: 16,
                ..RenderBudget::default()
            });

        assert_eq!(
            engine
                .render_string("${http_get('https://api.example.com/ping').json.ok}", &json!({}))
                .unwrap(),
            json!(true)
        );

        let ssrf_err = engine
            .render_string("${http_get('http://127.0.0.1/admin')}", &json!({}))
            .expect_err("ServerStrictPolicy must block loopback");
        assert_eq!(ssrf_err.code, "outbound.ssrf_blocked");

        let byte_err = engine
            .render_text("0123456789abcdef_overflow", &json!({}))
            .expect_err("render_text exceeding max_output_bytes must fail");
        assert_eq!(byte_err.code, "template.budget_exceeded");

        let mut zero_timeout = TemplateEngine::new().with_budget(RenderBudget {
            timeout_ms: 0,
            ..RenderBudget::default()
        });
        assert_eq!(
            zero_timeout
                .render_string("ok", &json!({}))
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );
        assert_eq!(
            zero_timeout
                .render_text("ok", &json!({}))
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );
    }
}
