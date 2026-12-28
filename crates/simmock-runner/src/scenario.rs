//! Unified three-phase (`setup` / `main` / `teardown`) scenario executor and JUnit XML reporter.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use simmock_matcher::WsFrameMessage;
use simmock_protocol::{
    bank_set_secret_ref, bank_var_symbol, env_secret_ref, ApiSpec, EnvironmentSpec, GrpcCallType,
    ProtocolKind, ScenarioSpec, ScenarioStepKind, ScenarioStepSpec, SimMockProjectEnvelope,
};
use simmock_template::{
    BilingualError, GuardedHttpClient, OutboundCaller, OutboundPolicy, TemplateEngine,
    VarExpandOptions,
};
use tokio::sync::watch;

use crate::assertion::{
    evaluate_assertions, evaluate_extract_rules, AssertionOutcome, StepResponseView,
};
use crate::bank_manager::{BankConnectorConfig, BankConnectorManager, CapturedVarMutation};
use crate::error;
use crate::graphql::{GraphQlClient, GraphQlClientRequest};
use crate::grpc::{DynamicProtoRegistry, GrpcClient, GrpcClientRequest};
use crate::http_client::{
    RunnerHttpClient, RunnerHttpRequest, RunnerHttpTransport, DEFAULT_HTTP_TIMEOUT_MS,
};
use crate::secrets::SecretProvider;
use crate::sql_connector::{
    clamp_pool_max_connections, DEFAULT_BANK_POOL_CONNECTIONS, MAX_BANK_TIMEOUT_MS,
};
use crate::sse::{SseClient, SseClientRequest};
use crate::websocket::{WsClient, WsClientRequest};
use crate::worker::ScenarioPhase;

/// Maximum nesting depth for `ApiSpec::pre_steps` / `post_steps` to prevent infinite recursion.
pub const MAX_STEP_NESTING_DEPTH: usize = 4;

/// Runtime configuration for [`ScenarioExecutor`].
#[derive(Clone)]
pub struct ScenarioRunConfig {
    /// Target project contract envelope containing environments, APIs, bank specs, and scenarios.
    pub project: SimMockProjectEnvelope,
    /// Optional environment slug overriding the project's default environment.
    pub env_slug: Option<String>,
    /// Host-injected outbound network security policy.
    pub outbound_policy: Arc<dyn OutboundPolicy>,
    /// Host-injected runtime secret store.
    pub secret_provider: Arc<dyn SecretProvider>,
    /// Outbound caller classification forwarded to [`OutboundPolicy::check_url`].
    pub caller: OutboundCaller,
    /// Optional local mock listening port for desktop companion loop prevention.
    pub local_mock_port: Option<u16>,
    /// In-memory `.proto` sources compiled for dynamic gRPC `ApiCall` steps.
    pub proto_sources: BTreeMap<String, String>,
    /// Optional workspace root directory confining local SQLite files.
    pub sqlite_root: Option<PathBuf>,
    /// Maximum connections per SQL pool (clamped to `1..=32`).
    pub max_bank_connections: u32,
    /// Default per-step network/operation timeout in milliseconds.
    pub default_timeout_ms: u64,
    /// Optional cancellation watch receiver aborting `setup`/`main` while preserving `teardown`.
    pub cancel_rx: Option<watch::Receiver<bool>>,
    /// Controls whether non-secret variable mutations targeting Bank sets are collected into
    /// [`ScenarioExecutionReport::persistent_mutations`] (never active for `OutboundCaller::LoadWorker`
    /// or Mock mode). `ScenarioExecutor` never mutates `self.config.project.bank.sets` in place;
    /// callers must apply `report.persistent_mutations` via `apply_mutations_to_sets`.
    pub allow_persistent_writeback: bool,
    /// When `true`, `SetVar` steps with `target_set_slug: None` default to `"global"`
    /// (writing `vars["global"]` + flat compatible slot and recording persistent mutation if enabled).
    /// When `false` (default), `SetVar` writes only to scenario-local scope.
    pub set_var_default_target_global: bool,
    /// Canonical secret namespace domain (`"project"` or `"personal"`). Defaults to `"project"`.
    pub domain: String,
}

impl fmt::Debug for ScenarioRunConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScenarioRunConfig")
            .field("project_code", &self.project.project.code)
            .field("env_slug", &self.env_slug)
            .field("domain", &self.domain)
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("proto_sources_count", &self.proto_sources.len())
            .field("sqlite_root", &self.sqlite_root)
            .field("max_bank_connections", &self.max_bank_connections)
            .field("default_timeout_ms", &self.default_timeout_ms)
            .field("has_cancel_rx", &self.cancel_rx.is_some())
            .field("allow_persistent_writeback", &self.allow_persistent_writeback)
            .field(
                "set_var_default_target_global",
                &self.set_var_default_target_global,
            )
            .finish_non_exhaustive()
    }
}

impl ScenarioRunConfig {
    /// Creates a [`ScenarioRunConfig`] with required project, outbound policy, and secret provider.
    #[must_use]
    pub fn new(
        project: SimMockProjectEnvelope,
        outbound_policy: Arc<dyn OutboundPolicy>,
        secret_provider: Arc<dyn SecretProvider>,
    ) -> Self {
        Self {
            project,
            env_slug: None,
            outbound_policy,
            secret_provider,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            proto_sources: BTreeMap::new(),
            sqlite_root: None,
            max_bank_connections: DEFAULT_BANK_POOL_CONNECTIONS,
            default_timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            cancel_rx: None,
            allow_persistent_writeback: false,
            set_var_default_target_global: false,
            domain: "project".to_owned(),
        }
    }

    /// Overrides the canonical secret namespace domain (`"project"` or `"personal"`).
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        let trimmed = domain.into();
        self.domain = if trimmed.trim().is_empty() {
            "project".to_owned()
        } else {
            trimmed.trim().to_owned()
        };
        self
    }

    /// Configures whether `SetVar` steps omitting `target_set_slug` default to `"global"`.
    #[must_use]
    pub const fn with_set_var_default_target_global(mut self, enabled: bool) -> Self {
        self.set_var_default_target_global = enabled;
        self
    }

    /// Overrides the target environment slug.
    #[must_use]
    pub fn with_env_slug(mut self, env_slug: impl Into<String>) -> Self {
        self.env_slug = Some(env_slug.into());
        self
    }

    /// Overrides the [`OutboundCaller`] forwarded to [`OutboundPolicy`].
    #[must_use]
    pub const fn with_caller(mut self, caller: OutboundCaller) -> Self {
        self.caller = caller;
        self
    }

    /// Configures the local mock listening port for desktop loop prevention.
    #[must_use]
    pub fn with_local_mock_port(mut self, port: impl Into<Option<u16>>) -> Self {
        self.local_mock_port = port.into();
        self
    }

    /// Supplies in-memory `.proto` sources compiled for gRPC `ApiCall` steps.
    #[must_use]
    pub fn with_proto_sources(mut self, proto_sources: BTreeMap<String, String>) -> Self {
        self.proto_sources = proto_sources;
        self
    }

    /// Configures an optional SQLite workspace root directory.
    #[must_use]
    pub fn with_sqlite_root(mut self, sqlite_root: impl Into<PathBuf>) -> Self {
        self.sqlite_root = Some(sqlite_root.into());
        self
    }

    /// Sets max SQL pool connections per datasource (clamped to `1..=32`).
    #[must_use]
    pub const fn with_max_bank_connections(mut self, max_connections: u32) -> Self {
        self.max_bank_connections = clamp_pool_max_connections(max_connections);
        self
    }

    /// Sets default per-step timeout in milliseconds.
    #[must_use]
    pub const fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = if timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self
    }

    /// Attaches a cancellation watch receiver.
    #[must_use]
    pub fn with_cancel_rx(mut self, cancel_rx: watch::Receiver<bool>) -> Self {
        self.cancel_rx = Some(cancel_rx);
        self
    }

    /// Enables or disables persistent writeback of Bank set mutations (Mock mode always sets `false`).
    #[must_use]
    pub const fn with_allow_persistent_writeback(mut self, allow: bool) -> Self {
        self.allow_persistent_writeback = allow;
        self
    }
}

/// Execution outcome of a single scenario step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepExecutionOutcome {
    /// Step identifier from [`ScenarioStepSpec::id`].
    pub step_id: String,
    /// Scenario phase during which this step ran.
    pub phase: ScenarioPhase,
    /// Step execution kind.
    pub kind: ScenarioStepKind,
    /// Human-readable step target (`api_key`, `operation_key`, `var_name`, or `"delay"`).
    pub target: String,
    /// Whether the step and all its assertions passed.
    pub passed: bool,
    /// End-to-end step wall-clock duration in milliseconds.
    pub duration_ms: f64,
    /// HTTP/WS status code when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Numeric gRPC status code when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_status: Option<i32>,
    /// Outbound payload bytes sent.
    #[serde(default)]
    pub bytes_sent: u64,
    /// Inbound payload bytes received.
    #[serde(default)]
    pub bytes_received: u64,
    /// Per-assertion evaluation outcomes.
    #[serde(default)]
    pub assertions: Vec<AssertionOutcome>,
    /// Non-secret variables extracted or assigned during this step.
    #[serde(default)]
    pub extracted_vars: BTreeMap<String, Value>,
    /// Persistent variable mutations collected when `allow_persistent_writeback` is enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captured_mutations: Vec<CapturedVarMutation>,
    /// Scrubbed bilingual error if step execution failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BilingualError>,
}

/// Aggregated report produced by [`ScenarioExecutor::run_scenario`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioExecutionReport {
    /// Executed scenario identifier.
    pub scenario_id: String,
    /// Executed scenario display name.
    pub scenario_name: String,
    /// Active environment slug resolved for this run.
    pub env_slug: String,
    /// Whether all three phases succeeded with zero failed assertions or errors.
    pub passed: bool,
    /// Total scenario wall-clock duration in milliseconds.
    pub duration_ms: f64,
    /// Outcomes for `setup_steps`.
    #[serde(default)]
    pub setup_results: Vec<StepExecutionOutcome>,
    /// Outcomes for `main_steps`.
    #[serde(default)]
    pub main_results: Vec<StepExecutionOutcome>,
    /// Outcomes for `teardown_steps`.
    #[serde(default)]
    pub teardown_results: Vec<StepExecutionOutcome>,
    /// Final non-secret variables after execution (secrets are always stripped).
    #[serde(default)]
    pub final_vars: BTreeMap<String, Value>,
    /// Total number of failed declarative assertions across all phases.
    #[serde(default)]
    pub failed_assertions: usize,
    /// First scrubbed bilingual error encountered, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BilingualError>,
    /// Deduplicated sorted `BankOp` keys present in `main_steps` and referenced API pre/post steps.
    #[serde(default)]
    pub main_bank_ops: Vec<String>,
    /// Non-secret persistent mutations collected when `ScenarioRunConfig::allow_persistent_writeback`
    /// is enabled in a single-run non-load context. `ScenarioExecutor` never mutates
    /// `self.config.project.bank.sets` in place; callers must apply these via
    /// `apply_mutations_to_sets`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persistent_mutations: Vec<CapturedVarMutation>,
}

#[derive(Debug, Default)]
struct SecretTracker {
    /// Flat/env/legacy secret key names returned by `init_env` / `init_variables` for error scrubbing.
    keys: HashSet<String>,
    /// Scoped `(scope, key)` pairs preventing cross-set false positives in `filter_mutations` and `strip_final_vars`.
    /// `scope` is a bank set slug (e.g. `"uat"`, `"global"`), `"env"`, or `""` for flat scenario-local vars.
    scoped_secret_keys: HashSet<(String, String)>,
    values: Vec<String>,
}

impl SecretTracker {
    fn from_project_and_vars(
        project: &SimMockProjectEnvelope,
        active_env_slug: &str,
        vars: &BTreeMap<String, Value>,
        extra_keys: Option<&HashSet<String>>,
    ) -> Self {
        let mut tracker = Self::default();
        if let Some(extra) = extra_keys {
            for k in extra {
                tracker.keys.insert(k.clone());
                tracker
                    .scoped_secret_keys
                    .insert((String::new(), k.clone()));
            }
        }

        for set in &project.bank.sets {
            for bank_var in &set.variables {
                if bank_var.is_secret {
                    let symbol = bank_var_symbol(bank_var);
                    tracker.register_scoped_secret_key(&set.slug, symbol.to_owned(), None);
                    tracker.register_scoped_secret_key(&set.slug, bank_var.key.clone(), None);
                    if set.slug == "global"
                        && !project.bank.sets.iter().any(|s| s.slug == symbol)
                    {
                        tracker
                            .scoped_secret_keys
                            .insert((String::new(), symbol.to_owned()));
                    }
                    if let Some(Value::Object(set_map)) = vars.get(&set.slug) {
                        for k in [symbol, bank_var.key.as_str()] {
                            if let Some(Value::String(s)) = set_map.get(k) {
                                if !s.is_empty() {
                                    tracker.values.push(s.clone());
                                }
                            }
                        }
                    }
                    if set.slug == "global" {
                        if let Some(Value::String(s)) = vars.get(symbol) {
                            if !s.is_empty() {
                                tracker.values.push(s.clone());
                            }
                        }
                    }
                }
            }
        }

        if let Some(env) = project
            .environments
            .iter()
            .find(|e| e.slug == active_env_slug)
        {
            for ev in &env.variables {
                if ev.is_secret {
                    tracker.register_scoped_secret_key("env", ev.key.clone(), None);
                }
            }
        }

        for (scope, key) in &tracker.scoped_secret_keys {
            if scope.is_empty() || scope == "env" {
                if let Some(Value::String(s)) = vars.get(key) {
                    if !s.is_empty() {
                        tracker.values.push(s.clone());
                    }
                }
            }
        }
        tracker.normalize_values();
        tracker
    }

    fn normalize_values(&mut self) {
        self.values.retain(|s| !s.is_empty());
        self.values
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        self.values.dedup();
    }

    fn register_secret_key(&mut self, key: String, value: Option<&str>) {
        self.keys.insert(key.clone());
        self.scoped_secret_keys.insert((String::new(), key));
        if let Some(v) = value.filter(|s| !s.is_empty()) {
            self.values.push(v.to_owned());
            self.normalize_values();
        }
    }

    fn register_scoped_secret_key(&mut self, scope: &str, key: String, value: Option<&str>) {
        self.keys.insert(key.clone());
        self.scoped_secret_keys.insert((scope.to_owned(), key));
        if let Some(v) = value.filter(|s| !s.is_empty()) {
            self.values.push(v.to_owned());
            self.normalize_values();
        }
    }

    fn is_scoped_secret(&self, scope: &str, key: &str) -> bool {
        self.scoped_secret_keys
            .contains(&(scope.to_owned(), key.to_owned()))
    }

    fn value_contains_secret(&self, val: &Value) -> bool {
        if self.values.is_empty() {
            return false;
        }
        match val {
            Value::String(s) => self.values.iter().any(|secret| s.contains(secret)),
            Value::Array(items) => items.iter().any(|item| self.value_contains_secret(item)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                self.values.iter().any(|secret| k.contains(secret)) || self.value_contains_secret(v)
            }),
            _ => false,
        }
    }

    fn scrub_text(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in &self.values {
            out = error::scrub_secret(&out, Some(secret));
        }
        out
    }

    fn scrub_error(&self, mut err: BilingualError) -> BilingualError {
        err.zh = self.scrub_text(&err.zh);
        err.en = error::sanitize_ascii(&self.scrub_text(&err.en));
        err
    }

    fn scrub_json(&self, val: Value) -> Value {
        if self.values.is_empty() {
            return val;
        }
        match val {
            Value::String(s) => Value::String(self.scrub_text(&s)),
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|v| self.scrub_json(v)).collect())
            }
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| (self.scrub_text(&k), self.scrub_json(v)))
                    .collect(),
            ),
            other => other,
        }
    }

    fn scrub_assertions(&self, outcomes: &mut [AssertionOutcome]) {
        if self.values.is_empty() {
            return;
        }
        for outcome in outcomes {
            outcome.message_zh = self.scrub_text(&outcome.message_zh);
            outcome.message_en = error::sanitize_ascii(&self.scrub_text(&outcome.message_en));
            if let Some(expected) = outcome.expected.take() {
                outcome.expected = Some(self.scrub_json(expected));
            }
            if let Some(actual) = outcome.actual.take() {
                outcome.actual = Some(self.scrub_json(actual));
            }
        }
    }

    fn filter_extracted(&mut self, extracted: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
        let mut safe = BTreeMap::new();
        for (k, v) in extracted {
            if self.is_scoped_secret("", &k) {
                if let Value::String(s) = &v {
                    self.register_secret_key(k, Some(s));
                }
                continue;
            }
            if self.value_contains_secret(&v) {
                self.keys.insert(k.clone());
                self.scoped_secret_keys.insert((String::new(), k));
                continue;
            }
            safe.insert(k, v);
        }
        safe
    }

    fn strip_secret_value(&self, val: &Value) -> Option<Value> {
        match val {
            Value::Object(map) => {
                let mut clean = Map::new();
                for (k, v) in map {
                    if self.values.iter().any(|s| k.contains(s)) {
                        continue;
                    }
                    if let Some(filtered) = self.strip_secret_value(v) {
                        clean.insert(k.clone(), filtered);
                    }
                }
                Some(Value::Object(clean))
            }
            other => (!self.value_contains_secret(other)).then(|| other.clone()),
        }
    }

    fn strip_final_vars(&self, vars: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
        let mut safe = BTreeMap::new();
        for (k, v) in vars {
            if self.is_scoped_secret("", k) || self.values.iter().any(|s| k.contains(s)) {
                continue;
            }
            if let Value::Object(set_map) = v {
                let mut clean = Map::new();
                for (inner_k, inner_v) in set_map {
                    if self.is_scoped_secret(k, inner_k)
                        || self.values.iter().any(|s| inner_k.contains(s))
                    {
                        continue;
                    }
                    if let Some(filtered) = self.strip_secret_value(inner_v) {
                        clean.insert(inner_k.clone(), filtered);
                    }
                }
                safe.insert(k.clone(), Value::Object(clean));
            } else if let Some(filtered) = self.strip_secret_value(v) {
                safe.insert(k.clone(), filtered);
            }
        }
        safe
    }

    fn filter_mutations(&self, mutations: Vec<CapturedVarMutation>) -> Vec<CapturedVarMutation> {
        mutations
            .into_iter()
            .filter(|m| {
                !self.is_scoped_secret(&m.target_set_slug, &m.key)
                    && !self.value_contains_secret(&m.value)
            })
            .collect()
    }
}

/// Unified three-phase scenario executor supporting all five wire protocols and Data Bank steps.
pub struct ScenarioExecutor {
    config: ScenarioRunConfig,
    active_env_slug: String,
    bank_manager: Arc<BankConnectorManager>,
    proto_registry: Option<Arc<DynamicProtoRegistry>>,
    http_client: RunnerHttpClient,
    graphql_client: GraphQlClient,
    sse_client: SseClient,
    ws_client: WsClient,
    grpc_client: GrpcClient,
}

impl fmt::Debug for ScenarioExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScenarioExecutor")
            .field("active_env_slug", &self.active_env_slug)
            .field("has_proto_registry", &self.proto_registry.is_some())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ScenarioExecutor {
    /// Builds a [`ScenarioExecutor`], validating environment selection and compiling `.proto` sources.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if an explicit `env_slug` does not exist in the project or if
    /// compiling `proto_sources` fails.
    pub async fn build(config: ScenarioRunConfig) -> Result<Self, BilingualError> {
        let active_env_slug = resolve_active_env_slug(&config.project, config.env_slug.as_deref())?;

        let proto_registry = if config.proto_sources.is_empty() {
            None
        } else {
            let sources = config.proto_sources.clone();
            let compiled = tokio::task::spawn_blocking(move || {
                let entry_keys: Vec<&str> = sources.keys().map(String::as_str).collect();
                DynamicProtoRegistry::from_proto_sources(&entry_keys, &sources)
            })
            .await
            .map_err(|err| {
                let detail = err.to_string();
                error::proto_compile_failed(
                    format!("Proto 编译后台任务失败：{detail}"),
                    format!(
                        "proto compilation worker task failed: {}",
                        error::sanitize_ascii(&detail)
                    ),
                )
            })??;
            Some(Arc::new(compiled))
        };

        let bank_cfg = BankConnectorConfig::new(
            Arc::clone(&config.outbound_policy),
            Arc::clone(&config.secret_provider),
        )
        .with_caller(config.caller)
        .with_local_mock_port(config.local_mock_port)
        .with_max_connections_per_pool(clamp_pool_max_connections(config.max_bank_connections))
        .with_default_timeout_ms(config.default_timeout_ms)
        .with_sqlite_root(config.sqlite_root.clone());

        let bank_manager = Arc::new(BankConnectorManager::new(bank_cfg));
        let http_client = RunnerHttpClient::new(Arc::clone(&config.outbound_policy), config.caller)
            .with_local_mock_port(config.local_mock_port);
        let graphql_client = GraphQlClient::from_http_client(http_client.clone());
        let sse_client = SseClient::from_http_client(http_client.clone());
        let ws_client = WsClient::new(Arc::clone(&config.outbound_policy), config.caller)
            .with_local_mock_port(config.local_mock_port);
        let grpc_client = GrpcClient::new(Arc::clone(&config.outbound_policy), config.caller)
            .with_local_mock_port(config.local_mock_port);

        Ok(Self {
            config,
            active_env_slug,
            bank_manager,
            proto_registry,
            http_client,
            graphql_client,
            sse_client,
            ws_client,
            grpc_client,
        })
    }

    /// Returns the runtime configuration used by this executor.
    #[must_use]
    pub const fn config(&self) -> &ScenarioRunConfig {
        &self.config
    }

    /// Returns the resolved active environment slug (empty when the project defines no environments).
    #[must_use]
    pub fn active_env_slug(&self) -> &str {
        &self.active_env_slug
    }

    /// Returns a reference to the underlying [`BankConnectorManager`].
    #[must_use]
    pub const fn bank_manager(&self) -> &Arc<BankConnectorManager> {
        &self.bank_manager
    }

    /// Returns the compiled [`DynamicProtoRegistry`], if any `.proto` sources were supplied.
    #[must_use]
    pub fn proto_registry(&self) -> Option<&Arc<DynamicProtoRegistry>> {
        self.proto_registry.as_ref()
    }

    /// Resolves active environment variables into an isolated `env` map (never mixed into `vars`)
    /// along with secret keys belonging to that environment.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if [`SecretProvider::get_secret`] fails.
    pub async fn init_env(&self) -> Result<(BTreeMap<String, Value>, HashSet<String>), BilingualError> {
        let mut tracker = SecretTracker::default();
        let env_map = self.init_env_with_tracker(&mut tracker).await?;
        let env_btree = env_map.into_iter().collect();
        Ok((env_btree, tracker.keys))
    }

    async fn init_env_with_tracker(
        &self,
        tracker: &mut SecretTracker,
    ) -> Result<Map<String, Value>, BilingualError> {
        let mut env_map = Map::new();
        if let Some(env) = self.active_env() {
            for env_var in &env.variables {
                if env_var.is_secret {
                    tracker.register_scoped_secret_key("env", env_var.key.clone(), None);
                    let secret_ref = env_secret_ref(
                        &self.config.domain,
                        Some(&self.config.project.project.code),
                        &env.slug,
                        &env_var.key,
                    );
                    let resolved = self
                        .config
                        .secret_provider
                        .get_secret(&secret_ref)
                        .await
                        .map_err(|err| tracker.scrub_error(err))?;
                    if let Some(secret) = resolved {
                        tracker.register_scoped_secret_key(
                            "env",
                            env_var.key.clone(),
                            Some(&secret),
                        );
                        env_map.insert(env_var.key.clone(), Value::String(secret));
                    }
                } else if let Some(val) = &env_var.default_value {
                    env_map.insert(env_var.key.clone(), Value::String(val.clone()));
                }
            }
        }
        Ok(env_map)
    }

    /// Resolves initial Bank set and scenario variables (isolated from `env.*`) plus tracked secret names.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if [`SecretProvider::get_secret`] fails.
    pub async fn init_variables(
        &self,
        scenario: &ScenarioSpec,
    ) -> Result<(BTreeMap<String, Value>, HashSet<String>), BilingualError> {
        let (vars, tracker) = self.init_variables_with_tracker(scenario).await?;
        Ok((vars, tracker.keys))
    }

    async fn init_variables_with_tracker(
        &self,
        scenario: &ScenarioSpec,
    ) -> Result<(BTreeMap<String, Value>, SecretTracker), BilingualError> {
        let mut vars = BTreeMap::new();
        let mut tracker = SecretTracker::default();

        // 1. Named Data Bank variable sets (populated under `vars.<set_slug>.<name>`).
        // Non-colliding `"global"` symbols are mirrored flat for legacy Golden Test compatibility.
        for set in &self.config.project.bank.sets {
            let mut set_obj = Map::new();
            for bank_var in &set.variables {
                let symbol = bank_var_symbol(bank_var).to_owned();
                if bank_var.is_secret {
                    tracker.register_scoped_secret_key(&set.slug, symbol.clone(), None);
                    tracker.register_scoped_secret_key(&set.slug, bank_var.key.clone(), None);
                    if set.slug == "global"
                        && !self
                            .config
                            .project
                            .bank
                            .sets
                            .iter()
                            .any(|s| s.slug == symbol)
                    {
                        tracker
                            .scoped_secret_keys
                            .insert((String::new(), symbol.clone()));
                    }
                    let canonical_ref = bank_set_secret_ref(
                        &self.config.domain,
                        Some(&self.config.project.project.code),
                        &set.slug,
                        &bank_var.key,
                    );
                    let resolved = self
                        .config
                        .secret_provider
                        .get_secret(&canonical_ref)
                        .await
                        .map_err(|err| tracker.scrub_error(err))?;
                    if let Some(secret) = resolved {
                        tracker.register_scoped_secret_key(
                            &set.slug,
                            symbol.clone(),
                            Some(&secret),
                        );
                        set_obj.insert(symbol.clone(), Value::String(secret.clone()));
                        if set.slug == "global"
                            && !self
                                .config
                                .project
                                .bank
                                .sets
                                .iter()
                                .any(|s| s.slug == symbol)
                        {
                            vars.insert(symbol, Value::String(secret));
                        }
                    }
                } else if let Some(val) = &bank_var.value {
                    set_obj.insert(symbol.clone(), Value::String(val.clone()));
                    if set.slug == "global"
                        && !self
                            .config
                            .project
                            .bank
                            .sets
                            .iter()
                            .any(|s| s.slug == symbol)
                    {
                        vars.insert(symbol, Value::String(val.clone()));
                    }
                }
            }
            vars.insert(set.slug.clone(), Value::Object(set_obj));
        }

        // 2. Scenario-scoped variables (highest initial precedence inside `vars.*`)
        for (k, v) in &scenario.variables {
            if tracker.value_contains_secret(v) {
                tracker.keys.insert(k.clone());
                tracker
                    .scoped_secret_keys
                    .insert((String::new(), k.clone()));
            }
            vars.insert(k.clone(), v.clone());
        }

        Ok((vars, tracker))
    }

    /// Executes an ordered slice of steps belonging to `phase` against mutable `vars`.
    ///
    /// Reusable by load-generation controllers and workers. When `phase != ScenarioPhase::Teardown`,
    /// execution honors cancellation and stops early on failure when `stop_on_failure` is `true`.
    /// For [`ScenarioPhase::Teardown`], every step is executed regardless of prior failures.
    pub async fn run_phase(
        &self,
        phase: ScenarioPhase,
        steps: &[ScenarioStepSpec],
        vars: &mut BTreeMap<String, Value>,
        extra_namespaces: &BTreeMap<String, Value>,
        stop_on_failure: bool,
    ) -> Vec<StepExecutionOutcome> {
        let mut tracker = SecretTracker::from_project_and_vars(
            &self.config.project,
            &self.active_env_slug,
            vars,
            None,
        );
        let mut owned_extra;
        let effective_extra = if extra_namespaces.contains_key("env") {
            if let Some(Value::Object(env_obj)) = extra_namespaces.get("env") {
                for (scope, key) in tracker.scoped_secret_keys.clone() {
                    if scope == "env" {
                        if let Some(Value::String(s)) = env_obj.get(&key) {
                            if !s.is_empty() {
                                tracker.register_scoped_secret_key("env", key, Some(s));
                            }
                        }
                    }
                }
            }
            extra_namespaces
        } else {
            owned_extra = extra_namespaces.clone();
            match self.init_env_with_tracker(&mut tracker).await {
                Ok(env_map) => {
                    owned_extra.insert("env".to_owned(), Value::Object(env_map));
                }
                Err(err) => {
                    let scrubbed = tracker.scrub_error(err);
                    let target = if self.active_env_slug.is_empty() {
                        "env".to_owned()
                    } else {
                        self.active_env_slug.clone()
                    };
                    let outcome = if let Some(first_step) = steps.first() {
                        failed_step_outcome(phase, first_step, target, Instant::now(), scrubbed)
                    } else {
                        StepExecutionOutcome {
                            step_id: "env_init".to_owned(),
                            phase,
                            kind: ScenarioStepKind::SetVar,
                            target,
                            passed: false,
                            duration_ms: 0.0,
                            status_code: None,
                            grpc_status: None,
                            bytes_sent: 0,
                            bytes_received: 0,
                            assertions: Vec::new(),
                            extracted_vars: BTreeMap::new(),
                            captured_mutations: Vec::new(),
                            error: Some(scrubbed),
                        }
                    };
                    return vec![outcome];
                }
            }
            &owned_extra
        };
        self.run_phase_with_tracker(
            phase,
            steps,
            vars,
            effective_extra,
            stop_on_failure,
            &mut tracker,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    fn run_phase_with_tracker<'a>(
        &'a self,
        phase: ScenarioPhase,
        steps: &'a [ScenarioStepSpec],
        vars: &'a mut BTreeMap<String, Value>,
        extra_namespaces: &'a BTreeMap<String, Value>,
        stop_on_failure: bool,
        tracker: &'a mut SecretTracker,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Vec<StepExecutionOutcome>> + Send + 'a>> {
        Box::pin(async move {
            let mut outcomes = Vec::with_capacity(steps.len());
            let enforce_cancel = phase != ScenarioPhase::Teardown;

            for step in steps {
                if enforce_cancel && self.is_cancelled() {
                    outcomes.push(aborted_step_outcome(phase, step, 0.0));
                    break;
                }

                let outcome = self
                    .execute_step(phase, step, vars, extra_namespaces, tracker, depth)
                    .await;
                let passed = outcome.passed;
                outcomes.push(outcome);

                if enforce_cancel && stop_on_failure && !passed {
                    break;
                }
            }

            outcomes
        })
    }

    /// Runs `setup_steps` -> `main_steps` -> guaranteed `teardown_steps` for `scenario_id`.
    ///
    /// Even when `setup_steps` or `main_steps` fail or are cancelled, `teardown_steps` always run
    /// to clean up external fixtures. All secret variables are stripped from `final_vars` and
    /// scrubbed from errors and assertions.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if `scenario_id` is not found in the project or initial secret
    /// lookup fails.
    pub async fn run_scenario(
        &self,
        scenario_id: &str,
    ) -> Result<ScenarioExecutionReport, BilingualError> {
        let started = Instant::now();
        let scenario = self
            .config
            .project
            .scenarios
            .iter()
            .find(|s| s.id == scenario_id)
            .ok_or_else(|| {
                error::scenario_failed(
                    format!("未找到标识为 `{scenario_id}` 的场景"),
                    format!("scenario `{}` not found", error::sanitize_ascii(scenario_id)),
                )
            })?
            .clone();

        let main_bank_ops = detect_main_bank_ops(&scenario, &self.config.project);
        let (mut vars, mut tracker) = self.init_variables_with_tracker(&scenario).await?;
        let env_map = self.init_env_with_tracker(&mut tracker).await?;
        let mut extra_namespaces = BTreeMap::new();
        extra_namespaces.insert("env".to_owned(), Value::Object(env_map));

        // Phase 1: setup_steps (stop on failure)
        let setup_results = self
            .run_phase_with_tracker(
                ScenarioPhase::Setup,
                &scenario.setup_steps,
                &mut vars,
                &extra_namespaces,
                true,
                &mut tracker,
                0,
            )
            .await;

        let setup_passed = setup_results.iter().all(|s| s.passed);

        // Phase 2: main_steps (only when setup passed; if cancelled, run_phase records abort cleanly)
        let main_results = if setup_passed {
            self.run_phase_with_tracker(
                ScenarioPhase::Main,
                &scenario.main_steps,
                &mut vars,
                &extra_namespaces,
                true,
                &mut tracker,
                0,
            )
            .await
        } else {
            Vec::new()
        };

        let cancelled_before_teardown = self.is_cancelled();

        // Phase 3: teardown_steps (ALWAYS runs even after failure or cancellation)
        let teardown_results = self
            .run_phase_with_tracker(
                ScenarioPhase::Teardown,
                &scenario.teardown_steps,
                &mut vars,
                &extra_namespaces,
                false,
                &mut tracker,
                0,
            )
            .await;

        let failed_assertions = setup_results
            .iter()
            .chain(main_results.iter())
            .chain(teardown_results.iter())
            .map(|s| s.assertions.iter().filter(|a| !a.passed).count())
            .sum();

        let first_error = setup_results
            .iter()
            .chain(main_results.iter())
            .chain(teardown_results.iter())
            .find_map(|s| s.error.clone());

        let all_steps_passed = setup_results
            .iter()
            .chain(main_results.iter())
            .chain(teardown_results.iter())
            .all(|s| s.passed);

        let top_error = if let Some(err) = first_error {
            Some(tracker.scrub_error(err))
        } else if failed_assertions > 0 {
            Some(error::assertion_failed(
                format!("场景 `{}` 有 {failed_assertions} 条断言失败", scenario.id),
                format!(
                    "scenario `{}` failed {failed_assertions} assertion(s)",
                    error::sanitize_ascii(&scenario.id)
                ),
            ))
        } else if cancelled_before_teardown
            && (!all_steps_passed
                || !scenario.setup_steps.is_empty()
                || !scenario.main_steps.is_empty())
        {
            Some(error::load_aborted(
                "场景执行已取消",
                "scenario execution cancelled",
            ))
        } else {
            None
        };

        let passed = all_steps_passed && failed_assertions == 0 && top_error.is_none();
        let final_vars = tracker.strip_final_vars(&vars);
        let persistent_mutations = setup_results
            .iter()
            .chain(main_results.iter())
            .chain(teardown_results.iter())
            .flat_map(|s| s.captured_mutations.iter().cloned())
            .collect();

        Ok(ScenarioExecutionReport {
            scenario_id: scenario.id,
            scenario_name: scenario.name,
            env_slug: self.active_env_slug.clone(),
            passed,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            setup_results,
            main_results,
            teardown_results,
            final_vars,
            failed_assertions,
            error: top_error,
            main_bank_ops,
            persistent_mutations,
        })
    }

    /// Gracefully closes all pooled Data Bank connections owned by this executor.
    pub async fn close(&self) {
        self.bank_manager.close_all().await;
    }

    fn active_env(&self) -> Option<&EnvironmentSpec> {
        self.config
            .project
            .environments
            .iter()
            .find(|e| e.slug == self.active_env_slug)
    }

    fn is_cancelled(&self) -> bool {
        self.config
            .cancel_rx
            .as_ref()
            .is_some_and(|rx| *rx.borrow())
    }

    const fn effective_timeout_ms(&self) -> u64 {
        if self.config.default_timeout_ms == 0 {
            DEFAULT_HTTP_TIMEOUT_MS
        } else {
            self.config.default_timeout_ms
        }
    }

    fn faker_locale(&self) -> Option<&str> {
        let locale = self.config.project.project.faker_locale.trim();
        if locale.is_empty() {
            None
        } else {
            Some(locale)
        }
    }

    fn build_template_engine_with_http(&self) -> TemplateEngine {
        let runner_http = RunnerHttpClient::new(
            Arc::clone(&self.config.outbound_policy),
            OutboundCaller::TemplateHttpFn,
        )
        .with_local_mock_port(self.config.local_mock_port);
        let mut guarded_http = GuardedHttpClient::new(
            Arc::clone(&self.config.outbound_policy),
            Arc::new(RunnerHttpTransport::new(runner_http)),
            OutboundCaller::TemplateHttpFn,
        );
        if let Some(port) = self.config.local_mock_port {
            guarded_http = guarded_http.with_local_mock_port(port);
        }
        TemplateEngine::new()
            .with_locale(self.faker_locale())
            .with_http_client(guarded_http)
    }

    async fn render_text_ctx(&self, raw: &str, ctx: &Value) -> Result<String, BilingualError> {
        if !raw.contains("${") {
            return Ok(raw.to_owned());
        }
        if raw.contains("http_") {
            let engine = self.build_template_engine_with_http();
            let raw_owned = raw.to_owned();
            let ctx_owned = ctx.clone();
            return tokio::task::spawn_blocking(move || {
                let mut engine = engine;
                let expanded_ctx =
                    engine.expand_context_vars(&ctx_owned, VarExpandOptions::default())?;
                engine.render_text(&raw_owned, &expanded_ctx)
            })
            .await
            .map_err(|err| {
                let detail = err.to_string();
                error::scenario_failed(
                    format!("模板渲染任务异常：{detail}"),
                    format!(
                        "template rendering task failed: {}",
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
        }
        let mut engine = TemplateEngine::new().with_locale(self.faker_locale());
        let expanded_ctx = engine.expand_context_vars(ctx, VarExpandOptions::default())?;
        engine.render_text(raw, &expanded_ctx)
    }

    async fn render_json_ctx(&self, template: &Value, ctx: &Value) -> Result<Value, BilingualError> {
        if json_may_call_http_fn(template) {
            let engine = self.build_template_engine_with_http();
            let tmpl_owned = template.clone();
            let ctx_owned = ctx.clone();
            return tokio::task::spawn_blocking(move || {
                let mut engine = engine;
                let expanded_ctx =
                    engine.expand_context_vars(&ctx_owned, VarExpandOptions::default())?;
                engine.render_json(&tmpl_owned, &expanded_ctx)
            })
            .await
            .map_err(|err| {
                let detail = err.to_string();
                error::scenario_failed(
                    format!("模板渲染任务异常：{detail}"),
                    format!(
                        "template rendering task failed: {}",
                        error::sanitize_ascii(&detail)
                    ),
                )
            })?;
        }
        let mut engine = TemplateEngine::new().with_locale(self.faker_locale());
        let expanded_ctx = engine.expand_context_vars(ctx, VarExpandOptions::default())?;
        engine.render_json(template, &expanded_ctx)
    }

    async fn render_body_template(
        &self,
        raw: &str,
        ctx: &Value,
    ) -> Result<String, BilingualError> {
        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
            if json_needs_template_render(&parsed) {
                let rendered = self.render_json_ctx(&parsed, ctx).await?;
                return serde_json::to_string(&rendered).map_err(|err| {
                    let detail = err.to_string();
                    error::protocol_error(
                        format!("序列化渲染后请求体失败：{detail}"),
                        format!(
                            "failed to serialize rendered request body: {}",
                            error::sanitize_ascii(&detail)
                        ),
                    )
                });
            }
            return Ok(raw.to_owned());
        }
        self.render_text_ctx(raw, ctx).await
    }

    async fn race_cancel<T, F>(
        &self,
        phase: ScenarioPhase,
        fut: F,
    ) -> Result<T, BilingualError>
    where
        F: Future<Output = Result<T, BilingualError>>,
    {
        if phase == ScenarioPhase::Teardown {
            return fut.await;
        }
        let Some(mut cancel_rx) = self.config.cancel_rx.clone() else {
            return fut.await;
        };
        if *cancel_rx.borrow() {
            return Err(error::load_aborted(
                "步骤执行前已被取消",
                "step cancelled before execution",
            ));
        }
        tokio::select! {
            biased;
            () = wait_for_cancel(&mut cancel_rx) => Err(error::load_aborted(
                "步骤执行过程中被取消",
                "step cancelled during execution",
            )),
            res = fut => res,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_step<'a>(
        &'a self,
        phase: ScenarioPhase,
        step: &'a ScenarioStepSpec,
        vars: &'a mut BTreeMap<String, Value>,
        extra_namespaces: &'a BTreeMap<String, Value>,
        tracker: &'a mut SecretTracker,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = StepExecutionOutcome> + Send + 'a>> {
        Box::pin(async move {
            let started = Instant::now();
            match step.kind {
                ScenarioStepKind::ApiCall => {
                    self.execute_api_call_step(phase, step, vars, extra_namespaces, tracker, depth, started)
                        .await
                }
                ScenarioStepKind::BankOp => {
                    self.execute_bank_op_step(phase, step, vars, extra_namespaces, tracker, started)
                        .await
                }
                ScenarioStepKind::SetVar => {
                    self.execute_set_var_step(phase, step, vars, extra_namespaces, tracker, started)
                        .await
                }
                ScenarioStepKind::Delay => self.execute_delay_step(phase, step, started).await,
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_api_call_step(
        &self,
        phase: ScenarioPhase,
        step: &ScenarioStepSpec,
        vars: &mut BTreeMap<String, Value>,
        extra_namespaces: &BTreeMap<String, Value>,
        tracker: &mut SecretTracker,
        depth: usize,
        started: Instant,
    ) -> StepExecutionOutcome {
        let target = step
            .api_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();

        if depth >= MAX_STEP_NESTING_DEPTH {
            let err = tracker.scrub_error(error::scenario_failed(
                format!("步骤 `{}` 超出最大嵌套深度上限（{MAX_STEP_NESTING_DEPTH}）", step.id),
                format!(
                    "step `{}` exceeded maximum pre/post nesting depth ({MAX_STEP_NESTING_DEPTH})",
                    error::sanitize_ascii(&step.id)
                ),
            ));
            return failed_step_outcome(phase, step, target, started, err);
        }

        let Some(api) = resolve_api(&self.config.project, &target).cloned() else {
            let err = tracker.scrub_error(error::scenario_failed(
                format!("未找到步骤 `{}` 引用的 API `{target}`", step.id),
                format!(
                    "API `{}` referenced by step `{}` was not found",
                    error::sanitize_ascii(&target),
                    error::sanitize_ascii(&step.id)
                ),
            ));
            return failed_step_outcome(phase, step, target, started, err);
        };

        let effective_writeback = self.config.allow_persistent_writeback
            && self.config.caller != OutboundCaller::LoadWorker;
        let mut all_mutations: Vec<CapturedVarMutation> = Vec::new();

        // 1. Run api.pre_steps (mutates vars before rendering request)
        if !api.pre_steps.is_empty() {
            let pre_outcomes = self
                .run_phase_with_tracker(
                    phase,
                    &api.pre_steps,
                    vars,
                    extra_namespaces,
                    true,
                    tracker,
                    depth + 1,
                )
                .await;
            if effective_writeback {
                for po in &pre_outcomes {
                    all_mutations.extend(po.captured_mutations.iter().cloned());
                }
            }
            if let Some(failed_pre) = pre_outcomes.into_iter().find(|o| !o.passed) {
                let err = failed_pre.error.unwrap_or_else(|| {
                    error::scenario_failed(
                        format!("API `{target}` 前置步骤 `{}` 失败", failed_pre.step_id),
                        format!(
                            "pre-step `{}` failed for API `{}`",
                            error::sanitize_ascii(&failed_pre.step_id),
                            error::sanitize_ascii(&target)
                        ),
                    )
                });
                let mut outcome =
                    failed_step_outcome(phase, step, target, started, tracker.scrub_error(err));
                outcome.captured_mutations = tracker.filter_mutations(all_mutations);
                return outcome;
            }
        }

        // 2. Render headers & body against current context
        let ctx = build_template_context(vars, extra_namespaces);
        let headers = match self.render_headers(&ctx).await {
            Ok(h) => h,
            Err(err) => {
                let mut outcome =
                    failed_step_outcome(phase, step, target, started, tracker.scrub_error(err));
                outcome.captured_mutations = tracker.filter_mutations(all_mutations);
                return outcome;
            }
        };

        let rendered_body = match step.override_body.as_deref() {
            Some(raw) => match self.render_body_template(raw, &ctx).await {
                Ok(rendered) => Some(rendered),
                Err(err) => {
                    let mut outcome = failed_step_outcome(
                        phase,
                        step,
                        target,
                        started,
                        tracker.scrub_error(err),
                    );
                    outcome.captured_mutations = tracker.filter_mutations(all_mutations);
                    return outcome;
                }
            },
            None => None,
        };

        // 3. Dispatch protocol client
        let runtime_env = extra_namespaces.get("env").and_then(Value::as_object);
        let dispatch_res = self
            .dispatch_api_protocol(phase, &api, runtime_env, vars, &ctx, headers, rendered_body)
            .await;

        let (view, bytes_sent, bytes_received) = match dispatch_res {
            Ok(tuple) => tuple,
            Err(err) => {
                let mut outcome =
                    failed_step_outcome(phase, step, target, started, tracker.scrub_error(err));
                outcome.captured_mutations = tracker.filter_mutations(all_mutations);
                return outcome;
            }
        };

        // 4. Evaluate variable extractions (honoring `target_set_slug`; `None` stays scenario-local).
        let mut raw_extracted = BTreeMap::new();
        let mut step_mutations = Vec::new();
        for rule in &step.extract {
            let ext = match evaluate_extract_rules(std::slice::from_ref(rule), &view) {
                Ok(ext) => ext,
                Err(err) => {
                    all_mutations.extend(step_mutations);
                    return StepExecutionOutcome {
                        step_id: step.id.clone(),
                        phase,
                        kind: step.kind,
                        target,
                        passed: false,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        status_code: view.status_code,
                        grpc_status: view.grpc_status,
                        bytes_sent,
                        bytes_received,
                        assertions: Vec::new(),
                        extracted_vars: BTreeMap::new(),
                        captured_mutations: tracker.filter_mutations(all_mutations),
                        error: Some(tracker.scrub_error(err)),
                    };
                }
            };
            for (k, v) in ext {
                apply_var_mutation(vars, rule.target_set_slug.as_deref(), &k, v.clone());
                raw_extracted.insert(k.clone(), v.clone());
                if effective_writeback {
                    if let Some(slug) = rule
                        .target_set_slug
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        step_mutations.push(CapturedVarMutation {
                            target_set_slug: slug.to_owned(),
                            key: k,
                            value: v,
                        });
                    }
                }
            }
        }
        let safe_extracted = tracker.filter_extracted(raw_extracted);
        all_mutations.extend(step_mutations);
        let safe_mutations = tracker.filter_mutations(all_mutations);

        // 5. Evaluate declarative assertions (api.assertions + step.assertions)
        let assert_ctx = build_template_context(vars, extra_namespaces);
        let mut combined_specs = Vec::with_capacity(api.assertions.len() + step.assertions.len());
        combined_specs.extend(api.assertions.iter().cloned());
        combined_specs.extend(step.assertions.iter().cloned());

        let mut engine = TemplateEngine::new().with_locale(self.faker_locale());
        let assert_ctx = match engine.expand_context_vars(&assert_ctx, VarExpandOptions::default())
        {
            Ok(expanded) => expanded,
            Err(err) => {
                return StepExecutionOutcome {
                    step_id: step.id.clone(),
                    phase,
                    kind: step.kind,
                    target,
                    passed: false,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    status_code: view.status_code,
                    grpc_status: view.grpc_status,
                    bytes_sent,
                    bytes_received,
                    assertions: Vec::new(),
                    extracted_vars: safe_extracted,
                    captured_mutations: safe_mutations,
                    error: Some(tracker.scrub_error(err)),
                };
            }
        };
        let mut assertions = match evaluate_assertions(&combined_specs, &view, &mut engine, &assert_ctx)
        {
            Ok(outcomes) => outcomes,
            Err(err) => {
                return StepExecutionOutcome {
                    step_id: step.id.clone(),
                    phase,
                    kind: step.kind,
                    target,
                    passed: false,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    status_code: view.status_code,
                    grpc_status: view.grpc_status,
                    bytes_sent,
                    bytes_received,
                    assertions: Vec::new(),
                    extracted_vars: safe_extracted,
                    captured_mutations: safe_mutations,
                    error: Some(tracker.scrub_error(err)),
                };
            }
        };
        tracker.scrub_assertions(&mut assertions);

        let mut passed = assertions.iter().all(|a| a.passed);
        let mut step_error = None;
        let mut all_mutations = safe_mutations;

        // 6. Run api.post_steps
        if !api.post_steps.is_empty() {
            let post_outcomes = self
                .run_phase_with_tracker(
                    phase,
                    &api.post_steps,
                    vars,
                    extra_namespaces,
                    true,
                    tracker,
                    depth + 1,
                )
                .await;
            if effective_writeback {
                for po in &post_outcomes {
                    all_mutations.extend(po.captured_mutations.iter().cloned());
                }
            }
            if let Some(failed_post) = post_outcomes.into_iter().find(|o| !o.passed) {
                passed = false;
                step_error = Some(tracker.scrub_error(failed_post.error.unwrap_or_else(|| {
                    error::scenario_failed(
                        format!("API `{target}` 后置步骤 `{}` 失败", failed_post.step_id),
                        format!(
                            "post-step `{}` failed for API `{}`",
                            error::sanitize_ascii(&failed_post.step_id),
                            error::sanitize_ascii(&target)
                        ),
                    )
                })));
            }
        }

        StepExecutionOutcome {
            step_id: step.id.clone(),
            phase,
            kind: step.kind,
            target,
            passed,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            status_code: view.status_code,
            grpc_status: view.grpc_status,
            bytes_sent,
            bytes_received,
            assertions,
            extracted_vars: safe_extracted,
            captured_mutations: all_mutations,
            error: step_error,
        }
    }

    async fn render_headers(&self, ctx: &Value) -> Result<BTreeMap<String, String>, BilingualError> {
        let mut headers = BTreeMap::new();
        for (k, v) in &self.config.project.project.global_headers {
            let rendered_key = self.render_text_ctx(k, ctx).await?;
            if rendered_key.trim().is_empty() {
                continue;
            }
            let rendered_val = self.render_text_ctx(v, ctx).await?;
            headers.insert(rendered_key, rendered_val);
        }
        Ok(headers)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_api_protocol(
        &self,
        phase: ScenarioPhase,
        api: &ApiSpec,
        env: Option<&Map<String, Value>>,
        vars: &BTreeMap<String, Value>,
        ctx: &Value,
        mut headers: BTreeMap<String, String>,
        rendered_body: Option<String>,
    ) -> Result<(StepResponseView, u64, u64), BilingualError> {
        let rendered_path = self.render_text_ctx(&api.path, ctx).await?;
        let base_path = &self.config.project.project.base_path;

        match api.protocol {
            ProtocolKind::Http => {
                let url = resolve_target_url(
                    &rendered_path,
                    base_path,
                    env,
                    vars,
                    self.config.local_mock_port,
                    false,
                )?;
                let method = if api.method.trim().is_empty() {
                    "GET".to_owned()
                } else {
                    api.method.trim().to_ascii_uppercase()
                };
                if let Some(body_str) = &rendered_body {
                    let trimmed = body_str.trim();
                    if (trimmed.starts_with('{') || trimmed.starts_with('['))
                        && !headers.keys().any(|k| k.eq_ignore_ascii_case("content-type"))
                    {
                        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
                    }
                }
                let body_bytes = rendered_body.map(String::into_bytes);
                let bytes_sent = body_bytes.as_ref().map_or(0, |b| b.len() as u64);

                let mut req = RunnerHttpRequest::new(method, url);
                req.headers = headers;
                req.body = body_bytes;
                req.timeout_ms = Some(self.effective_timeout_ms());

                let resp = self
                    .race_cancel(phase, self.http_client.execute(req))
                    .await?;
                let bytes_received = resp.body.len() as u64;
                let view = StepResponseView {
                    status_code: Some(resp.status),
                    grpc_status: None,
                    latency_ms: resp.timings.total_ms,
                    headers: resp.headers.clone(),
                    body_text: resp.body_text(),
                    body_json: resp.json(),
                };
                Ok((view, bytes_sent, bytes_received))
            }
            ProtocolKind::Graphql => {
                let url = resolve_target_url(
                    &rendered_path,
                    base_path,
                    env,
                    vars,
                    self.config.local_mock_port,
                    false,
                )?;
                let (query, operation_name, variables, bytes_sent) =
                    parse_graphql_body(rendered_body.as_deref());
                let req = GraphQlClientRequest {
                    url,
                    query,
                    operation_name,
                    variables,
                    headers,
                    timeout_ms: Some(self.effective_timeout_ms()),
                };
                let resp = self
                    .race_cancel(phase, self.graphql_client.execute(req))
                    .await?;
                let bytes_received = resp.raw_body.len() as u64;
                let body_json = serde_json::from_str::<Value>(&resp.raw_body).ok();
                let view = StepResponseView {
                    status_code: Some(resp.status),
                    grpc_status: None,
                    latency_ms: resp.timings.total_ms,
                    headers: resp.headers,
                    body_text: resp.raw_body,
                    body_json,
                };
                Ok((view, bytes_sent, bytes_received))
            }
            ProtocolKind::Sse => {
                let url = resolve_target_url(
                    &rendered_path,
                    base_path,
                    env,
                    vars,
                    self.config.local_mock_port,
                    false,
                )?;
                let method = if api.method.trim().is_empty() {
                    "GET".to_owned()
                } else {
                    api.method.trim().to_ascii_uppercase()
                };
                let body_bytes = rendered_body.map(String::into_bytes);
                let bytes_sent = body_bytes.as_ref().map_or(0, |b| b.len() as u64);

                let req = SseClientRequest {
                    url,
                    method,
                    headers,
                    body: body_bytes,
                    timeout_ms: Some(self.effective_timeout_ms()),
                    max_events: None,
                    max_response_bytes: None,
                    unlimited_stream: false,
                };
                let resp = self
                    .race_cancel(phase, self.sse_client.execute(req))
                    .await?;
                let events_json = serde_json::to_value(&resp.events).map_err(|err| {
                    let detail = err.to_string();
                    error::protocol_error(
                        format!("序列化 SSE 事件数组失败：{detail}"),
                        format!(
                            "failed to serialize SSE events: {}",
                            error::sanitize_ascii(&detail)
                        ),
                    )
                })?;
                let body_text = events_json.to_string();
                let bytes_received = body_text.len() as u64;
                let view = StepResponseView {
                    status_code: Some(resp.status),
                    grpc_status: None,
                    latency_ms: resp.total_ms,
                    headers: resp.headers,
                    body_text,
                    body_json: Some(events_json),
                };
                Ok((view, bytes_sent, bytes_received))
            }
            ProtocolKind::Websocket => {
                let url = resolve_target_url(
                    &rendered_path,
                    base_path,
                    env,
                    vars,
                    self.config.local_mock_port,
                    true,
                )?;
                let outbound_frames = parse_ws_outbound_frames(rendered_body.as_deref());
                let bytes_sent = outbound_frames
                    .iter()
                    .map(|f| f.payload.len() as u64)
                    .sum();
                let expected_receive_count = Some(outbound_frames.len().max(1));

                let req = WsClientRequest {
                    url,
                    headers,
                    subprotocols: Vec::new(),
                    outbound_frames,
                    expected_receive_count,
                    timeout_ms: Some(self.effective_timeout_ms()),
                };
                let resp = self
                    .race_cancel(phase, self.ws_client.execute(req))
                    .await?;
                let frames_json = serde_json::to_value(&resp.received_frames).map_err(|err| {
                    let detail = err.to_string();
                    error::protocol_error(
                        format!("序列化 WebSocket 帧数组失败：{detail}"),
                        format!(
                            "failed to serialize WebSocket frames: {}",
                            error::sanitize_ascii(&detail)
                        ),
                    )
                })?;
                let body_text = frames_json.to_string();
                let bytes_received = body_text.len() as u64;
                let view = StepResponseView {
                    status_code: Some(resp.status_code),
                    grpc_status: None,
                    latency_ms: resp.total_ms,
                    headers: resp.response_headers,
                    body_text,
                    body_json: Some(frames_json),
                };
                Ok((view, bytes_sent, bytes_received))
            }
            ProtocolKind::Grpc => {
                let Some(registry) = &self.proto_registry else {
                    return Err(error::proto_compile_failed(
                        "执行 gRPC 步骤前未提供 .proto 定义",
                        "no .proto definitions supplied for gRPC step execution",
                    ));
                };
                let (service, method_name, call_type) = resolve_grpc_target(api, &rendered_path)?;
                let endpoint = resolve_grpc_endpoint(
                    &rendered_path,
                    env,
                    vars,
                    self.config.local_mock_port,
                )?;
                let (request_messages, bytes_sent) =
                    parse_grpc_request_messages(rendered_body.as_deref(), call_type)?;

                let req = GrpcClientRequest {
                    endpoint,
                    service,
                    method_name,
                    call_type,
                    metadata: headers,
                    request_messages,
                    timeout_ms: Some(self.effective_timeout_ms()),
                };
                let resp = self
                    .race_cancel(phase, self.grpc_client.invoke(registry, req))
                    .await?;

                let body_json = if matches!(
                    call_type,
                    GrpcCallType::Unary | GrpcCallType::ClientStreaming
                ) && resp.response_messages.len() == 1
                {
                    resp.response_messages[0].clone()
                } else {
                    Value::Array(resp.response_messages)
                };
                let body_text = body_json.to_string();
                let bytes_received = body_text.len() as u64;
                let mut combined_headers = resp.response_headers;
                combined_headers.extend(resp.response_trailers);

                let view = StepResponseView {
                    status_code: Some(resp.http_status),
                    grpc_status: Some(i32::try_from(resp.grpc_status).unwrap_or(i32::MAX)),
                    latency_ms: resp.total_ms,
                    headers: combined_headers,
                    body_text,
                    body_json: Some(body_json),
                };
                Ok((view, bytes_sent, bytes_received))
            }
        }
    }

    async fn execute_bank_op_step(
        &self,
        phase: ScenarioPhase,
        step: &ScenarioStepSpec,
        vars: &mut BTreeMap<String, Value>,
        extra_namespaces: &BTreeMap<String, Value>,
        tracker: &mut SecretTracker,
        started: Instant,
    ) -> StepExecutionOutcome {
        let op_key = step
            .operation_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();

        let op_lookup = resolve_bank_operation(
            &self.config.project.bank.sets,
            &op_key,
            step.operation_set_slug.as_deref(),
            step.target_set_slug.as_deref(),
            &step.id,
        );
        let (owning_set_slug, op) = match op_lookup {
            Ok(found) => found,
            Err(err) => {
                return failed_step_outcome(phase, step, op_key, started, tracker.scrub_error(err));
            }
        };

        let ds = if op.op_type == simmock_protocol::BankOperationType::HttpCall {
            None
        } else {
            let Some(found) = self
                .config
                .project
                .bank
                .datasources
                .iter()
                .find(|d| d.key == op.datasource_key)
            else {
                let err = tracker.scrub_error(error::scenario_failed(
                    format!(
                        "未找到操作 `{op_key}` 引用的数据源 `{}`",
                        op.datasource_key
                    ),
                    format!(
                        "datasource `{}` referenced by bank operation `{}` was not found",
                        error::sanitize_ascii(&op.datasource_key),
                        error::sanitize_ascii(&op_key)
                    ),
                ));
                return failed_step_outcome(phase, step, op_key, started, err);
            };
            Some(found)
        };

        let effective_writeback = self.config.allow_persistent_writeback
            && self.config.caller != OutboundCaller::LoadWorker;
        let mut working_sets = if effective_writeback {
            Some(self.config.project.bank.sets.clone())
        } else {
            None
        };
        let ctx = build_template_context(vars, extra_namespaces);
        let runtime_env = extra_namespaces.get("env").and_then(Value::as_object);
        let bank_res = match self
            .race_cancel(
                phase,
                self.bank_manager.execute_operation_with_sets(
                    ds,
                    op,
                    owning_set_slug,
                    &ctx,
                    &[],
                    runtime_env,
                    working_sets.as_deref_mut(),
                    effective_writeback,
                ),
            )
            .await
        {
            Ok(res) => res,
            Err(err) => {
                return failed_step_outcome(phase, step, op_key, started, tracker.scrub_error(err));
            }
        };

        let mut merged_extracted = BTreeMap::new();
        let mut step_mutations = Vec::new();
        for mutation in bank_res.captured_mutations {
            apply_var_mutation(
                vars,
                Some(&mutation.target_set_slug),
                &mutation.key,
                mutation.value.clone(),
            );
            merged_extracted.insert(mutation.key.clone(), mutation.value.clone());
            if bank_res.persistent_writeback_applied {
                step_mutations.push(mutation);
            }
        }

        let body_text = bank_res.result_json.to_string();
        let bytes_received = body_text.len() as u64;
        let view = StepResponseView {
            status_code: bank_res.http.as_ref().map(|h| h.status_code),
            grpc_status: None,
            latency_ms: bank_res.duration_ms,
            headers: bank_res
                .http
                .as_ref()
                .map(|h| h.headers.clone())
                .unwrap_or_default(),
            body_text,
            body_json: Some(bank_res.result_json),
        };

        for rule in &step.extract {
            match evaluate_extract_rules(std::slice::from_ref(rule), &view) {
                Ok(extra) => {
                    for (k, v) in extra {
                        apply_var_mutation(vars, rule.target_set_slug.as_deref(), &k, v.clone());
                        merged_extracted.insert(k.clone(), v.clone());
                        if effective_writeback {
                            if let Some(slug) = rule
                                .target_set_slug
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                step_mutations.push(CapturedVarMutation {
                                    target_set_slug: slug.to_owned(),
                                    key: k,
                                    value: v,
                                });
                            }
                        }
                    }
                }
                Err(err) => {
                    let safe_extracted = tracker.filter_extracted(merged_extracted);
                    let safe_mutations = tracker.filter_mutations(step_mutations);
                    return StepExecutionOutcome {
                        step_id: step.id.clone(),
                        phase,
                        kind: step.kind,
                        target: op_key,
                        passed: false,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        status_code: view.status_code,
                        grpc_status: None,
                        bytes_sent: 0,
                        bytes_received,
                        assertions: Vec::new(),
                        extracted_vars: safe_extracted,
                        captured_mutations: safe_mutations,
                        error: Some(tracker.scrub_error(err)),
                    };
                }
            }
        }

        let safe_extracted = tracker.filter_extracted(merged_extracted);
        let safe_mutations = tracker.filter_mutations(step_mutations);
        let assert_ctx = build_template_context(vars, extra_namespaces);
        let mut engine = TemplateEngine::new().with_locale(self.faker_locale());
        let assert_ctx = match engine.expand_context_vars(&assert_ctx, VarExpandOptions::default())
        {
            Ok(expanded) => expanded,
            Err(err) => {
                return StepExecutionOutcome {
                    step_id: step.id.clone(),
                    phase,
                    kind: step.kind,
                    target: op_key,
                    passed: false,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    status_code: view.status_code,
                    grpc_status: None,
                    bytes_sent: 0,
                    bytes_received,
                    assertions: Vec::new(),
                    extracted_vars: safe_extracted,
                    captured_mutations: safe_mutations,
                    error: Some(tracker.scrub_error(err)),
                };
            }
        };
        let mut assertions =
            match evaluate_assertions(&step.assertions, &view, &mut engine, &assert_ctx) {
                Ok(outcomes) => outcomes,
                Err(err) => {
                    return StepExecutionOutcome {
                        step_id: step.id.clone(),
                        phase,
                        kind: step.kind,
                        target: op_key,
                        passed: false,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        status_code: view.status_code,
                        grpc_status: None,
                        bytes_sent: 0,
                        bytes_received,
                        assertions: Vec::new(),
                        extracted_vars: safe_extracted,
                        captured_mutations: safe_mutations,
                        error: Some(tracker.scrub_error(err)),
                    };
                }
            };
        tracker.scrub_assertions(&mut assertions);

        let passed = assertions.iter().all(|a| a.passed);
        StepExecutionOutcome {
            step_id: step.id.clone(),
            phase,
            kind: step.kind,
            target: op_key,
            passed,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            status_code: view.status_code,
            grpc_status: None,
            bytes_sent: 0,
            bytes_received,
            assertions,
            extracted_vars: safe_extracted,
            captured_mutations: safe_mutations,
            error: None,
        }
    }

    async fn execute_set_var_step(
        &self,
        phase: ScenarioPhase,
        step: &ScenarioStepSpec,
        vars: &mut BTreeMap<String, Value>,
        extra_namespaces: &BTreeMap<String, Value>,
        tracker: &mut SecretTracker,
        started: Instant,
    ) -> StepExecutionOutcome {
        let var_name = step
            .var_name
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        if var_name.is_empty() {
            let err = error::scenario_failed(
                format!("步骤 `{}` 的变量名不能为空", step.id),
                format!(
                    "SetVar step `{}` requires a non-empty var_name",
                    error::sanitize_ascii(&step.id)
                ),
            );
            return failed_step_outcome(phase, step, var_name, started, err);
        }

        let ctx = build_template_context(vars, extra_namespaces);
        let template_val = step.value.as_ref().unwrap_or(&Value::Null);
        let rendered = match self.render_json_ctx(template_val, &ctx).await {
            Ok(val) => val,
            Err(err) => {
                return failed_step_outcome(
                    phase,
                    step,
                    var_name,
                    started,
                    tracker.scrub_error(err),
                );
            }
        };

        let effective_target_slug = step
            .target_set_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.config.set_var_default_target_global.then_some("global"));

        apply_var_mutation(vars, effective_target_slug, &var_name, rendered.clone());

        let mut single_extracted = BTreeMap::new();
        single_extracted.insert(var_name.clone(), rendered.clone());
        let safe_extracted = tracker.filter_extracted(single_extracted);
        let effective_writeback = self.config.allow_persistent_writeback
            && self.config.caller != OutboundCaller::LoadWorker;
        let safe_mutations = if effective_writeback {
            if let Some(slug) = effective_target_slug {
                tracker.filter_mutations(vec![CapturedVarMutation {
                    target_set_slug: slug.to_owned(),
                    key: var_name.clone(),
                    value: rendered.clone(),
                }])
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let mut assertions = Vec::new();
        if !step.assertions.is_empty() {
            let body_text = rendered.to_string();
            let view = StepResponseView {
                status_code: None,
                grpc_status: None,
                latency_ms: started.elapsed().as_secs_f64() * 1000.0,
                headers: BTreeMap::new(),
                body_text,
                body_json: Some(rendered),
            };
            let assert_ctx = build_template_context(vars, extra_namespaces);
            let mut engine = TemplateEngine::new().with_locale(self.faker_locale());
            let assert_ctx =
                match engine.expand_context_vars(&assert_ctx, VarExpandOptions::default()) {
                    Ok(expanded) => expanded,
                    Err(err) => {
                        return StepExecutionOutcome {
                            step_id: step.id.clone(),
                            phase,
                            kind: step.kind,
                            target: var_name,
                            passed: false,
                            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                            status_code: None,
                            grpc_status: None,
                            bytes_sent: 0,
                            bytes_received: 0,
                            assertions: Vec::new(),
                            extracted_vars: safe_extracted,
                            captured_mutations: safe_mutations,
                            error: Some(tracker.scrub_error(err)),
                        };
                    }
                };
            match evaluate_assertions(&step.assertions, &view, &mut engine, &assert_ctx) {
                Ok(mut evaluated) => {
                    tracker.scrub_assertions(&mut evaluated);
                    assertions = evaluated;
                }
                Err(err) => {
                    return StepExecutionOutcome {
                        step_id: step.id.clone(),
                        phase,
                        kind: step.kind,
                        target: var_name,
                        passed: false,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                        status_code: None,
                        grpc_status: None,
                        bytes_sent: 0,
                        bytes_received: 0,
                        assertions: Vec::new(),
                        extracted_vars: safe_extracted,
                        captured_mutations: safe_mutations,
                        error: Some(tracker.scrub_error(err)),
                    };
                }
            }
        }

        let passed = assertions.iter().all(|a| a.passed);
        StepExecutionOutcome {
            step_id: step.id.clone(),
            phase,
            kind: step.kind,
            target: var_name,
            passed,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            status_code: None,
            grpc_status: None,
            bytes_sent: 0,
            bytes_received: 0,
            assertions,
            extracted_vars: safe_extracted,
            captured_mutations: safe_mutations,
            error: None,
        }
    }

    async fn execute_delay_step(
        &self,
        phase: ScenarioPhase,
        step: &ScenarioStepSpec,
        started: Instant,
    ) -> StepExecutionOutcome {
        let clamped_ms = step.delay_ms.unwrap_or(0).min(MAX_BANK_TIMEOUT_MS);
        if clamped_ms > 0 {
            let sleep_fut = async {
                tokio::time::sleep(Duration::from_millis(clamped_ms)).await;
                Ok::<(), BilingualError>(())
            };
            if let Err(err) = self.race_cancel(phase, sleep_fut).await {
                return failed_step_outcome(phase, step, "delay".to_owned(), started, err);
            }
        }

        StepExecutionOutcome {
            step_id: step.id.clone(),
            phase,
            kind: step.kind,
            target: "delay".to_owned(),
            passed: true,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            status_code: None,
            grpc_status: None,
            bytes_sent: 0,
            bytes_received: 0,
            assertions: Vec::new(),
            extracted_vars: BTreeMap::new(),
            captured_mutations: Vec::new(),
            error: None,
        }
    }
}

/// Scans `scenario.main_steps` and referenced API `pre_steps`/`post_steps` for `BankOp` keys.
///
/// Returns deduplicated, lexicographically sorted operation keys while guarding against cyclic
/// `ApiCall` references.
#[must_use]
pub fn detect_main_bank_ops(
    scenario: &ScenarioSpec,
    project: &SimMockProjectEnvelope,
) -> Vec<String> {
    let mut ops = BTreeSet::new();
    let mut visited_apis = HashSet::new();
    collect_bank_ops_recursive(&scenario.main_steps, project, &mut ops, &mut visited_apis);
    ops.into_iter().collect()
}

fn collect_bank_ops_recursive(
    steps: &[ScenarioStepSpec],
    project: &SimMockProjectEnvelope,
    ops: &mut BTreeSet<String>,
    visited_apis: &mut HashSet<String>,
) {
    for step in steps {
        match step.kind {
            ScenarioStepKind::BankOp => {
                if let Some(op_key) = step
                    .operation_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ops.insert(op_key.to_owned());
                }
            }
            ScenarioStepKind::ApiCall => {
                if let Some(api_key) = step.api_key.as_deref().map(str::trim) {
                    if let Some(api) = resolve_api(project, api_key) {
                        let canonical = canonical_api_key(api);
                        if visited_apis.insert(canonical) {
                            collect_bank_ops_recursive(&api.pre_steps, project, ops, visited_apis);
                            collect_bank_ops_recursive(&api.post_steps, project, ops, visited_apis);
                        }
                    }
                }
            }
            ScenarioStepKind::SetVar | ScenarioStepKind::Delay => {}
        }
    }
}

/// Renders a [`ScenarioExecutionReport`] into an XML-escaped JUnit XML document.
#[must_use]
pub fn scenario_report_to_junit_xml(report: &ScenarioExecutionReport) -> String {
    let all_steps: Vec<&StepExecutionOutcome> = report
        .setup_results
        .iter()
        .chain(report.main_results.iter())
        .chain(report.teardown_results.iter())
        .collect();

    let step_failures = all_steps.iter().filter(|s| !s.passed).count();
    let emit_synthetic_error = step_failures == 0 && (report.error.is_some() || !report.passed);
    let total_tests = all_steps.len() + usize::from(emit_synthetic_error);
    let total_failures = step_failures + usize::from(emit_synthetic_error);

    let suite_name = if report.scenario_name.trim().is_empty() {
        report.scenario_id.as_str()
    } else {
        report.scenario_name.as_str()
    };
    let suite_time = format_seconds(report.duration_ms);

    let mut xml = String::with_capacity(512 + total_tests * 192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<testsuites>\n");
    xml.push_str(&format!(
        "  <testsuite name=\"{}\" tests=\"{total_tests}\" failures=\"{total_failures}\" time=\"{suite_time}\">\n",
        escape_xml(suite_name)
    ));

    for step in all_steps {
        let classname = escape_xml(&format!(
            "{}.{}",
            report.scenario_id,
            phase_label(step.phase)
        ));
        let display_name = if step.target.trim().is_empty() {
            step.step_id.clone()
        } else {
            format!("{} ({})", step.step_id, step.target)
        };
        let escaped_name = escape_xml(&display_name);
        let step_time = format_seconds(step.duration_ms);

        if step.passed {
            xml.push_str(&format!(
                "    <testcase classname=\"{classname}\" name=\"{escaped_name}\" time=\"{step_time}\"/>\n"
            ));
        } else {
            let (failure_msg, failure_body) = format_step_failure(step);
            xml.push_str(&format!(
                "    <testcase classname=\"{classname}\" name=\"{escaped_name}\" time=\"{step_time}\">\n"
            ));
            xml.push_str(&format!(
                "      <failure message=\"{}\">{}</failure>\n",
                escape_xml(&failure_msg),
                escape_xml(&failure_body)
            ));
            xml.push_str("    </testcase>\n");
        }
    }

    if emit_synthetic_error {
        let classname = escape_xml(&report.scenario_id);
        let (msg, detail) = match &report.error {
            Some(err) => (
                escape_xml(&err.en),
                escape_xml(&format!("[{}] {} | {}", err.code, err.en, err.zh)),
            ),
            None => (
                "Scenario execution failed".to_owned(),
                "Scenario execution failed without step error details".to_owned(),
            ),
        };
        xml.push_str(&format!(
            "    <testcase classname=\"{classname}\" name=\"scenario\" time=\"0.000000\">\n"
        ));
        xml.push_str(&format!(
            "      <failure message=\"{msg}\">{detail}</failure>\n"
        ));
        xml.push_str("    </testcase>\n");
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

fn format_step_failure(step: &StepExecutionOutcome) -> (String, String) {
    let mut lines = Vec::new();
    let summary = if let Some(err) = &step.error {
        lines.push(format!("[{}] {}", err.code, err.en));
        lines.push(err.zh.clone());
        err.en.clone()
    } else if let Some(failed) = step.assertions.iter().find(|a| !a.passed) {
        failed.message_en.clone()
    } else {
        "Step execution failed".to_owned()
    };

    for failed in step.assertions.iter().filter(|a| !a.passed) {
        lines.push(format!("{} | {}", failed.message_en, failed.message_zh));
    }

    if lines.is_empty() {
        lines.push(summary.clone());
    }
    (summary, lines.join("\n"))
}

fn format_seconds(duration_ms: f64) -> String {
    let secs = if duration_ms.is_finite() && duration_ms > 0.0 {
        duration_ms / 1000.0
    } else {
        0.0
    };
    format!("{secs:.6}")
}

const fn phase_label(phase: ScenarioPhase) -> &'static str {
    match phase {
        ScenarioPhase::Setup => "setup",
        ScenarioPhase::Main => "main",
        ScenarioPhase::Teardown => "teardown",
    }
}

fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        let valid_xml10 = matches!(ch, '\t' | '\n' | '\r')
            || ((0x20..=0xD7FF).contains(&code)
                || (0xE000..=0xFFFD).contains(&code)
                || (0x10000..=0x10_FFFF).contains(&code));
        if !valid_xml10 {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn resolve_active_env_slug(
    project: &SimMockProjectEnvelope,
    requested_slug: Option<&str>,
) -> Result<String, BilingualError> {
    if let Some(slug) = requested_slug.map(str::trim).filter(|s| !s.is_empty()) {
        if project.environments.iter().any(|e| e.slug == slug) {
            return Ok(slug.to_owned());
        }
        return Err(error::scenario_failed(
            format!("未找到标识为 `{slug}` 的环境"),
            format!("environment `{}` not found", error::sanitize_ascii(slug)),
        ));
    }

    if let Some(env) = project
        .environments
        .iter()
        .find(|e| e.is_default)
        .or_else(|| project.environments.first())
    {
        Ok(env.slug.clone())
    } else {
        Ok(String::new())
    }
}

pub(crate) fn apply_var_mutation(
    vars: &mut BTreeMap<String, Value>,
    target_set_slug: Option<&str>,
    key: &str,
    value: Value,
) {
    if let Some(slug) = target_set_slug.map(str::trim).filter(|s| !s.is_empty()) {
        let entry = vars
            .entry(slug.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        if let Value::Object(map) = entry {
            map.insert(key.to_owned(), value.clone());
        }
        // Mirror `"global"` into the flat runtime slot only when it does not shadow a set object.
        if slug == "global" && !vars.get(key).is_some_and(Value::is_object) {
            vars.insert(key.to_owned(), value);
        }
    } else {
        // Scenario-local runtime scope when target_set_slug is None (no cross-VU shared mutation).
        vars.insert(key.to_owned(), value);
    }
}

fn resolve_bank_operation<'a>(
    sets: &'a [simmock_protocol::BankVariableSetSpec],
    op_key: &str,
    operation_set_slug: Option<&str>,
    target_set_slug: Option<&str>,
    step_id: &str,
) -> Result<(&'a str, &'a simmock_protocol::BankOperationSpec), BilingualError> {
    if let Some(explicit_slug) = operation_set_slug
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return sets
            .iter()
            .find(|s| s.slug == explicit_slug)
            .and_then(|s| {
                s.operations
                    .iter()
                    .find(|o| o.key == op_key)
                    .map(|o| (s.slug.as_str(), o))
            })
            .ok_or_else(|| {
                error::scenario_failed(
                    format!(
                        "未在变量集 `{explicit_slug}` 中找到步骤 `{step_id}` 引用的数据银行操作 `{op_key}`"
                    ),
                    format!(
                        "bank operation `{}` referenced by step `{}` was not found in set `{}`",
                        error::sanitize_ascii(op_key),
                        error::sanitize_ascii(step_id),
                        error::sanitize_ascii(explicit_slug)
                    ),
                )
            });
    }

    if let Some(pref_slug) = target_set_slug.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = sets.iter().find(|s| s.slug == pref_slug).and_then(|s| {
            s.operations
                .iter()
                .find(|o| o.key == op_key)
                .map(|o| (s.slug.as_str(), o))
        }) {
            return Ok(found);
        }
    }

    if let Some(found) = sets.iter().find(|s| s.slug == "global").and_then(|s| {
        s.operations
            .iter()
            .find(|o| o.key == op_key)
            .map(|o| (s.slug.as_str(), o))
    }) {
        return Ok(found);
    }

    let matches: Vec<(&str, &simmock_protocol::BankOperationSpec)> = sets
        .iter()
        .flat_map(|s| s.operations.iter().map(move |o| (s.slug.as_str(), o)))
        .filter(|(_, o)| o.key == op_key)
        .collect();
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(error::scenario_failed(
            format!("未找到步骤 `{step_id}` 引用的数据银行操作 `{op_key}`"),
            format!(
                "bank operation `{}` referenced by step `{}` was not found",
                error::sanitize_ascii(op_key),
                error::sanitize_ascii(step_id)
            ),
        )),
        many => {
            let slugs: Vec<&str> = many.iter().map(|(slug, _)| *slug).collect();
            let joined = slugs.join(", ");
            Err(error::scenario_failed(
                format!(
                    "步骤 `{step_id}` 引用的数据银行操作 `{op_key}` 在多个变量集中重复（{joined}），请显式指定 operation_set_slug"
                ),
                format!(
                    "bank operation `{}` referenced by step `{}` is ambiguous across sets ({}); specify operation_set_slug",
                    error::sanitize_ascii(op_key),
                    error::sanitize_ascii(step_id),
                    error::sanitize_ascii(&joined)
                ),
            ))
        }
    }
}

fn build_template_context(
    vars: &BTreeMap<String, Value>,
    extra_namespaces: &BTreeMap<String, Value>,
) -> Value {
    let mut root = Map::with_capacity(extra_namespaces.len() + 1);
    for (k, v) in extra_namespaces {
        root.insert(k.clone(), v.clone());
    }
    let vars_map: Map<String, Value> = vars
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    root.insert("vars".to_owned(), Value::Object(vars_map));
    Value::Object(root)
}

fn canonical_api_key(api: &ApiSpec) -> String {
    if api.protocol == ProtocolKind::Grpc {
        return format!("/{}", grpc_api_normalized_path(api));
    }
    let method = api.method.trim().to_ascii_uppercase();
    if method.is_empty() {
        api.path.clone()
    } else {
        format!("{method}:{}", api.path)
    }
}

fn grpc_api_normalized_path(api: &ApiSpec) -> String {
    let trimmed = api.path.trim().trim_start_matches('/');
    if !trimmed.is_empty() {
        return trimmed.to_owned();
    }
    if let Some(grpc) = &api.grpc {
        return format!(
            "{}/{}",
            grpc.service.trim().trim_start_matches('/'),
            grpc.method_name.trim().trim_start_matches('/')
        );
    }
    String::new()
}

fn resolve_api<'a>(project: &'a SimMockProjectEnvelope, raw_key: &str) -> Option<&'a ApiSpec> {
    let key = raw_key.trim();
    if key.is_empty() {
        return None;
    }

    // 1. Exact canonical key match (e.g. "POST:/orders" or "/demo.Commerce/GetQuote")
    if let Some(found) = project.apis.iter().find(|api| canonical_api_key(api) == key) {
        return Some(found);
    }

    // 2. Method-case-insensitive match for "METHOD:path"
    if let Some((req_method, req_path)) = key.split_once(':') {
        let req_method_upper = req_method.trim().to_ascii_uppercase();
        let req_path_trimmed = req_path.trim();
        if let Some(found) = project.apis.iter().find(|api| {
            if api.protocol == ProtocolKind::Grpc {
                let norm = grpc_api_normalized_path(api);
                (req_method_upper == "GRPC" || req_method_upper == "POST")
                    && req_path_trimmed.trim_start_matches('/') == norm
            } else {
                api.method.trim().eq_ignore_ascii_case(&req_method_upper)
                    && api.path.trim() == req_path_trimmed
            }
        }) {
            return Some(found);
        }
    }

    // 3. Normalized gRPC path match without leading '/'
    let trimmed_key = key.trim_start_matches('/');
    if let Some(found) = project.apis.iter().find(|api| {
        api.protocol == ProtocolKind::Grpc && grpc_api_normalized_path(api) == trimmed_key
    }) {
        return Some(found);
    }

    // 4. Fallback match by API display name
    project
        .apis
        .iter()
        .find(|api| !api.name.is_empty() && api.name == key)
}

fn has_url_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
}

fn lookup_base_url(
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
) -> Result<String, BilingualError> {
    let env_val = env.and_then(|e| {
        e.get("BASE_URL").or_else(|| {
            e.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("base_url"))
                .map(|(_, v)| v)
        })
    });
    if let Some(val) = env_val.or_else(|| {
        vars.get("BASE_URL").or_else(|| {
            vars.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("base_url"))
                .map(|(_, v)| v)
        })
    }) {
        let s = match val {
            Value::String(s) => s.trim().to_owned(),
            other => other.to_string(),
        };
        if !s.is_empty() {
            return Ok(s);
        }
    }
    if let Some(port) = local_mock_port {
        return Ok(format!("http://127.0.0.1:{port}"));
    }
    Err(error::invalid_url(
        "环境中未配置 BASE_URL 且 API 路径不是完整 URL",
        "BASE_URL is not configured in environment and API path is not a full URL",
    ))
}

fn resolve_target_url(
    rendered_path: &str,
    project_base_path: &str,
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
    is_websocket: bool,
) -> Result<String, BilingualError> {
    let path_trimmed = rendered_path.trim();
    let combined = if has_url_scheme(path_trimmed) {
        path_trimmed.to_owned()
    } else {
        let base_url = lookup_base_url(env, vars, local_mock_port)?;
        let base_trimmed = base_url.trim_end_matches('/');
        let norm_base_path = normalize_base_path(project_base_path);
        let norm_path = if path_trimmed.is_empty()
            || path_trimmed.starts_with('/')
            || path_trimmed.starts_with('?')
        {
            path_trimmed.to_owned()
        } else {
            format!("/{path_trimmed}")
        };

        let base_path_part = if norm_base_path.is_empty()
            || base_trimmed.ends_with(&norm_base_path)
            || norm_path == norm_base_path
            || norm_path.starts_with(&format!("{norm_base_path}/"))
        {
            ""
        } else {
            norm_base_path.as_str()
        };

        format!("{base_trimmed}{base_path_part}{norm_path}")
    };

    if is_websocket {
        Ok(convert_http_to_ws_scheme(&combined))
    } else {
        Ok(combined)
    }
}

fn convert_http_to_ws_scheme(raw: &str) -> String {
    if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
    {
        format!("ws://{rest}")
    } else if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    {
        format!("wss://{rest}")
    } else {
        raw.to_owned()
    }
}

fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn resolve_grpc_target(
    api: &ApiSpec,
    rendered_path: &str,
) -> Result<(String, String, GrpcCallType), BilingualError> {
    if let Some(grpc) = &api.grpc {
        let service = grpc.service.trim().trim_start_matches('/').to_owned();
        let method = grpc.method_name.trim().trim_start_matches('/').to_owned();
        if !service.is_empty() && !method.is_empty() {
            return Ok((service, method, grpc.call_type));
        }
    }

    let path_for_split = if has_url_scheme(rendered_path) {
        url::Url::parse(rendered_path)
            .map(|u| u.path().to_owned())
            .unwrap_or_default()
    } else {
        rendered_path.to_owned()
    };

    let trimmed = path_for_split.trim().trim_start_matches('/');
    if let Some((svc, method)) = trimmed.split_once('/') {
        if !svc.is_empty() && !method.is_empty() {
            return Ok((svc.to_owned(), method.to_owned(), GrpcCallType::Unary));
        }
    }

    Err(error::protocol_error(
        format!("无法从 gRPC API `{}` 解析服务名与方法名", api.name),
        format!(
            "cannot resolve gRPC service and method name for API `{}`",
            error::sanitize_ascii(&api.name)
        ),
    ))
}

fn resolve_grpc_endpoint(
    rendered_path: &str,
    env: Option<&Map<String, Value>>,
    vars: &BTreeMap<String, Value>,
    local_mock_port: Option<u16>,
) -> Result<String, BilingualError> {
    if has_url_scheme(rendered_path) {
        let parsed = url::Url::parse(rendered_path).map_err(|err| {
            let detail = err.to_string();
            error::invalid_url(
                format!("解析 gRPC URL 失败：{detail}"),
                format!("failed to parse gRPC URL: {}", error::sanitize_ascii(&detail)),
            )
        })?;
        return Ok(parsed.origin().ascii_serialization());
    }
    lookup_base_url(env, vars, local_mock_port)
}

fn parse_graphql_body(rendered_body: Option<&str>) -> (String, Option<String>, Option<Value>, u64) {
    let Some(raw) = rendered_body.map(str::trim).filter(|s| !s.is_empty()) else {
        return (String::new(), None, None, 0);
    };
    let bytes_sent = raw.len() as u64;
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) {
        if let Some(Value::String(query)) = map.get("query") {
            let operation_name = map
                .get("operationName")
                .or_else(|| map.get("operation_name"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let variables = map.get("variables").cloned();
            return (query.clone(), operation_name, variables, bytes_sent);
        }
    }
    (raw.to_owned(), None, None, bytes_sent)
}

fn parse_ws_outbound_frames(rendered_body: Option<&str>) -> Vec<WsFrameMessage> {
    let Some(raw) = rendered_body.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    if let Ok(frames) = serde_json::from_str::<Vec<WsFrameMessage>>(raw) {
        return frames;
    }
    vec![WsFrameMessage {
        frame_type: "text".to_owned(),
        payload: raw.to_owned(),
    }]
}

fn parse_grpc_request_messages(
    rendered_body: Option<&str>,
    call_type: GrpcCallType,
) -> Result<(Vec<Value>, u64), BilingualError> {
    let Some(raw) = rendered_body.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((vec![serde_json::json!({})], 2));
    };
    let bytes_sent = raw.len() as u64;
    let parsed: Value = serde_json::from_str(raw).map_err(|err| {
        let detail = err.to_string();
        error::grpc_encode_failed(
            format!("gRPC 请求体不是合法 JSON：{detail}"),
            format!(
                "gRPC request payload is not valid JSON: {}",
                error::sanitize_ascii(&detail)
            ),
        )
    })?;
    if matches!(
        call_type,
        GrpcCallType::ClientStreaming | GrpcCallType::BidiStreaming
    ) {
        if let Value::Array(items) = parsed {
            return Ok((items, bytes_sent));
        }
    }
    Ok((vec![parsed], bytes_sent))
}

fn json_needs_template_render(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${"),
        Value::Array(items) => items.iter().any(json_needs_template_render),
        Value::Object(map) => map.iter().any(|(k, v)| {
            k.starts_with('$') || k.contains("${") || json_needs_template_render(v)
        }),
        _ => false,
    }
}

fn json_may_call_http_fn(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${") && s.contains("http_"),
        Value::Array(items) => items.iter().any(json_may_call_http_fn),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| (k.contains("${") && k.contains("http_")) || json_may_call_http_fn(v)),
        _ => false,
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn failed_step_outcome(
    phase: ScenarioPhase,
    step: &ScenarioStepSpec,
    target: String,
    started: Instant,
    err: BilingualError,
) -> StepExecutionOutcome {
    StepExecutionOutcome {
        step_id: step.id.clone(),
        phase,
        kind: step.kind,
        target,
        passed: false,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        status_code: None,
        grpc_status: None,
        bytes_sent: 0,
        bytes_received: 0,
        assertions: Vec::new(),
        extracted_vars: BTreeMap::new(),
        captured_mutations: Vec::new(),
        error: Some(err),
    }
}

fn aborted_step_outcome(
    phase: ScenarioPhase,
    step: &ScenarioStepSpec,
    duration_ms: f64,
) -> StepExecutionOutcome {
    let target = match step.kind {
        ScenarioStepKind::ApiCall => step.api_key.clone().unwrap_or_default(),
        ScenarioStepKind::BankOp => step.operation_key.clone().unwrap_or_default(),
        ScenarioStepKind::SetVar => step.var_name.clone().unwrap_or_default(),
        ScenarioStepKind::Delay => "delay".to_owned(),
    };
    StepExecutionOutcome {
        step_id: step.id.clone(),
        phase,
        kind: step.kind,
        target,
        passed: false,
        duration_ms,
        status_code: None,
        grpc_status: None,
        bytes_sent: 0,
        bytes_received: 0,
        assertions: Vec::new(),
        extracted_vars: BTreeMap::new(),
        captured_mutations: Vec::new(),
        error: Some(error::load_aborted(
            "步骤执行前已被取消",
            "step cancelled before execution",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use serde_json::json;
    use simmock_matcher::{MatchMode, MatchOperator, MatchType};
    use simmock_protocol::{
        ApiSpec, AssertionSpec, BankOperationSpec, BankOperationType, BankSpec,
        BankVariableSetSpec, BankVariableSpec, CaptureRuleSpec, DataSourceSpec, DataSourceType,
        EnvVariableSpec, EnvironmentScope, EnvironmentSpec, ExampleStub, ExtractRuleSpec,
        GrpcCallType, GrpcMethodSpec, ProjectMeta, ProtocolKind, SseEventSpec, WsFrameSpec,
        WsFrameType, WsOnMessageRule, WsRulesSpec, PROJECT_FORMAT,
    };
    use simmock_template::DesktopLocalPolicy;

    use super::*;
    use crate::mock_server::{MockServerConfig, MockServerHandle};

    const DEMO_PROTO: &str = r#"
syntax = "proto3";
package demo;

message QuoteRequest {
  string sku = 1;
  int32 quantity = 2;
}

message QuoteReply {
  string sku = 1;
  string note = 2;
}

service Commerce {
  rpc GetQuote (QuoteRequest) returns (QuoteReply);
}
"#;

    struct MemorySecretProvider {
        secrets: HashMap<String, String>,
    }

    impl MemorySecretProvider {
        fn new(entries: &[(&str, &str)]) -> Self {
            Self {
                secrets: entries
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            }
        }
    }

    #[async_trait::async_trait]
    impl SecretProvider for MemorySecretProvider {
        async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
            Ok(self.secrets.get(secret_ref).cloned())
        }
    }

    fn stub(name: &str, status_code: u16, body: &str) -> ExampleStub {
        ExampleStub {
            name: name.to_owned(),
            match_headers: BTreeMap::new(),
            match_query: BTreeMap::new(),
            match_body: BTreeMap::new(),
            match_mode: MatchMode::All,
            match_path_params: BTreeMap::new(),
            pre_steps: Vec::new(),
            status_code,
            response_headers: BTreeMap::new(),
            response_body: body.to_owned(),
            response_format: "json".to_owned(),
            response_delay: 0,
            delay_strategy: "fixed".to_owned(),
            delay_min: 0,
            delay_max: 0,
            asset_delivery: "inline".to_owned(),
            is_recorded: false,
            sort_order: 0,
            is_default: true,
            sse_events: None,
            ws_rules: None,
        }
    }

    fn sqlite_ds(key: &str) -> DataSourceSpec {
        DataSourceSpec {
            key: key.to_owned(),
            name: "Memory SQLite".to_owned(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Sqlite,
            host: String::new(),
            port: None,
            database_name: ":memory:".to_owned(),
            username: String::new(),
            secret_ref: None,
            is_enabled: true,
        }
    }

    fn sql_op(
        key: &str,
        ds_key: &str,
        sql: &str,
        is_write: bool,
        capture_rules: Vec<CaptureRuleSpec>,
    ) -> BankOperationSpec {
        BankOperationSpec {
            key: key.to_owned(),
            name: key.to_owned(),
            op_type: BankOperationType::DbQuery,
            datasource_key: ds_key.to_owned(),
            sql_text: Some(sql.to_owned()),
            redis_command: None,
            redis_args: None,
            http_config: None,
            timeout_ms: 5_000,
            max_rows: Some(100),
            is_write,
            capture_rules,
        }
    }

    fn base_project(
        base_url: &str,
        apis: Vec<ApiSpec>,
        bank: BankSpec,
        scenarios: Vec<ScenarioSpec>,
    ) -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-05T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "scenario-test".to_owned(),
                name: "Scenario Test".to_owned(),
                description: String::new(),
                faker_locale: "zh_CN".to_owned(),
                base_path: String::new(),
                default_port: 0,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "local".to_owned(),
                name: "Local".to_owned(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "BASE_URL".to_owned(),
                    default_value: Some(base_url.to_owned()),
                    is_secret: false,
                    description: String::new(),
                }],
            }],
            apis,
            bank,
            scenarios,
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        }
    }

    fn make_step(id: &str, kind: ScenarioStepKind) -> ScenarioStepSpec {
        ScenarioStepSpec {
            id: id.to_owned(),
            kind,
            api_key: None,
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: None,
            value: None,
            target_set_slug: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        }
    }

    #[tokio::test]
    async fn three_phase_scenario_runs_setup_main_teardown_with_sqlite_and_http_mock() {
        let mut order_stub = stub(
            "create-order",
            201,
            r#"{"ok":true,"order_id":"ORD-${request.body.sku}-99","tag":"${request.body.tag}"}"#,
        );
        order_stub
            .response_headers
            .insert("X-Trace-Id".to_owned(), "trace-abc-123".to_owned());

        let create_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "POST".to_owned(),
            path: "/orders".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Create Order".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: vec![ScenarioStepSpec {
                var_name: Some("pre_tag".to_owned()),
                value: Some(json!("pre-ok")),
                ..make_step("pre-set", ScenarioStepKind::SetVar)
            }],
            post_steps: vec![ScenarioStepSpec {
                var_name: Some("post_tag".to_owned()),
                value: Some(json!("post-ok-${vars.order_id}")),
                ..make_step("post-set", ScenarioStepKind::SetVar)
            }],
            grpc: None,
            assertions: Vec::new(),
            examples: vec![order_stub],
        };

        let policy = Arc::new(DesktopLocalPolicy::default());
        let mock_project = base_project(
            "http://127.0.0.1:0",
            vec![create_api.clone()],
            BankSpec::default(),
            Vec::new(),
        );
        let mock = MockServerHandle::start(MockServerConfig::new(mock_project, policy.clone()))
            .await
            .expect("mock server starts");
        let base_url = format!("http://127.0.0.1:{}", mock.port());

        let bank = BankSpec {
            datasources: vec![sqlite_ds("local_db")],
            sets: vec![BankVariableSetSpec {
                slug: "global".to_owned(),
                name: "Global".to_owned(),
                description: String::new(),
                is_builtin: true,
                variables: Vec::new(),
                operations: vec![
                    sql_op(
                        "create_table",
                        "local_db",
                        "CREATE TABLE orders (id INTEGER PRIMARY KEY, sku TEXT NOT NULL)",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "seed_row",
                        "local_db",
                        "INSERT INTO orders (id, sku) VALUES (1, ${vars.seed_sku})",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "read_row",
                        "local_db",
                        "SELECT sku FROM orders WHERE id = 1",
                        false,
                        vec![CaptureRuleSpec {
                            var: "db_sku".to_owned(),
                            path: "$.rows[0].sku".to_owned(),
                            regex: None,
                            target_set_slug: None,
                        }],
                    ),
                    sql_op(
                        "delete_row",
                        "local_db",
                        "DELETE FROM orders WHERE id = 1",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "count_rows",
                        "local_db",
                        "SELECT COUNT(*) AS cnt FROM orders",
                        false,
                        vec![CaptureRuleSpec {
                            var: "remaining_rows".to_owned(),
                            path: "$.rows[0].cnt".to_owned(),
                            regex: None,
                            target_set_slug: None,
                        }],
                    ),
                ],
            }],
        };

        let scenario = ScenarioSpec {
            id: "scn-checkout".to_owned(),
            name: "Checkout Flow".to_owned(),
            description: String::new(),
            variables: BTreeMap::from([("seed_sku".to_owned(), json!("SKU-777"))]),
            setup_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("create_table".to_owned()),
                    ..make_step("setup-ddl", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    operation_key: Some("seed_row".to_owned()),
                    ..make_step("setup-seed", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    var_name: Some("order_tag".to_owned()),
                    value: Some(json!("tag-${vars.seed_sku}")),
                    ..make_step("setup-var", ScenarioStepKind::SetVar)
                },
            ],
            main_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("read_row".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$.rows[0].sku".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("SKU-777")),
                    }],
                    ..make_step("main-read-db", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    api_key: Some("POST:/orders".to_owned()),
                    override_body: Some(
                        r#"{"sku":"${vars.db_sku}","tag":"${vars.order_tag}-${vars.pre_tag}"}"#
                            .to_owned(),
                    ),
                    extract: vec![
                        ExtractRuleSpec {
                            var: "order_id".to_owned(),
                            source: "jsonpath".to_owned(),
                            expr: "$.order_id".to_owned(),
                            target_set_slug: None,
                        },
                        ExtractRuleSpec {
                            var: "trace_id".to_owned(),
                            source: "header".to_owned(),
                            expr: "x-trace-id".to_owned(),
                            target_set_slug: None,
                        },
                    ],
                    assertions: vec![
                        AssertionSpec {
                            target: "status".to_owned(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!(201)),
                        },
                        AssertionSpec {
                            target: "jsonpath:$.tag".to_owned(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!("tag-SKU-777-pre-ok")),
                        },
                        AssertionSpec {
                            target: "latency_ms".to_owned(),
                            operator: MatchOperator::Exists,
                            expected: None,
                        },
                    ],
                    ..make_step("main-create-order", ScenarioStepKind::ApiCall)
                },
            ],
            teardown_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("delete_row".to_owned()),
                    ..make_step("teardown-delete", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    operation_key: Some("count_rows".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$.rows[0].cnt".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(0)),
                    }],
                    ..make_step("teardown-verify", ScenarioStepKind::BankOp)
                },
            ],
        };

        let project = base_project(&base_url, vec![create_api], bank, vec![scenario]);
        let config = ScenarioRunConfig::new(
            project,
            policy,
            Arc::new(MemorySecretProvider::new(&[])),
        )
        .with_local_mock_port(mock.port());

        let executor = ScenarioExecutor::build(config).await.expect("build executor");
        let report = executor
            .run_scenario("scn-checkout")
            .await
            .expect("run scenario");

        assert!(report.passed, "expected pass, got error: {:?}", report.error);
        assert_eq!(report.scenario_id, "scn-checkout");
        assert_eq!(report.env_slug, "local");
        assert_eq!(report.setup_results.len(), 3);
        assert_eq!(report.main_results.len(), 2);
        assert_eq!(report.teardown_results.len(), 2);
        assert_eq!(report.failed_assertions, 0);
        assert_eq!(report.final_vars.get("order_id"), Some(&json!("ORD-SKU-777-99")));
        assert_eq!(report.final_vars.get("trace_id"), Some(&json!("trace-abc-123")));
        assert_eq!(report.final_vars.get("db_sku"), Some(&json!("SKU-777")));
        assert_eq!(
            report.final_vars.get("post_tag"),
            Some(&json!("post-ok-ORD-SKU-777-99"))
        );
        assert_eq!(report.final_vars.get("remaining_rows"), Some(&json!(0)));
        assert_eq!(report.main_bank_ops, vec!["read_row".to_owned()]);

        executor.close().await;
        mock.shutdown().await;
    }

    #[tokio::test]
    async fn guaranteed_teardown_executes_after_main_assertion_failure() {
        let bank = BankSpec {
            datasources: vec![sqlite_ds("local_db")],
            sets: vec![BankVariableSetSpec {
                slug: "global".to_owned(),
                name: "Global".to_owned(),
                description: String::new(),
                is_builtin: true,
                variables: Vec::new(),
                operations: vec![
                    sql_op(
                        "create_table",
                        "local_db",
                        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "seed_item",
                        "local_db",
                        "INSERT INTO items (id, name) VALUES (1, 'fixture')",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "check_item",
                        "local_db",
                        "SELECT name FROM items WHERE id = 1",
                        false,
                        Vec::new(),
                    ),
                    sql_op(
                        "cleanup_item",
                        "local_db",
                        "DELETE FROM items WHERE id = 1",
                        true,
                        Vec::new(),
                    ),
                    sql_op(
                        "count_items",
                        "local_db",
                        "SELECT COUNT(*) AS cnt FROM items",
                        false,
                        vec![CaptureRuleSpec {
                            var: "cnt_after_teardown".to_owned(),
                            path: "$.rows[0].cnt".to_owned(),
                            regex: None,
                            target_set_slug: None,
                        }],
                    ),
                ],
            }],
        };

        let scenario = ScenarioSpec {
            id: "scn-fail-main".to_owned(),
            name: "Fail Main Teardown Guaranteed".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("create_table".to_owned()),
                    ..make_step("setup-create", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    operation_key: Some("seed_item".to_owned()),
                    ..make_step("setup-seed", ScenarioStepKind::BankOp)
                },
            ],
            main_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("check_item".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$.rows[0].name".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("intentional-mismatch")),
                    }],
                    ..make_step("main-failing-assert", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    var_name: Some("should_not_run".to_owned()),
                    value: Some(json!(true)),
                    ..make_step("main-skipped", ScenarioStepKind::SetVar)
                },
            ],
            teardown_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("cleanup_item".to_owned()),
                    ..make_step("teardown-delete", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    operation_key: Some("count_items".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$.rows[0].cnt".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(0)),
                    }],
                    ..make_step("teardown-count", ScenarioStepKind::BankOp)
                },
            ],
        };

        let project = base_project("http://127.0.0.1:0", Vec::new(), bank, vec![scenario]);
        let config = ScenarioRunConfig::new(
            project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(MemorySecretProvider::new(&[])),
        );
        let executor = ScenarioExecutor::build(config).await.expect("build executor");
        let report = executor
            .run_scenario("scn-fail-main")
            .await
            .expect("run scenario");

        assert!(!report.passed);
        assert_eq!(report.failed_assertions, 1);
        assert_eq!(report.main_results.len(), 1, "stopped early on failure");
        assert!(!report.main_results[0].passed);
        assert!(!report.final_vars.contains_key("should_not_run"));
        assert_eq!(report.teardown_results.len(), 2);
        assert!(report.teardown_results.iter().all(|s| s.passed));
        assert_eq!(report.final_vars.get("cnt_after_teardown"), Some(&json!(0)));

        executor.close().await;
    }

    #[tokio::test]
    async fn guaranteed_teardown_executes_when_setup_fails_and_skips_main() {
        let scenario = ScenarioSpec {
            id: "scn-fail-setup".to_owned(),
            name: "Fail Setup".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: vec![
                ScenarioStepSpec {
                    var_name: Some("setup_step_1".to_owned()),
                    value: Some(json!("ran")),
                    ..make_step("setup-1", ScenarioStepKind::SetVar)
                },
                ScenarioStepSpec {
                    operation_key: Some("missing_op".to_owned()),
                    ..make_step("setup-2-fail", ScenarioStepKind::BankOp)
                },
            ],
            main_steps: vec![ScenarioStepSpec {
                var_name: Some("main_ran".to_owned()),
                value: Some(json!(true)),
                ..make_step("main-1", ScenarioStepKind::SetVar)
            }],
            teardown_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("missing_teardown_op".to_owned()),
                    ..make_step("teardown-1-fail", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    var_name: Some("teardown_2_ran".to_owned()),
                    value: Some(json!(true)),
                    ..make_step("teardown-2-still-runs", ScenarioStepKind::SetVar)
                },
            ],
        };

        let project = base_project(
            "http://127.0.0.1:0",
            Vec::new(),
            BankSpec::default(),
            vec![scenario],
        );
        let executor = ScenarioExecutor::build(ScenarioRunConfig::new(
            project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(MemorySecretProvider::new(&[])),
        ))
        .await
        .expect("build executor");

        let report = executor
            .run_scenario("scn-fail-setup")
            .await
            .expect("run scenario");
        assert!(!report.passed);
        assert_eq!(report.setup_results.len(), 2);
        assert!(report.main_results.is_empty());
        assert!(!report.final_vars.contains_key("main_ran"));
        // Teardown must run ALL steps even when an earlier teardown step fails!
        assert_eq!(report.teardown_results.len(), 2);
        assert!(!report.teardown_results[0].passed);
        assert!(report.teardown_results[1].passed);
        assert_eq!(report.final_vars.get("teardown_2_ran"), Some(&json!(true)));
        let err = report.error.expect("top error present");
        assert!(err.en.is_ascii());
        assert!(!err.zh.is_ascii());

        executor.close().await;
    }

    #[tokio::test]
    async fn secret_variables_work_at_runtime_but_never_leak_into_report_or_junit() {
        let secret_token = "s3cr3t-tok3n-998877";
        let bank_secret = "b4nk-s3cr3t-112233";

        let mut authed_stub = stub("authed", 200, r#"{"authorized":true,"echo":"ok"}"#);
        authed_stub.is_default = false;
        authed_stub.match_headers.insert(
            "Authorization".to_owned(),
            json!({ "equalTo": format!("Bearer {secret_token}") }),
        );
        let fallback_stub = stub("unauthed", 401, r#"{"authorized":false}"#);

        let api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/protected".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Protected Endpoint".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![authed_stub, fallback_stub],
        };

        let policy = Arc::new(DesktopLocalPolicy::default());
        let mock_project = base_project(
            "http://127.0.0.1:0",
            vec![api.clone()],
            BankSpec::default(),
            Vec::new(),
        );
        let mock = MockServerHandle::start(MockServerConfig::new(mock_project, policy.clone()))
            .await
            .expect("start mock");
        let base_url = format!("http://127.0.0.1:{}", mock.port());

        let scenario = ScenarioSpec {
            id: "scn-secret".to_owned(),
            name: "Secret Check".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: vec![ScenarioStepSpec {
                var_name: Some("derived_header".to_owned()),
                value: Some(json!("Bearer ${env.API_TOKEN}")),
                ..make_step("set-derived", ScenarioStepKind::SetVar)
            }],
            main_steps: vec![ScenarioStepSpec {
                api_key: Some("GET:/protected".to_owned()),
                assertions: vec![
                    AssertionSpec {
                        target: "status".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(200)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.authorized".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(true)),
                    },
                ],
                ..make_step("call-protected", ScenarioStepKind::ApiCall)
            }],
            teardown_steps: Vec::new(),
        };

        let fail_secret_scenario = ScenarioSpec {
            id: "scn-secret-fail".to_owned(),
            name: "Secret Fail Scrub".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                api_key: Some("GET:/protected".to_owned()),
                assertions: vec![AssertionSpec {
                    target: "jsonpath:$.echo".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("${env.API_TOKEN}")),
                }],
                ..make_step("assert-secret-mismatch", ScenarioStepKind::ApiCall)
            }],
            teardown_steps: Vec::new(),
        };

        let mut project = base_project(
            &base_url,
            vec![api],
            BankSpec {
                datasources: Vec::new(),
                sets: vec![BankVariableSetSpec {
                    slug: "global".to_owned(),
                    name: "Global".to_owned(),
                    description: String::new(),
                    is_builtin: true,
                    variables: vec![BankVariableSpec {
                        key: "bank_key".to_owned(),
                        name: "BANK_SECRET".to_owned(),
                        value: None,
                        is_secret: true,
                        source: "manual".to_owned(),
                        description: None,
                    }],
                    operations: Vec::new(),
                }],
            },
            vec![scenario, fail_secret_scenario],
        );
        project
            .project
            .global_headers
            .insert("Authorization".to_owned(), "Bearer ${env.API_TOKEN}".to_owned());
        project.environments[0].variables.push(EnvVariableSpec {
            key: "API_TOKEN".to_owned(),
            default_value: None,
            is_secret: true,
            description: "Secret API token".to_owned(),
        });

        let secrets = Arc::new(MemorySecretProvider::new(&[
            ("project/scenario-test/env/local/API_TOKEN", secret_token),
            ("project/scenario-test/bank-set/global/bank_key", bank_secret),
        ]));
        let config =
            ScenarioRunConfig::new(project, policy, secrets).with_local_mock_port(mock.port());
        let executor = ScenarioExecutor::build(config).await.expect("build executor");
        let report = executor
            .run_scenario("scn-secret")
            .await
            .expect("run scenario");

        assert!(report.passed, "authorized call must pass: {:?}", report.error);
        assert!(!report.final_vars.contains_key("API_TOKEN"));
        assert!(!report.final_vars.contains_key("BANK_SECRET"));
        assert!(!report.final_vars.contains_key("derived_header"));

        let report_json = serde_json::to_string(&report).expect("serialize report");
        assert!(!report_json.contains(secret_token));
        assert!(!report_json.contains(bank_secret));

        let junit = scenario_report_to_junit_xml(&report);
        assert!(!junit.contains(secret_token));
        assert!(!junit.contains(bank_secret));

        // Even when a failing assertion compares against a secret, it must be redacted everywhere!
        let fail_report = executor
            .run_scenario("scn-secret-fail")
            .await
            .expect("run secret fail");
        assert!(!fail_report.passed);
        let fail_json = serde_json::to_string(&fail_report).expect("serialize fail report");
        assert!(!fail_json.contains(secret_token));
        let fail_junit = scenario_report_to_junit_xml(&fail_report);
        assert!(!fail_junit.contains(secret_token));
        assert!(fail_junit.contains("[REDACTED]"));

        executor.close().await;
        mock.shutdown().await;
    }

    #[test]
    fn detect_main_bank_ops_finds_direct_and_nested_api_pre_post_steps() {
        let api_a = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "POST".to_owned(),
            path: "/a".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "API A".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("op_pre".to_owned()),
                    ..make_step("pre-1", ScenarioStepKind::BankOp)
                },
                // Cyclic reference back to POST:/a to ensure cycle guard works
                ScenarioStepSpec {
                    api_key: Some("POST:/a".to_owned()),
                    ..make_step("pre-cycle", ScenarioStepKind::ApiCall)
                },
            ],
            post_steps: vec![ScenarioStepSpec {
                operation_key: Some("op_post".to_owned()),
                ..make_step("post-1", ScenarioStepKind::BankOp)
            }],
            grpc: None,
            assertions: Vec::new(),
            examples: Vec::new(),
        };

        let scenario = ScenarioSpec {
            id: "scn-detect".to_owned(),
            name: "Detect Ops".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: vec![ScenarioStepSpec {
                operation_key: Some("op_setup_only".to_owned()),
                ..make_step("s1", ScenarioStepKind::BankOp)
            }],
            main_steps: vec![
                ScenarioStepSpec {
                    operation_key: Some("op_direct".to_owned()),
                    ..make_step("m1", ScenarioStepKind::BankOp)
                },
                ScenarioStepSpec {
                    api_key: Some("POST:/a".to_owned()),
                    ..make_step("m2", ScenarioStepKind::ApiCall)
                },
                ScenarioStepSpec {
                    operation_key: Some("op_direct".to_owned()),
                    ..make_step("m3-dup", ScenarioStepKind::BankOp)
                },
            ],
            teardown_steps: vec![ScenarioStepSpec {
                operation_key: Some("op_teardown_only".to_owned()),
                ..make_step("t1", ScenarioStepKind::BankOp)
            }],
        };

        let project = base_project(
            "http://127.0.0.1:0",
            vec![api_a],
            BankSpec::default(),
            vec![scenario.clone()],
        );
        let detected = detect_main_bank_ops(&scenario, &project);
        assert_eq!(
            detected,
            vec![
                "op_direct".to_owned(),
                "op_post".to_owned(),
                "op_pre".to_owned()
            ]
        );
    }

    #[test]
    fn scenario_report_to_junit_xml_escapes_special_chars_and_formats_pass_and_fail() {
        let report = ScenarioExecutionReport {
            scenario_id: "scn<&>\"'".to_owned(),
            scenario_name: "Checkout <A & B> \"C\" 'D'\x00\x07".to_owned(),
            env_slug: "local".to_owned(),
            passed: false,
            duration_ms: 123.4,
            setup_results: vec![StepExecutionOutcome {
                step_id: "step-ok".to_owned(),
                phase: ScenarioPhase::Setup,
                kind: ScenarioStepKind::SetVar,
                target: "token".to_owned(),
                passed: true,
                duration_ms: 10.0,
                status_code: None,
                grpc_status: None,
                bytes_sent: 0,
                bytes_received: 0,
                assertions: Vec::new(),
                extracted_vars: BTreeMap::new(),
                captured_mutations: Vec::new(),
                error: None,
            }],
            main_results: vec![StepExecutionOutcome {
                step_id: "step-fail<1>".to_owned(),
                phase: ScenarioPhase::Main,
                kind: ScenarioStepKind::ApiCall,
                target: "GET:/a&b".to_owned(),
                passed: false,
                duration_ms: 50.0,
                status_code: Some(500),
                grpc_status: None,
                bytes_sent: 0,
                bytes_received: 12,
                assertions: vec![AssertionOutcome {
                    target: "status".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!(200)),
                    actual: Some(json!(500)),
                    passed: false,
                    message_zh: "断言失败 <500> & \"err\"".to_owned(),
                    message_en: "Assertion failed: <500> & \"err\" 'x'".to_owned(),
                }],
                extracted_vars: BTreeMap::new(),
                captured_mutations: Vec::new(),
                error: None,
            }],
            teardown_results: Vec::new(),
            final_vars: BTreeMap::new(),
            failed_assertions: 1,
            error: None,
            main_bank_ops: Vec::new(),
            persistent_mutations: Vec::new(),
        };

        let xml = scenario_report_to_junit_xml(&report);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("<testsuites>"));
        assert!(xml.contains("</testsuites>"));
        assert!(xml.contains("tests=\"2\""));
        assert!(xml.contains("failures=\"1\""));
        assert!(xml.contains("&lt;A &amp; B&gt; &quot;C&quot; &apos;D&apos;"));
        assert!(!xml.contains('\x00'));
        assert!(!xml.contains('\x07'));
        assert!(xml.contains(
            "<failure message=\"Assertion failed: &lt;500&gt; &amp; &quot;err&quot; &apos;x&apos;\">"
        ));
    }

    #[test]
    fn scenario_report_to_junit_xml_emits_synthetic_failure_when_steps_passed_but_scenario_failed() {
        let report = ScenarioExecutionReport {
            scenario_id: "scn-cancelled-after-setup".to_owned(),
            scenario_name: "Cancelled After Setup".to_owned(),
            env_slug: "local".to_owned(),
            passed: false,
            duration_ms: 42.0,
            setup_results: vec![StepExecutionOutcome {
                step_id: "setup-1".to_owned(),
                phase: ScenarioPhase::Setup,
                kind: ScenarioStepKind::SetVar,
                target: "token".to_owned(),
                passed: true,
                duration_ms: 12.0,
                status_code: None,
                grpc_status: None,
                bytes_sent: 0,
                bytes_received: 0,
                assertions: Vec::new(),
                extracted_vars: BTreeMap::new(),
                captured_mutations: Vec::new(),
                error: None,
            }],
            main_results: Vec::new(),
            teardown_results: vec![StepExecutionOutcome {
                step_id: "teardown-1".to_owned(),
                phase: ScenarioPhase::Teardown,
                kind: ScenarioStepKind::SetVar,
                target: "cleaned".to_owned(),
                passed: true,
                duration_ms: 5.0,
                status_code: None,
                grpc_status: None,
                bytes_sent: 0,
                bytes_received: 0,
                assertions: Vec::new(),
                extracted_vars: BTreeMap::new(),
                captured_mutations: Vec::new(),
                error: None,
            }],
            final_vars: BTreeMap::new(),
            failed_assertions: 0,
            error: Some(error::load_aborted(
                "场景执行已取消",
                "scenario execution cancelled",
            )),
            main_bank_ops: Vec::new(),
            persistent_mutations: Vec::new(),
        };

        let xml = scenario_report_to_junit_xml(&report);
        assert!(xml.contains("tests=\"3\""), "expected 2 passing steps + 1 synthetic failure: {xml}");
        assert!(xml.contains("failures=\"1\""), "expected failures=1: {xml}");
        assert!(xml.contains("<testcase classname=\"scn-cancelled-after-setup.setup\" name=\"setup-1 (token)\""));
        assert!(xml.contains("<testcase classname=\"scn-cancelled-after-setup.teardown\" name=\"teardown-1 (cleaned)\""));
        assert!(xml.contains("<testcase classname=\"scn-cancelled-after-setup\" name=\"scenario\" time=\"0.000000\">"));
        assert!(xml.contains("<failure message=\"Load test aborted: scenario execution cancelled\">"));
        assert!(xml.contains("[runner.load_aborted]"));
    }

    #[tokio::test]
    async fn multi_protocol_scenario_runs_graphql_grpc_sse_ws_and_cancellable_delay() {
        let gql_api = ApiSpec {
            protocol: ProtocolKind::Graphql,
            directory_path: String::new(),
            method: "POST".to_owned(),
            path: "/graphql".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "GraphQL Quote".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![stub(
                "gql-ok",
                200,
                r#"{"data":{"quote":{"sku":"GQL-100","price":42}}}"#,
            )],
        };

        let grpc_api = ApiSpec {
            protocol: ProtocolKind::Grpc,
            directory_path: String::new(),
            method: "POST".to_owned(),
            path: "/demo.Commerce/GetQuote".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "gRPC GetQuote".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: Some(GrpcMethodSpec {
                proto_asset_key: "commerce.proto".to_owned(),
                service: "demo.Commerce".to_owned(),
                method_name: "GetQuote".to_owned(),
                call_type: GrpcCallType::Unary,
                use_reflection: false,
            }),
            assertions: Vec::new(),
            examples: vec![stub(
                "grpc-ok",
                200,
                r#"{"sku":"${request.body.sku}","note":"quoted"}"#,
            )],
        };

        let mut sse_stub = stub("sse-ok", 200, "");
        sse_stub.sse_events = Some(vec![SseEventSpec {
            event: "tick".to_owned(),
            id: Some("1".to_owned()),
            delay_ms: 0,
            data: "hello-sse".to_owned(),
        }]);
        let sse_api = ApiSpec {
            protocol: ProtocolKind::Sse,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/events".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "SSE Events".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![sse_stub],
        };

        let mut ws_stub = stub("ws-ok", 101, "");
        ws_stub.ws_rules = Some(WsRulesSpec {
            on_connect: Vec::new(),
            on_message: vec![WsOnMessageRule {
                match_operator: MatchOperator::EqualTo,
                match_value: "ping".to_owned(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Text,
                    payload: "pong".to_owned(),
                }],
            }],
            interval_push: None,
        });
        let ws_api = ApiSpec {
            protocol: ProtocolKind::Websocket,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/ws".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "WS Echo".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: vec![ws_stub],
        };

        let mut proto_sources = BTreeMap::new();
        proto_sources.insert("commerce.proto".to_owned(), DEMO_PROTO.to_owned());

        let policy = Arc::new(DesktopLocalPolicy::default());
        let apis = vec![gql_api, grpc_api, sse_api, ws_api];
        let mock_project =
            base_project("http://127.0.0.1:0", apis.clone(), BankSpec::default(), Vec::new());
        let mock = MockServerHandle::start(
            MockServerConfig::new(mock_project, policy.clone())
                .with_proto_sources(proto_sources.clone()),
        )
        .await
        .expect("start multi-protocol mock");
        let base_url = format!("http://127.0.0.1:{}", mock.port());

        let scenario = ScenarioSpec {
            id: "scn-multiproto".to_owned(),
            name: "Multi-Protocol Smoke".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![
                ScenarioStepSpec {
                    api_key: Some("POST:/graphql".to_owned()),
                    override_body: Some(r#"{"query":"query { quote { sku price } }"}"#.to_owned()),
                    extract: vec![ExtractRuleSpec {
                        var: "gql_sku".to_owned(),
                        source: "jsonpath".to_owned(),
                        expr: "$.data.quote.sku".to_owned(),
                        target_set_slug: None,
                    }],
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$.data.quote.price".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(42)),
                    }],
                    ..make_step("call-graphql", ScenarioStepKind::ApiCall)
                },
                ScenarioStepSpec {
                    api_key: Some("/demo.Commerce/GetQuote".to_owned()),
                    override_body: Some(r#"{"sku":"${vars.gql_sku}","quantity":2}"#.to_owned()),
                    assertions: vec![
                        AssertionSpec {
                            target: "grpc_status".to_owned(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!(0)),
                        },
                        AssertionSpec {
                            target: "jsonpath:$.sku".to_owned(),
                            operator: MatchOperator::EqualTo,
                            expected: Some(json!("GQL-100")),
                        },
                    ],
                    ..make_step("call-grpc", ScenarioStepKind::ApiCall)
                },
                ScenarioStepSpec {
                    api_key: Some("GET:/events".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$[0].data".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("hello-sse")),
                    }],
                    ..make_step("call-sse", ScenarioStepKind::ApiCall)
                },
                ScenarioStepSpec {
                    api_key: Some("GET:/ws".to_owned()),
                    override_body: Some("ping".to_owned()),
                    assertions: vec![AssertionSpec {
                        target: "jsonpath:$[0].payload".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("pong")),
                    }],
                    ..make_step("call-ws", ScenarioStepKind::ApiCall)
                },
            ],
            teardown_steps: Vec::new(),
        };

        let cancel_scenario = ScenarioSpec {
            id: "scn-cancel-delay".to_owned(),
            name: "Cancel Delay".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                delay_ms: Some(5_000),
                ..make_step("long-delay", ScenarioStepKind::Delay)
            }],
            teardown_steps: vec![ScenarioStepSpec {
                var_name: Some("cleaned_up".to_owned()),
                value: Some(json!(true)),
                ..make_step("teardown-mark", ScenarioStepKind::SetVar)
            }],
        };

        let project = base_project(
            &base_url,
            apis,
            BankSpec::default(),
            vec![scenario, cancel_scenario],
        );

        let config = ScenarioRunConfig::new(
            project.clone(),
            policy.clone(),
            Arc::new(MemorySecretProvider::new(&[])),
        )
        .with_local_mock_port(mock.port())
        .with_proto_sources(proto_sources.clone());

        let executor = ScenarioExecutor::build(config).await.expect("build executor");
        let report = executor
            .run_scenario("scn-multiproto")
            .await
            .expect("run multiproto");
        assert!(report.passed, "multiproto failed: {:?}", report);
        assert_eq!(report.main_results.len(), 4);
        assert_eq!(report.main_results[1].grpc_status, Some(0));
        executor.close().await;

        // Cancellable Delay test
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_config = ScenarioRunConfig::new(
            project,
            policy,
            Arc::new(MemorySecretProvider::new(&[])),
        )
        .with_local_mock_port(mock.port())
        .with_cancel_rx(cancel_rx);
        let cancel_exec = ScenarioExecutor::build(cancel_config)
            .await
            .expect("build cancel executor");

        let started = Instant::now();
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = cancel_tx.send(true);
        });
        let cancel_report = cancel_exec
            .run_scenario("scn-cancel-delay")
            .await
            .expect("run cancel delay");
        let _ = cancel_handle.await;

        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!cancel_report.passed);
        assert_eq!(
            cancel_report.main_results[0].error.as_ref().map(|e| e.code.as_str()),
            Some("runner.load_aborted")
        );
        assert_eq!(cancel_report.teardown_results.len(), 1);
        assert!(cancel_report.teardown_results[0].passed);
        assert_eq!(cancel_report.final_vars.get("cleaned_up"), Some(&json!(true)));

        cancel_exec.close().await;
        mock.shutdown().await;
    }

    #[tokio::test]
    async fn run_phase_supports_csv_extra_namespaces_and_recursion_depth_guard() {
        let recursive_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/loop".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "Loop API".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: vec![ScenarioStepSpec {
                api_key: Some("GET:/loop".to_owned()),
                ..make_step("loop-pre", ScenarioStepKind::ApiCall)
            }],
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: Vec::new(),
        };

        let project = base_project(
            "http://127.0.0.1:0",
            vec![recursive_api],
            BankSpec::default(),
            Vec::new(),
        );
        let executor = ScenarioExecutor::build(ScenarioRunConfig::new(
            project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(MemorySecretProvider::new(&[])),
        ))
        .await
        .expect("build executor");

        let mut vars = BTreeMap::new();
        let extra = BTreeMap::from([("csv".to_owned(), json!({ "sku": "CSV-888" }))]);
        let steps = vec![
            ScenarioStepSpec {
                var_name: Some("chosen_sku".to_owned()),
                value: Some(json!("${csv.sku}")),
                ..make_step("set-from-csv", ScenarioStepKind::SetVar)
            },
            ScenarioStepSpec {
                api_key: Some("GET:/loop".to_owned()),
                ..make_step("trigger-depth-guard", ScenarioStepKind::ApiCall)
            },
        ];

        let outcomes = executor
            .run_phase(ScenarioPhase::Main, &steps, &mut vars, &extra, true)
            .await;
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].passed);
        assert_eq!(vars.get("chosen_sku"), Some(&json!("CSV-888")));
        assert!(!outcomes[1].passed);
        let err = outcomes[1].error.as_ref().expect("depth error");
        assert_eq!(err.code, "runner.scenario_failed");
        assert!(err.en.contains("nesting depth"));
        assert!(err.en.is_ascii());

        // Unknown scenario returns pure bilingual error
        let missing = executor
            .run_scenario("does-not-exist")
            .await
            .expect_err("missing scenario must fail");
        assert_eq!(missing.code, "runner.scenario_failed");
        assert!(missing.en.is_ascii());
        assert!(!missing.zh.is_ascii());

        executor.close().await;

        // Explicit unknown env_slug fails cleanly at build time
        let bad_env_err = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                base_project("http://127.0.0.1:0", Vec::new(), BankSpec::default(), Vec::new()),
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(MemorySecretProvider::new(&[])),
            )
            .with_env_slug("nonexistent-env"),
        )
        .await
        .expect_err("unknown env slug must fail");
        assert_eq!(bad_env_err.code, "runner.scenario_failed");
        assert!(bad_env_err.en.is_ascii());
        assert!(!bad_env_err.zh.is_ascii());

        // Pre-cancelled scenario still runs teardown and reports failure
        let (_tx, pre_cancelled_rx) = watch::channel(true);
        let pre_cancel_project = base_project(
            "http://127.0.0.1:0",
            Vec::new(),
            BankSpec::default(),
            vec![ScenarioSpec {
                id: "scn-pre-cancel".to_owned(),
                name: "Pre Cancelled".to_owned(),
                description: String::new(),
                variables: BTreeMap::new(),
                setup_steps: Vec::new(),
                main_steps: vec![ScenarioStepSpec {
                    var_name: Some("never_runs".to_owned()),
                    value: Some(json!(1)),
                    ..make_step("main-1", ScenarioStepKind::SetVar)
                }],
                teardown_steps: vec![ScenarioStepSpec {
                    var_name: Some("teardown_ok".to_owned()),
                    value: Some(json!(true)),
                    ..make_step("td-1", ScenarioStepKind::SetVar)
                }],
            }],
        );
        let pre_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                pre_cancel_project,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(MemorySecretProvider::new(&[])),
            )
            .with_cancel_rx(pre_cancelled_rx),
        )
        .await
        .expect("build pre-cancel executor");
        let pre_report = pre_exec
            .run_scenario("scn-pre-cancel")
            .await
            .expect("run pre-cancel");
        assert!(!pre_report.passed);
        assert_eq!(
            pre_report.error.as_ref().map(|e| e.code.as_str()),
            Some("runner.load_aborted")
        );
        assert!(!pre_report.final_vars.contains_key("never_runs"));
        assert_eq!(pre_report.final_vars.get("teardown_ok"), Some(&json!(true)));
        pre_exec.close().await;

        // Cancel arriving ONLY during teardown (after setup & main both succeeded) does not falsely fail report
        let (late_tx, late_rx) = watch::channel(false);
        let late_project = base_project(
            "http://127.0.0.1:0",
            Vec::new(),
            BankSpec::default(),
            vec![ScenarioSpec {
                id: "scn-late-cancel".to_owned(),
                name: "Late Cancel During Teardown".to_owned(),
                description: String::new(),
                variables: BTreeMap::new(),
                setup_steps: vec![ScenarioStepSpec {
                    var_name: Some("setup_done".to_owned()),
                    value: Some(json!(true)),
                    ..make_step("s-1", ScenarioStepKind::SetVar)
                }],
                main_steps: vec![ScenarioStepSpec {
                    var_name: Some("main_done".to_owned()),
                    value: Some(json!(true)),
                    ..make_step("m-1", ScenarioStepKind::SetVar)
                }],
                teardown_steps: vec![ScenarioStepSpec {
                    delay_ms: Some(120),
                    ..make_step("td-delay", ScenarioStepKind::Delay)
                }],
            }],
        );
        let late_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                late_project,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(MemorySecretProvider::new(&[])),
            )
            .with_cancel_rx(late_rx),
        )
        .await
        .expect("build late-cancel executor");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = late_tx.send(true);
        });
        let late_report = late_exec
            .run_scenario("scn-late-cancel")
            .await
            .expect("run late-cancel");
        assert!(
            late_report.passed,
            "cancel arriving only during teardown must not falsely fail report: {:?}",
            late_report.error
        );
        assert!(late_report.error.is_none());
        late_exec.close().await;
    }

    #[tokio::test]
    async fn scenario_writeback_status_code_and_global_shadow_guard() {
        use simmock_protocol::BankHttpConfigSpec;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind target");
        let port = listener.local_addr().expect("addr").port();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let body = r#"{"token":"tok-fresh","shadow":"must-not-clobber"}"#;
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let http_op = BankOperationSpec {
            key: "issue_token".to_owned(),
            name: "Issue Token".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/issue"),
                query: BTreeMap::new(),
                headers: BTreeMap::new(),
                body_format: None,
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(2_000),
                follow_redirects: false,
            }),
            timeout_ms: 3_000,
            max_rows: None,
            is_write: false,
            capture_rules: vec![
                CaptureRuleSpec {
                    var: "token".to_owned(),
                    path: "$.body.token".to_owned(),
                    regex: None,
                    target_set_slug: Some("uat_auth".to_owned()),
                },
                CaptureRuleSpec {
                    var: "uat_auth".to_owned(),
                    path: "$.body.shadow".to_owned(),
                    regex: None,
                    target_set_slug: Some("global".to_owned()),
                },
            ],
        };

        let bank = BankSpec {
            datasources: Vec::new(),
            sets: vec![
                BankVariableSetSpec {
                    slug: "global".to_owned(),
                    name: "Global".to_owned(),
                    description: String::new(),
                    is_builtin: true,
                    variables: Vec::new(),
                    operations: vec![http_op],
                },
                BankVariableSetSpec {
                    slug: "uat_auth".to_owned(),
                    name: "UAT Auth".to_owned(),
                    description: String::new(),
                    is_builtin: false,
                    variables: vec![BankVariableSpec {
                        key: "existing_secret".to_owned(),
                        name: "existing_secret".to_owned(),
                        value: None,
                        is_secret: true,
                        source: "manual".to_owned(),
                        description: None,
                    }],
                    operations: Vec::new(),
                },
            ],
        };

        let scenario = ScenarioSpec {
            id: "scn-writeback".to_owned(),
            name: "Writeback Test".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                operation_key: Some("issue_token".to_owned()),
                assertions: vec![AssertionSpec {
                    target: "status".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!(201)),
                }],
                ..make_step("call-issue", ScenarioStepKind::BankOp)
            }],
            teardown_steps: Vec::new(),
        };

        let err_scenario = ScenarioSpec {
            id: "scn-writeback-err".to_owned(),
            name: "Writeback Assert Error".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                operation_key: Some("issue_token".to_owned()),
                assertions: vec![AssertionSpec {
                    target: "status".to_owned(),
                    operator: MatchOperator::Matches,
                    expected: Some(json!("[invalid-regex")),
                }],
                ..make_step("call-issue-err", ScenarioStepKind::BankOp)
            }],
            teardown_steps: Vec::new(),
        };

        let secret_val = "nested-set-super-secret-xyz";
        let project = base_project(
            &format!("http://127.0.0.1:{port}"),
            Vec::new(),
            bank.clone(),
            vec![scenario, err_scenario],
        );
        let secrets = Arc::new(MemorySecretProvider::new(&[(
            "project/scenario-test/bank-set/uat_auth/existing_secret",
            secret_val,
        )]));

        // 1. allow_persistent_writeback == false: no persistent_mutations, status_code preserved,
        // non-global set object NOT clobbered by global capture named "uat_auth", nested secret stripped.
        let mut caller_sets_ro = bank.sets.clone();
        let ro_exec = ScenarioExecutor::build(ScenarioRunConfig::new(
            project.clone(),
            Arc::new(DesktopLocalPolicy::default()),
            secrets.clone(),
        ))
        .await
        .expect("build ro exec");
        let ro_report = ro_exec
            .run_scenario("scn-writeback")
            .await
            .expect("run ro scenario");
        assert!(ro_report.passed, "ro report failed: {:?}", ro_report.error);
        assert_eq!(ro_report.main_results[0].status_code, Some(201));
        assert!(ro_report.persistent_mutations.is_empty());
        assert_eq!(
            ro_report.final_vars["uat_auth"],
            json!({ "token": "tok-fresh" }),
            "global mirror must not clobber uat_auth set object, and nested secret must be stripped"
        );
        assert_eq!(
            ro_report.final_vars["global"]["uat_auth"],
            json!("must-not-clobber")
        );
        assert!(
            !serde_json::to_string(&ro_report)
                .expect("serialize")
                .contains(secret_val)
        );
        assert!(!crate::bank_manager::apply_mutations_to_sets(
            &mut caller_sets_ro,
            &ro_report.persistent_mutations
        ));
        assert_eq!(caller_sets_ro, bank.sets);

        // Assertion evaluation error also preserves HttpCall status_code.
        let err_report = ro_exec
            .run_scenario("scn-writeback-err")
            .await
            .expect("run err scenario");
        assert!(!err_report.passed);
        assert_eq!(err_report.main_results[0].status_code, Some(201));

        // 2. allow_persistent_writeback == true (non-load): surfaces persistent_mutations to persist.
        let mut caller_sets_rw = bank.sets.clone();
        let rw_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                project.clone(),
                Arc::new(DesktopLocalPolicy::default()),
                secrets.clone(),
            )
            .with_allow_persistent_writeback(true),
        )
        .await
        .expect("build rw exec");
        let rw_report = rw_exec
            .run_scenario("scn-writeback")
            .await
            .expect("run rw scenario");
        assert!(rw_report.passed);
        assert!(!rw_report.persistent_mutations.is_empty());
        assert!(crate::bank_manager::apply_mutations_to_sets(
            &mut caller_sets_rw,
            &rw_report.persistent_mutations
        ));
        assert_eq!(
            caller_sets_rw[1]
                .variables
                .iter()
                .find(|v| v.name == "token")
                .and_then(|v| v.value.as_deref()),
            Some("tok-fresh")
        );

        // 3. LoadWorker caller forces allow_persistent_writeback off even when flag is true.
        let load_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                project.clone(),
                Arc::new(DesktopLocalPolicy::default()),
                secrets.clone(),
            )
            .with_caller(OutboundCaller::LoadWorker)
            .with_allow_persistent_writeback(true),
        )
        .await
        .expect("build load exec");
        let load_report = load_exec
            .run_scenario("scn-writeback")
            .await
            .expect("run load scenario");
        assert!(load_report.passed);
        assert!(load_report.persistent_mutations.is_empty());

        // 4. api.pre_steps mutations propagate into persistent_mutations when enabled, stay empty when false.
        let pre_api = ApiSpec {
            protocol: ProtocolKind::Http,
            directory_path: String::new(),
            method: "GET".to_owned(),
            path: "/after-pre".to_owned(),
            match_type: MatchType::Exact,
            priority: 0,
            name: "After Pre".to_owned(),
            description: String::new(),
            sort_order: 0,
            pre_steps: vec![ScenarioStepSpec {
                var_name: Some("pre_token".to_owned()),
                value: Some(json!("from-pre-step")),
                target_set_slug: Some("uat_auth".to_owned()),
                ..make_step("pre-set-uat", ScenarioStepKind::SetVar)
            }],
            post_steps: Vec::new(),
            grpc: None,
            assertions: Vec::new(),
            examples: Vec::new(),
        };
        let pre_scenario = ScenarioSpec {
            id: "scn-pre-writeback".to_owned(),
            name: "Pre Step Writeback".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                api_key: Some("GET:/after-pre".to_owned()),
                ..make_step("call-after-pre", ScenarioStepKind::ApiCall)
            }],
            teardown_steps: Vec::new(),
        };
        let pre_project = base_project(
            &format!("http://127.0.0.1:{port}"),
            vec![pre_api],
            bank,
            vec![pre_scenario],
        );
        let pre_ro = ScenarioExecutor::build(ScenarioRunConfig::new(
            pre_project.clone(),
            Arc::new(DesktopLocalPolicy::default()),
            secrets.clone(),
        ))
        .await
        .expect("build pre ro");
        let pre_ro_report = pre_ro
            .run_scenario("scn-pre-writeback")
            .await
            .expect("run pre ro");
        assert!(pre_ro_report.passed);
        assert!(pre_ro_report.persistent_mutations.is_empty());

        let pre_rw = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                pre_project,
                Arc::new(DesktopLocalPolicy::default()),
                secrets,
            )
            .with_allow_persistent_writeback(true),
        )
        .await
        .expect("build pre rw");
        let pre_rw_report = pre_rw
            .run_scenario("scn-pre-writeback")
            .await
            .expect("run pre rw");
        assert!(pre_rw_report.passed);
        assert!(
            pre_rw_report.persistent_mutations.iter().any(|m| {
                m.target_set_slug == "uat_auth"
                    && m.key == "pre_token"
                    && m.value == json!("from-pre-step")
            }),
            "api.pre_steps SetVar mutation must appear in persistent_mutations: {:?}",
            pre_rw_report.persistent_mutations
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn run_phase_returns_scrubbed_failure_when_env_secret_lookup_fails() {
        struct FailingEnvSecretProvider {
            leaked_secret: String,
        }

        #[async_trait::async_trait]
        impl SecretProvider for FailingEnvSecretProvider {
            async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
                if secret_ref.ends_with("/API_TOKEN") {
                    return Err(BilingualError::new(
                        "secret.lookup_failed",
                        format!("无法读取密钥 API_TOKEN={}", self.leaked_secret),
                        format!("failed to resolve secret API_TOKEN={}", self.leaked_secret),
                    ));
                }
                Ok(None)
            }
        }

        let leaked = "super-secret-env-value-42";
        let mut project = base_project(
            "http://127.0.0.1:0",
            Vec::new(),
            BankSpec::default(),
            Vec::new(),
        );
        project.environments[0].variables.push(EnvVariableSpec {
            key: "API_TOKEN".to_owned(),
            default_value: None,
            is_secret: true,
            description: String::new(),
        });

        let executor = ScenarioExecutor::build(ScenarioRunConfig::new(
            project,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(FailingEnvSecretProvider {
                leaked_secret: leaked.to_owned(),
            }),
        ))
        .await
        .expect("build executor");

        let steps = vec![ScenarioStepSpec {
            var_name: Some("ran_after_err".to_owned()),
            value: Some(json!("should-not-run")),
            ..make_step("must-not-run", ScenarioStepKind::SetVar)
        }];

        // Non-empty steps: must fail before executing any step and scrub tracked secret value.
        let mut vars = BTreeMap::from([("API_TOKEN".to_owned(), json!(leaked))]);
        let outcomes = executor
            .run_phase(ScenarioPhase::Main, &steps, &mut vars, &BTreeMap::new(), true)
            .await;
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].passed);
        assert_eq!(outcomes[0].step_id, "must-not-run");
        assert!(!vars.contains_key("ran_after_err"));
        let err = outcomes[0].error.as_ref().expect("env init error");
        assert_eq!(err.code, "secret.lookup_failed");
        assert!(!err.zh.contains(leaked) && !err.en.contains(leaked));

        // Empty steps: must still surface the env initialization failure cleanly.
        let mut empty_vars = BTreeMap::from([("API_TOKEN".to_owned(), json!(leaked))]);
        let empty_outcomes = executor
            .run_phase(ScenarioPhase::Main, &[], &mut empty_vars, &BTreeMap::new(), true)
            .await;
        assert_eq!(empty_outcomes.len(), 1);
        assert!(!empty_outcomes[0].passed);
        let empty_err = empty_outcomes[0].error.as_ref().expect("env init error");
        assert_eq!(empty_err.code, "secret.lookup_failed");
        assert!(!empty_err.zh.contains(leaked) && !empty_err.en.contains(leaked));

        executor.close().await;
    }

    #[tokio::test]
    async fn set_var_default_target_global_flag_controls_scope_and_writeback() {
        let project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "set-var-scope".to_owned(),
                name: "Set Var Scope".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: Vec::new(),
            apis: Vec::new(),
            bank: BankSpec {
                datasources: Vec::new(),
                sets: vec![simmock_protocol::builtin_global_set_spec()],
            },
            scenarios: vec![ScenarioSpec {
                id: "scn-scope".to_owned(),
                name: "Scope Test".to_owned(),
                description: String::new(),
                variables: BTreeMap::new(),
                setup_steps: Vec::new(),
                main_steps: vec![ScenarioStepSpec {
                    var_name: Some("session_tag".to_owned()),
                    value: Some(json!("abc")),
                    ..make_step("s1", ScenarioStepKind::SetVar)
                }],
                teardown_steps: Vec::new(),
            }],
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let scenario = project.scenarios[0].clone();

        // Default false: writes only to scenario-local flat scope, no persistent mutation.
        let local_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                project.clone(),
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(MemorySecretProvider::new(&[])),
            )
            .with_allow_persistent_writeback(true),
        )
        .await
        .expect("build local executor");
        let local_report = local_exec
            .run_scenario(&scenario.id)
            .await
            .expect("run local scenario");
        assert!(local_report.passed);
        assert_eq!(local_report.final_vars.get("session_tag"), Some(&json!("abc")));
        assert!(local_report
            .final_vars
            .get("global")
            .and_then(Value::as_object)
            .and_then(|m| m.get("session_tag"))
            .is_none());
        assert!(local_report.persistent_mutations.is_empty());
        local_exec.close().await;

        // Enabled true: writes to vars.global.<k> + flat slot + records mutation for global.
        let global_exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                project,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(MemorySecretProvider::new(&[])),
            )
            .with_allow_persistent_writeback(true)
            .with_set_var_default_target_global(true),
        )
        .await
        .expect("build global executor");
        let global_report = global_exec
            .run_scenario(&scenario.id)
            .await
            .expect("run global scenario");
        assert!(global_report.passed);
        assert_eq!(global_report.final_vars.get("session_tag"), Some(&json!("abc")));
        assert_eq!(
            global_report
                .final_vars
                .get("global")
                .and_then(Value::as_object)
                .and_then(|m| m.get("session_tag")),
            Some(&json!("abc"))
        );
        assert_eq!(global_report.persistent_mutations.len(), 1);
        assert_eq!(global_report.persistent_mutations[0].target_set_slug, "global");
        assert_eq!(global_report.persistent_mutations[0].key, "session_tag");
        global_exec.close().await;
    }

    #[test]
    fn resolve_bank_operation_honors_explicit_target_global_and_rejects_ambiguity() {
        let mk_op = |key: &str| BankOperationSpec {
            key: key.to_owned(),
            name: key.to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: None,
            timeout_ms: 1000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };
        let sets = vec![
            BankVariableSetSpec {
                slug: "set_a".to_owned(),
                name: "Set A".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: Vec::new(),
                operations: vec![mk_op("dup_op"), mk_op("only_a")],
            },
            BankVariableSetSpec {
                slug: "set_b".to_owned(),
                name: "Set B".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: Vec::new(),
                operations: vec![mk_op("dup_op")],
            },
        ];

        assert_eq!(
            resolve_bank_operation(&sets, "dup_op", Some("set_b"), None, "s1")
                .unwrap()
                .0,
            "set_b"
        );
        assert_eq!(
            resolve_bank_operation(&sets, "dup_op", None, Some("set_a"), "s1")
                .unwrap()
                .0,
            "set_a"
        );
        assert_eq!(
            resolve_bank_operation(&sets, "only_a", None, None, "s1")
                .unwrap()
                .0,
            "set_a"
        );
        let ambig = resolve_bank_operation(&sets, "dup_op", None, None, "s1")
            .expect_err("ambiguous op across sets must error");
        assert!(ambig.en.contains("operation_set_slug"), "en={}", ambig.en);
    }

    #[test]
    fn secret_tracker_isolates_same_key_across_bank_sets() {
        let project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "tracker-iso".to_owned(),
                name: "Tracker Iso".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: Vec::new(),
            apis: Vec::new(),
            bank: BankSpec {
                datasources: Vec::new(),
                sets: vec![
                    BankVariableSetSpec {
                        slug: "uat".to_owned(),
                        name: "UAT".to_owned(),
                        description: String::new(),
                        is_builtin: false,
                        variables: vec![BankVariableSpec {
                            key: "token".to_owned(),
                            name: "token".to_owned(),
                            value: None,
                            is_secret: true,
                            source: "manual".to_owned(),
                            description: None,
                        }],
                        operations: Vec::new(),
                    },
                    BankVariableSetSpec {
                        slug: "test".to_owned(),
                        name: "Test".to_owned(),
                        description: String::new(),
                        is_builtin: false,
                        variables: vec![BankVariableSpec {
                            key: "token".to_owned(),
                            name: "token".to_owned(),
                            value: Some("public-test-token".to_owned()),
                            is_secret: false,
                            source: "manual".to_owned(),
                            description: None,
                        }],
                        operations: Vec::new(),
                    },
                ],
            },
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let mut vars = BTreeMap::new();
        vars.insert("uat".to_owned(), json!({ "token": "super-secret-uat-999" }));
        vars.insert("test".to_owned(), json!({ "token": "public-test-token" }));
        let tracker = SecretTracker::from_project_and_vars(&project, "", &vars, None);

        let mutations = vec![
            CapturedVarMutation {
                target_set_slug: "uat".to_owned(),
                key: "token".to_owned(),
                value: json!("new-uat-secret"),
            },
            CapturedVarMutation {
                target_set_slug: "test".to_owned(),
                key: "token".to_owned(),
                value: json!("new-public-test-token"),
            },
        ];
        let kept = tracker.filter_mutations(mutations);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].target_set_slug, "test");
        assert_eq!(kept[0].key, "token");

        let safe_vars = tracker.strip_final_vars(&vars);
        assert!(safe_vars
            .get("uat")
            .and_then(Value::as_object)
            .and_then(|m| m.get("token"))
            .is_none());
        assert_eq!(
            safe_vars
                .get("test")
                .and_then(Value::as_object)
                .and_then(|m| m.get("token")),
            Some(&json!("public-test-token"))
        );
    }

    #[tokio::test]
    async fn recording_secret_provider_uses_only_single_canonical_ref() {
        #[derive(Default)]
        struct RecordingSecretProvider {
            calls: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl SecretProvider for RecordingSecretProvider {
            async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
                self.calls.lock().unwrap().push(secret_ref.to_owned());
                Ok(None)
            }
        }

        let project = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "canon-proj".to_owned(),
                name: "Canon".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: vec![EnvironmentSpec {
                slug: "dev".to_owned(),
                name: "Dev".to_owned(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "API_TOKEN".to_owned(),
                    default_value: None,
                    is_secret: true,
                    description: String::new(),
                }],
            }],
            apis: Vec::new(),
            bank: BankSpec {
                datasources: Vec::new(),
                sets: vec![
                    BankVariableSetSpec {
                        slug: "global".to_owned(),
                        name: "Global".to_owned(),
                        description: String::new(),
                        is_builtin: true,
                        variables: vec![BankVariableSpec {
                            key: "g_key".to_owned(),
                            name: "G_SYM".to_owned(),
                            value: None,
                            is_secret: true,
                            source: "manual".to_owned(),
                            description: None,
                        }],
                        operations: Vec::new(),
                    },
                    BankVariableSetSpec {
                        slug: "uat".to_owned(),
                        name: "UAT".to_owned(),
                        description: String::new(),
                        is_builtin: false,
                        variables: vec![BankVariableSpec {
                            key: "u_key".to_owned(),
                            name: "U_SYM".to_owned(),
                            value: None,
                            is_secret: true,
                            source: "manual".to_owned(),
                            description: None,
                        }],
                        operations: Vec::new(),
                    },
                ],
            },
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let recorder = Arc::new(RecordingSecretProvider::default());
        let exec = ScenarioExecutor::build(
            ScenarioRunConfig::new(
                project,
                Arc::new(DesktopLocalPolicy::default()),
                recorder.clone(),
            )
            .with_domain("project"),
        )
        .await
        .expect("build executor");
        let empty_scenario = ScenarioSpec {
            id: "s".to_owned(),
            name: "s".to_owned(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: Vec::new(),
            teardown_steps: Vec::new(),
        };
        let _ = exec.init_env().await.unwrap();
        let _ = exec.init_variables(&empty_scenario).await.unwrap();

        let recorded = recorder.calls.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                "project/canon-proj/env/dev/API_TOKEN".to_owned(),
                "project/canon-proj/bank-set/global/g_key".to_owned(),
                "project/canon-proj/bank-set/uat/u_key".to_owned(),
            ]
        );
        exec.close().await;
    }
}
