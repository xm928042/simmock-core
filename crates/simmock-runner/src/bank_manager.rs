//! Unified Data Bank connector manager caching SQL pools and Redis handles.
//!
//! Coordinates datasource validation, lexical read-only guards, SQL parameterization &
//! Redis argument template rendering, runtime [`SecretProvider`] lookup, per-call
//! [`OutboundPolicy`] enforcement, timeouts, and [`CaptureRuleSpec`] JSONPath extraction.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use simmock_matcher::{compile_linear_regex, eval_jsonpath, JsonPathResult};
use simmock_protocol::{
    bank_var_symbol, BankOperationSpec, BankOperationType, BankVariableSetSpec, BankVariableSpec,
    CaptureRuleSpec, DataSourceSpec, DataSourceType,
};
use simmock_template::{
    OutboundCaller, OutboundContext, OutboundPolicy, TemplateEngine, VarExpandOptions,
};
use tokio::sync::RwLock;

use crate::bank_guard::{validate_redis_command, validate_sql_access_for_dialect, SqlDialect};
use crate::error::{self, BilingualError};
use crate::http_client::{
    encode_multipart_form_data, generate_multipart_boundary, MultipartField, MultipartFieldValue,
    RunnerHttpClient, RunnerHttpRequest,
};
use crate::redis_connector::{
    connect_redis, execute_redis_command_with_retry_hint, ping_redis_with_retry_hint,
    RedisConnectContext, RedisExecutionResult, RedisFailureKind, RedisPoolHandle,
};
use crate::secrets::SecretProvider;
use crate::sql_compiler::compile_parameterized_sql;
pub use crate::sql_connector::{clamp_bank_timeout_ms, MAX_BANK_TIMEOUT_MS};
use crate::sql_connector::{
    build_policy_url_for_datasource, clamp_pool_max_connections, clamp_sql_max_rows,
    connect_sql_pool, datasource_dialect, execute_sql_query, ping_sql_pool, resolve_sqlite_path,
    SqlConnectContext, SqlExecutionResult, SqlPoolHandle, DEFAULT_BANK_POOL_CONNECTIONS,
    DEFAULT_BANK_TIMEOUT_MS, DEFAULT_SQL_MAX_ROWS,
};

const SERVER_MANAGED_HOST: &str = "<server-managed>";

/// Default timeout in milliseconds for Data Bank `HttpCall` operations.
pub const DEFAULT_HTTP_BANK_TIMEOUT_MS: u64 = 5_000;

/// Maximum timeout in milliseconds permitted for Data Bank `HttpCall` operations (120 seconds).
pub const MAX_HTTP_BANK_TIMEOUT_MS: u64 = 120_000;

/// Clamps an HTTP Data Bank timeout to `1..=MAX_HTTP_BANK_TIMEOUT_MS`, falling back to
/// `default_ms` (or [`DEFAULT_HTTP_BANK_TIMEOUT_MS`] when both are zero).
#[must_use]
pub const fn clamp_http_bank_timeout_ms(requested_ms: u64, default_ms: u64) -> u64 {
    let raw = if requested_ms > 0 {
        requested_ms
    } else if default_ms > 0 {
        default_ms
    } else {
        DEFAULT_HTTP_BANK_TIMEOUT_MS
    };
    if raw > MAX_HTTP_BANK_TIMEOUT_MS {
        MAX_HTTP_BANK_TIMEOUT_MS
    } else {
        raw
    }
}

/// Scrubs all known secret values from `text`, replacing matches with `[REDACTED]`.
#[must_use]
pub fn scrub_text_with_secret_values(text: &str, secrets: &[String]) -> String {
    if secrets.is_empty() || text.is_empty() {
        return text.to_owned();
    }
    let mut out = text.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            out = error::scrub_secret(&out, Some(secret));
        }
    }
    out
}

/// Recursively scrubs all known secret values from JSON keys and string values.
#[must_use]
pub fn scrub_json_with_secret_values(value: Value, secrets: &[String]) -> Value {
    if secrets.is_empty() {
        return value;
    }
    match value {
        Value::String(s) => Value::String(scrub_text_with_secret_values(&s, secrets)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| scrub_json_with_secret_values(v, secrets))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    (
                        scrub_text_with_secret_values(&k, secrets),
                        scrub_json_with_secret_values(v, secrets),
                    )
                })
                .collect(),
        ),
        other => other,
    }
}

/// Configuration for [`BankConnectorManager`].
#[derive(Clone)]
pub struct BankConnectorConfig {
    outbound_policy: Arc<dyn OutboundPolicy>,
    secret_provider: Arc<dyn SecretProvider>,
    caller: OutboundCaller,
    local_mock_port: Option<u16>,
    max_connections_per_pool: u32,
    default_timeout_ms: u64,
    default_max_rows: u32,
    sqlite_root: Option<PathBuf>,
}

impl fmt::Debug for BankConnectorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankConnectorConfig")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("max_connections_per_pool", &self.max_connections_per_pool)
            .field("default_timeout_ms", &self.default_timeout_ms)
            .field("default_max_rows", &self.default_max_rows)
            .field("sqlite_root", &self.sqlite_root)
            .finish()
    }
}

impl BankConnectorConfig {
    /// Creates a new configuration with required outbound policy and secret provider.
    #[must_use]
    pub fn new(
        outbound_policy: Arc<dyn OutboundPolicy>,
        secret_provider: Arc<dyn SecretProvider>,
    ) -> Self {
        Self {
            outbound_policy,
            secret_provider,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections_per_pool: DEFAULT_BANK_POOL_CONNECTIONS,
            default_timeout_ms: DEFAULT_BANK_TIMEOUT_MS,
            default_max_rows: DEFAULT_SQL_MAX_ROWS,
            sqlite_root: None,
        }
    }

    /// Overrides the [`OutboundCaller`] passed to [`OutboundPolicy::check_url`].
    #[must_use]
    pub const fn with_caller(mut self, caller: OutboundCaller) -> Self {
        self.caller = caller;
        self
    }

    /// Configures the local mock port for desktop companion loop prevention.
    #[must_use]
    pub const fn with_local_mock_port(mut self, local_mock_port: Option<u16>) -> Self {
        self.local_mock_port = local_mock_port;
        self
    }

    /// Sets max connections per SQL pool (clamped to `1..=32`).
    #[must_use]
    pub const fn with_max_connections_per_pool(mut self, max_connections: u32) -> Self {
        self.max_connections_per_pool = clamp_pool_max_connections(max_connections);
        self
    }

    /// Sets default operation/connect timeout in milliseconds (`0` falls back to default; clamped to `1..=MAX_BANK_TIMEOUT_MS`).
    #[must_use]
    pub const fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = clamp_bank_timeout_ms(timeout_ms, DEFAULT_BANK_TIMEOUT_MS);
        self
    }

    /// Sets default SQL row cap (clamped to `1..=10_000`).
    #[must_use]
    pub const fn with_default_max_rows(mut self, max_rows: u32) -> Self {
        self.default_max_rows = clamp_sql_max_rows(Some(max_rows));
        self
    }

    /// Sets optional workspace root confining local SQLite files.
    #[must_use]
    pub fn with_sqlite_root(mut self, sqlite_root: Option<PathBuf>) -> Self {
        self.sqlite_root = sqlite_root;
        self
    }

    /// Returns the effective max connections per SQL pool.
    #[must_use]
    pub const fn max_connections_per_pool(&self) -> u32 {
        self.max_connections_per_pool
    }

    /// Returns the default timeout in milliseconds.
    #[must_use]
    pub const fn default_timeout_ms(&self) -> u64 {
        self.default_timeout_ms
    }

    /// Returns the default SQL max rows limit.
    #[must_use]
    pub const fn default_max_rows(&self) -> u32 {
        self.default_max_rows
    }

    /// Returns the configured SQLite root directory, if any.
    #[must_use]
    pub fn sqlite_root(&self) -> Option<&Path> {
        self.sqlite_root.as_deref()
    }
}

/// Connectivity probe result returned by [`BankConnectorManager::test_connection`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DataSourceHealthReport {
    /// Datasource key tested.
    pub datasource_key: String,
    /// Datasource engine type.
    pub db_type: DataSourceType,
    /// Whether the probe succeeded.
    pub ok: bool,
    /// Round-trip latency in milliseconds.
    pub latency_ms: f64,
}

/// Structured HTTP response details returned for `BankOperationType::HttpCall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BankHttpExecutionResult {
    /// Final HTTP response status code.
    pub status_code: u16,
    /// Final URL after any redirects.
    pub final_url: String,
    /// Response headers map.
    pub headers: BTreeMap<String, String>,
    /// Parsed JSON body when valid JSON, string otherwise, or `null` when empty.
    ///
    /// When returned from [`BankConnectorManager::execute_operation_with_sets`], the single
    /// parsed body lives in [`BankOperationResult::result_json`]`["body"]` and this field is
    /// set to `Value::Null` to avoid doubling peak memory for large responses.
    pub body: serde_json::Value,
    /// HTTP request round-trip duration in milliseconds.
    pub duration_ms: f64,
}

/// Captured variable mutation targeting a specific variable set slug.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedVarMutation {
    /// Destination variable set slug (`"global"`, owning set slug, or explicit `target_set_slug`).
    pub target_set_slug: String,
    /// Captured variable name.
    pub key: String,
    /// Captured JSON value.
    pub value: serde_json::Value,
}

/// Structured result of executing a [`BankOperationSpec`] via [`BankConnectorManager`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BankOperationResult {
    /// Executed operation key.
    pub operation_key: String,
    /// Target datasource key (empty for `http_call`).
    pub datasource_key: String,
    /// Operation engine type (`db_query`, `redis_cmd`, or `http_call`).
    pub op_type: BankOperationType,
    /// SQL execution details when `op_type == BankOperationType::DbQuery`.
    pub sql: Option<SqlExecutionResult>,
    /// Redis execution details when `op_type == BankOperationType::RedisCmd`.
    pub redis: Option<RedisExecutionResult>,
    /// HTTP execution details when `op_type == BankOperationType::HttpCall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<BankHttpExecutionResult>,
    /// Unified JSON representation evaluated by `capture_rules`.
    pub result_json: serde_json::Value,
    /// Variables extracted by `op.capture_rules` keyed by variable name.
    pub captured_vars: BTreeMap<String, serde_json::Value>,
    /// Ordered capture mutations routed to their resolved `target_set_slug`.
    #[serde(default)]
    pub captured_mutations: Vec<CapturedVarMutation>,
    /// `true` only when `allow_persistent_writeback` was enabled and mutations were written back.
    #[serde(default)]
    pub persistent_writeback_applied: bool,
    /// End-to-end execution duration in milliseconds.
    pub duration_ms: f64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolCacheKey {
    datasource_key: String,
    db_type: DataSourceType,
    host: String,
    port: Option<u16>,
    database_name: String,
    username: String,
    secret_sha256: [u8; 32],
}

impl PoolCacheKey {
    fn from_datasource(ds: &DataSourceSpec, secret: Option<&str>) -> Self {
        let mut hasher = Sha256::new();
        match secret {
            Some(s) => {
                hasher.update([1_u8]);
                hasher.update(s.as_bytes());
            }
            None => {
                hasher.update([0_u8]);
            }
        }
        let digest = hasher.finalize();
        let mut secret_sha256 = [0_u8; 32];
        secret_sha256.copy_from_slice(&digest);

        Self {
            datasource_key: ds.key.clone(),
            db_type: ds.db_type,
            host: ds.host.trim().to_owned(),
            port: ds.port,
            database_name: ds.database_name.trim().to_owned(),
            username: ds.username.trim().to_owned(),
            secret_sha256,
        }
    }
}

/// Unified Data Bank connector manager with pool caching, policy enforcement, and variable capture.
pub struct BankConnectorManager {
    config: BankConnectorConfig,
    sqlite_root: RwLock<Option<PathBuf>>,
    sql_pools: RwLock<HashMap<PoolCacheKey, SqlPoolHandle>>,
    redis_pools: RwLock<HashMap<PoolCacheKey, RedisPoolHandle>>,
}

impl fmt::Debug for BankConnectorManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankConnectorManager")
            .field("config", &self.config)
            .finish()
    }
}

impl BankConnectorManager {
    /// Creates a new [`BankConnectorManager`] with empty connection caches.
    #[must_use]
    pub fn new(config: BankConnectorConfig) -> Self {
        let initial_sqlite_root = config.sqlite_root.clone();
        Self {
            config,
            sqlite_root: RwLock::new(initial_sqlite_root),
            sql_pools: RwLock::new(HashMap::new()),
            redis_pools: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the active runtime SQLite root directory, if configured.
    pub async fn sqlite_root(&self) -> Option<PathBuf> {
        self.sqlite_root.read().await.clone()
    }

    /// Updates the runtime SQLite root directory and evicts cached SQLite pools.
    pub async fn update_sqlite_root(&self, sqlite_root: Option<PathBuf>) {
        {
            let mut root_guard = self.sqlite_root.write().await;
            *root_guard = sqlite_root;
        }
        let evicted: Vec<SqlPoolHandle> = {
            let mut pools = self.sql_pools.write().await;
            let sqlite_keys: Vec<PoolCacheKey> = pools
                .keys()
                .filter(|k| k.db_type == DataSourceType::Sqlite)
                .cloned()
                .collect();
            sqlite_keys
                .into_iter()
                .filter_map(|k| pools.remove(&k))
                .collect()
        };
        for pool in evicted {
            pool.close().await;
        }
    }

    fn validate_datasource_runnable(ds: &DataSourceSpec) -> Result<(), BilingualError> {
        if !ds.is_enabled {
            return Err(error::datasource_disabled(&ds.key));
        }
        if ds.host.trim() == SERVER_MANAGED_HOST || ds.database_name.trim() == SERVER_MANAGED_HOST {
            return Err(error::datasource_server_managed(&ds.key));
        }
        Ok(())
    }

    async fn resolve_secret(&self, ds: &DataSourceSpec) -> Result<Option<String>, BilingualError> {
        if let Some(secret_ref) = ds.secret_ref.as_deref().filter(|s| !s.trim().is_empty()) {
            let secret = self.config.secret_provider.require_secret(secret_ref).await?;
            Ok(Some(secret))
        } else {
            Ok(None)
        }
    }

    async fn enforce_outbound_policy(&self, ds: &DataSourceSpec) -> Result<(), BilingualError> {
        let policy_url = build_policy_url_for_datasource(ds)?;
        let outbound_ctx = OutboundContext {
            caller: Some(self.config.caller),
            local_mock_port: self.config.local_mock_port,
            hop_count: 0,
        };
        self.config
            .outbound_policy
            .check_url(&policy_url, &outbound_ctx)
            .await
            .map_err(BilingualError::from)
    }

    fn compute_deadline(effective_timeout_ms: u64) -> Instant {
        let now = Instant::now();
        now.checked_add(Duration::from_millis(effective_timeout_ms))
            .unwrap_or_else(|| now + Duration::from_millis(MAX_BANK_TIMEOUT_MS))
    }

    fn remaining_timeout_ms(deadline: Instant, total_timeout_ms: u64) -> Result<u64, BilingualError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(error::timeout(
                format!("数据银行操作超时（{total_timeout_ms} ms）"),
                format!("Data Bank operation timed out after {total_timeout_ms} ms"),
            ));
        }
        let rem = deadline.saturating_duration_since(now).as_millis();
        Ok(u64::try_from(rem).unwrap_or(u64::MAX).max(1))
    }

    async fn get_or_connect_sql_pool(
        &self,
        ds: &DataSourceSpec,
        secret: Option<&str>,
        timeout_ms: u64,
    ) -> Result<SqlPoolHandle, BilingualError> {
        let key = PoolCacheKey::from_datasource(ds, secret);
        let cached = {
            let guard = self.sql_pools.read().await;
            guard.get(&key).cloned()
        };

        let effective_sqlite_root = self.sqlite_root.read().await.clone();

        if let Some(pool) = cached {
            if ds.db_type == DataSourceType::Sqlite {
                // Re-verify sqlite_root containment on every use in case of filesystem symlink changes.
                let _ = resolve_sqlite_path(ds, effective_sqlite_root.as_deref())?;
            } else {
                // Always re-check OutboundPolicy even on cache hit so policy changes take effect immediately.
                self.enforce_outbound_policy(ds).await?;
            }
            return Ok(pool);
        }

        let ctx = SqlConnectContext {
            outbound_policy: self.config.outbound_policy.as_ref(),
            caller: self.config.caller,
            local_mock_port: self.config.local_mock_port,
            max_connections: self.config.max_connections_per_pool,
            timeout_ms,
            sqlite_root: effective_sqlite_root.as_deref(),
        };
        let created = connect_sql_pool(ds, secret, &ctx).await?;

        let (selected, redundant) = {
            let mut guard = self.sql_pools.write().await;
            if let Some(existing) = guard.get(&key).cloned() {
                (existing, Some(created))
            } else {
                guard.insert(key, created.clone());
                (created, None)
            }
        };

        if let Some(extra) = redundant {
            extra.close().await;
        }
        Ok(selected)
    }

    async fn evict_redis_handle_if_matching(&self, key: &PoolCacheKey, handle_id: u64) {
        let mut guard = self.redis_pools.write().await;
        if guard
            .get(key)
            .is_some_and(|cached| cached.handle_id() == handle_id)
        {
            guard.remove(key);
        }
    }

    async fn get_or_connect_redis_handle(
        &self,
        ds: &DataSourceSpec,
        secret: Option<&str>,
        timeout_ms: u64,
    ) -> Result<(RedisPoolHandle, bool), BilingualError> {
        let key = PoolCacheKey::from_datasource(ds, secret);
        let cached = {
            let guard = self.redis_pools.read().await;
            guard.get(&key).cloned()
        };

        if let Some(handle) = cached {
            // Always re-check OutboundPolicy even on cache hit so policy changes take effect immediately.
            self.enforce_outbound_policy(ds).await?;
            return Ok((handle, true));
        }

        let ctx = RedisConnectContext {
            outbound_policy: self.config.outbound_policy.as_ref(),
            caller: self.config.caller,
            local_mock_port: self.config.local_mock_port,
            timeout_ms,
        };
        let created = connect_redis(ds, secret, &ctx).await?;

        let (selected, was_cached) = {
            let mut guard = self.redis_pools.write().await;
            if let Some(existing) = guard.get(&key).cloned() {
                (existing, true)
            } else {
                guard.insert(key, created.clone());
                (created, false)
            }
        };
        Ok((selected, was_cached))
    }

    async fn execute_redis_with_recovery(
        &self,
        ds: &DataSourceSpec,
        secret: Option<&str>,
        command: &str,
        args: &[String],
        deadline: Instant,
        total_timeout: u64,
    ) -> Result<RedisExecutionResult, BilingualError> {
        let key = PoolCacheKey::from_datasource(ds, secret);
        let rem_connect = Self::remaining_timeout_ms(deadline, total_timeout)?;
        let (handle, was_cached) = self
            .get_or_connect_redis_handle(ds, secret, rem_connect)
            .await?;
        let rem_exec = Self::remaining_timeout_ms(deadline, total_timeout)?;

        match execute_redis_command_with_retry_hint(&handle, command, args, rem_exec, secret).await
        {
            Ok(res) => Ok(res),
            Err((err, RedisFailureKind::Command)) => Err(err),
            Err((err, RedisFailureKind::Timeout)) => {
                self.evict_redis_handle_if_matching(&key, handle.handle_id())
                    .await;
                Err(err)
            }
            Err((err, RedisFailureKind::ConnectionDropped)) => {
                self.evict_redis_handle_if_matching(&key, handle.handle_id())
                    .await;
                if !was_cached {
                    return Err(err);
                }
                let Ok(rem_reconnect) = Self::remaining_timeout_ms(deadline, total_timeout) else {
                    return Err(err);
                };
                let (fresh_handle, _) = self
                    .get_or_connect_redis_handle(ds, secret, rem_reconnect)
                    .await?;
                let rem_retry = Self::remaining_timeout_ms(deadline, total_timeout)?;
                match execute_redis_command_with_retry_hint(
                    &fresh_handle,
                    command,
                    args,
                    rem_retry,
                    secret,
                )
                .await
                {
                    Ok(res) => Ok(res),
                    Err((retry_err, RedisFailureKind::Command)) => Err(retry_err),
                    Err((retry_err, RedisFailureKind::ConnectionDropped | RedisFailureKind::Timeout)) => {
                        self.evict_redis_handle_if_matching(&key, fresh_handle.handle_id())
                            .await;
                        Err(retry_err)
                    }
                }
            }
        }
    }

    async fn ping_redis_with_recovery(
        &self,
        ds: &DataSourceSpec,
        secret: Option<&str>,
        deadline: Instant,
        total_timeout: u64,
    ) -> Result<f64, BilingualError> {
        let key = PoolCacheKey::from_datasource(ds, secret);
        let rem_connect = Self::remaining_timeout_ms(deadline, total_timeout)?;
        let (handle, was_cached) = self
            .get_or_connect_redis_handle(ds, secret, rem_connect)
            .await?;
        let rem_ping = Self::remaining_timeout_ms(deadline, total_timeout)?;

        match ping_redis_with_retry_hint(&handle, rem_ping, secret).await {
            Ok(latency) => Ok(latency),
            Err((err, RedisFailureKind::Command)) => Err(err),
            Err((err, RedisFailureKind::Timeout)) => {
                self.evict_redis_handle_if_matching(&key, handle.handle_id())
                    .await;
                Err(err)
            }
            Err((err, RedisFailureKind::ConnectionDropped)) => {
                self.evict_redis_handle_if_matching(&key, handle.handle_id())
                    .await;
                if !was_cached {
                    return Err(err);
                }
                let Ok(rem_reconnect) = Self::remaining_timeout_ms(deadline, total_timeout) else {
                    return Err(err);
                };
                let (fresh_handle, _) = self
                    .get_or_connect_redis_handle(ds, secret, rem_reconnect)
                    .await?;
                let rem_retry = Self::remaining_timeout_ms(deadline, total_timeout)?;
                match ping_redis_with_retry_hint(&fresh_handle, rem_retry, secret).await {
                    Ok(latency) => Ok(latency),
                    Err((retry_err, RedisFailureKind::Command)) => Err(retry_err),
                    Err((retry_err, RedisFailureKind::ConnectionDropped | RedisFailureKind::Timeout)) => {
                        self.evict_redis_handle_if_matching(&key, fresh_handle.handle_id())
                            .await;
                        Err(retry_err)
                    }
                }
            }
        }
    }

    /// Executes a [`BankOperationSpec`] against `ds` with template evaluation, safety guards,
    /// runtime secret lookup, policy checks, and JSONPath/regex variable capture.
    ///
    /// Persistent writeback to variable sets is disabled on this convenience wrapper.
    pub async fn execute_operation(
        &self,
        ds: &DataSourceSpec,
        op: &BankOperationSpec,
        template_ctx: &serde_json::Value,
        explicit_params: &[serde_json::Value],
    ) -> Result<BankOperationResult, BilingualError> {
        self.execute_operation_with_sets(
            Some(ds),
            op,
            "global",
            template_ctx,
            explicit_params,
            None,
            None,
            false,
        )
        .await
    }

    /// Executes a [`BankOperationSpec`] (SQL, Redis, or outbound HTTP) with isolated `runtime_env`,
    /// named `var_sets`, and an explicit `allow_persistent_writeback` guard.
    ///
    /// When `allow_persistent_writeback == false` (mandatory for Mock execution), `var_sets` is
    /// strictly read-only and all captured mutations are returned exclusively in
    /// [`BankOperationResult::captured_mutations`].
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_operation_with_sets(
        &self,
        ds: Option<&DataSourceSpec>,
        op: &BankOperationSpec,
        owning_set_slug: &str,
        template_ctx: &serde_json::Value,
        explicit_params: &[serde_json::Value],
        runtime_env: Option<&Map<String, Value>>,
        var_sets: Option<&mut [BankVariableSetSpec]>,
        allow_persistent_writeback: bool,
    ) -> Result<BankOperationResult, BilingualError> {
        let started = Instant::now();
        let effective_owning_set = {
            let trimmed = owning_set_slug.trim();
            if trimmed.is_empty() {
                "global"
            } else {
                trimmed
            }
        };

        let effective_ctx = build_effective_bank_context(
            template_ctx,
            runtime_env,
            var_sets.as_deref(),
        );

        let effective_timeout =
            clamp_bank_timeout_ms(op.timeout_ms, self.config.default_timeout_ms);

        let mut http_rendered_headers = BTreeMap::new();
        let (sql, redis, mut http, datasource_key) = if op.op_type == BankOperationType::HttpCall {
            let http_timeout = op
                .http_config
                .as_ref()
                .and_then(|c| c.timeout_ms)
                .filter(|&t| t > 0)
                .unwrap_or_else(|| {
                    if op.timeout_ms > 0 {
                        op.timeout_ms
                    } else if self.config.default_timeout_ms > 0 {
                        self.config.default_timeout_ms
                    } else {
                        DEFAULT_HTTP_BANK_TIMEOUT_MS
                    }
                });
            let http_timeout = clamp_http_bank_timeout_ms(http_timeout, DEFAULT_HTTP_BANK_TIMEOUT_MS);
            let http_res = match Box::pin(self.execute_http_operation(
                op,
                &effective_ctx,
                http_timeout,
                &mut http_rendered_headers,
            ))
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    let secrets = collect_http_secrets(
                        self.config.secret_provider.as_ref(),
                        op,
                        &effective_ctx,
                        var_sets.as_deref(),
                        &http_rendered_headers,
                    )
                    .await;
                    return Err(scrub_error_secrets(err, &secrets));
                }
            };
            (None, None, Some(http_res), String::new())
        } else {
            let ds = ds.ok_or_else(|| {
                error::datasource_type_mismatch(
                    format!("操作 `{}` 需要绑定可用的数据源", op.key),
                    format!(
                        "Operation `{}` requires an enabled datasource",
                        error::sanitize_ascii(&op.key)
                    ),
                )
            })?;

            // 1. Validate datasource availability and operation/datasource engine compatibility.
            Self::validate_datasource_runnable(ds)?;
            match (op.op_type, ds.db_type) {
                (
                    BankOperationType::DbQuery,
                    DataSourceType::Mysql | DataSourceType::Postgres | DataSourceType::Sqlite,
                )
                | (BankOperationType::RedisCmd, DataSourceType::Redis) => {}
                (BankOperationType::DbQuery, DataSourceType::Redis) => {
                    return Err(error::datasource_type_mismatch(
                        format!(
                            "操作 `{}` 为 SQL 查询，不能对 Redis 数据源 `{}` 执行",
                            op.key, ds.key
                        ),
                        format!(
                            "Operation `{}` is a SQL query and cannot run on Redis datasource `{}`",
                            error::sanitize_ascii(&op.key),
                            error::sanitize_ascii(&ds.key)
                        ),
                    ));
                }
                (BankOperationType::RedisCmd, other) => {
                    return Err(error::datasource_type_mismatch(
                        format!(
                            "操作 `{}` 为 Redis 命令，不能对 `{other:?}` 数据源 `{}` 执行",
                            op.key, ds.key
                        ),
                        format!(
                            "Operation `{}` is a Redis command and cannot run on `{other:?}` datasource `{}`",
                            error::sanitize_ascii(&op.key),
                            error::sanitize_ascii(&ds.key)
                        ),
                    ));
                }
                (BankOperationType::HttpCall, _) => unreachable!("handled above"),
            }

            // 2. Run lexical read-only guards and template compilation BEFORE any secret lookup or connection.
            enum PreparedOperation {
                Sql {
                    compiled: crate::sql_compiler::CompiledSqlQuery,
                    kind: crate::bank_guard::SqlStatementKind,
                },
                Redis {
                    command: String,
                    args: Vec<String>,
                },
            }

            let prepared = match op.op_type {
                BankOperationType::DbQuery => {
                    let dialect: SqlDialect = datasource_dialect(ds.db_type)?;
                    let sql_text = op.sql_text.as_deref().unwrap_or("");
                    let _pre_analysis =
                        validate_sql_access_for_dialect(sql_text, dialect, op.is_write)?;
                    let mut engine = TemplateEngine::new();
                    let expanded_ctx =
                        engine.expand_context_vars(&effective_ctx, VarExpandOptions::default())?;
                    let compiled = compile_parameterized_sql(
                        sql_text,
                        dialect,
                        &mut engine,
                        &expanded_ctx,
                        explicit_params,
                    )?;
                    let post_analysis =
                        validate_sql_access_for_dialect(&compiled.sql, dialect, op.is_write)?;
                    PreparedOperation::Sql {
                        compiled,
                        kind: post_analysis.kind,
                    }
                }
                BankOperationType::RedisCmd => {
                    let raw_cmd = op.redis_command.as_deref().unwrap_or("");
                    let raw_args = op.redis_args.as_deref().unwrap_or(&[]);
                    let mut engine = TemplateEngine::new();
                    let expanded_ctx =
                        engine.expand_context_vars(&effective_ctx, VarExpandOptions::default())?;
                    let mut rendered_args = Vec::with_capacity(raw_args.len());
                    for arg in raw_args {
                        if arg.contains("${") {
                            let rendered = engine.render_text(arg, &expanded_ctx)?;
                            rendered_args.push(rendered);
                        } else {
                            rendered_args.push(arg.clone());
                        }
                    }
                    let normalized_cmd =
                        validate_redis_command(raw_cmd, &rendered_args, op.is_write)?;
                    PreparedOperation::Redis {
                        command: normalized_cmd,
                        args: rendered_args,
                    }
                }
                BankOperationType::HttpCall => unreachable!("handled above"),
            };

            // 3. Execute within overall timeout budget (secret lookup + policy check + pool + execution).
            let deadline = Self::compute_deadline(effective_timeout);
            let exec_fut = async {
                let secret = self.resolve_secret(ds).await?;

                match prepared {
                    PreparedOperation::Sql { compiled, kind } => {
                        let rem_connect = Self::remaining_timeout_ms(deadline, effective_timeout)?;
                        let pool = self
                            .get_or_connect_sql_pool(ds, secret.as_deref(), rem_connect)
                            .await?;
                        let rem_exec = Self::remaining_timeout_ms(deadline, effective_timeout)?;
                        let max_rows = Some(
                            op.max_rows
                                .filter(|&n| n > 0)
                                .unwrap_or(self.config.default_max_rows),
                        );
                        let sql_res = execute_sql_query(
                            &pool,
                            &compiled,
                            kind,
                            max_rows,
                            rem_exec,
                            secret.as_deref(),
                        )
                        .await?;
                        Ok::<_, BilingualError>((Some(sql_res), None))
                    }
                    PreparedOperation::Redis { command, args } => {
                        let redis_res = self
                            .execute_redis_with_recovery(
                                ds,
                                secret.as_deref(),
                                &command,
                                &args,
                                deadline,
                                effective_timeout,
                            )
                            .await?;
                        Ok::<_, BilingualError>((None, Some(redis_res)))
                    }
                }
            };

            let (sql_res, redis_res) =
                tokio::time::timeout(Duration::from_millis(effective_timeout), exec_fut)
                    .await
                    .map_err(|_| {
                        error::timeout(
                            format!("数据银行操作 `{}` 执行超时（{effective_timeout} ms）", op.key),
                            format!(
                                "Data Bank operation `{}` timed out after {effective_timeout} ms",
                                error::sanitize_ascii(&op.key)
                            ),
                        )
                    })??;
            (sql_res, redis_res, None, ds.key.clone())
        };

        // 4. Build unified JSON result and apply capture_rules (JSONPath + optional regex).
        // For HttpCall, move `http_res.body` into `result_json["body"]` so we never hold two full copies.
        let mut result_json = match (&sql, &redis, &mut http) {
            (Some(sql_res), None, None) => serde_json::to_value(sql_res).map_err(|err| {
                error::protocol_error(
                    format!("SQL 结果序列化失败：{err}"),
                    format!(
                        "Failed to serialize SQL result: {}",
                        error::sanitize_ascii(&err.to_string())
                    ),
                )
            })?,
            (None, Some(redis_res), None) => json!({
                "command": redis_res.command,
                "value": redis_res.value,
            }),
            (None, None, Some(http_res)) => {
                let single_body = std::mem::take(&mut http_res.body);
                json!({
                    "status_code": http_res.status_code,
                    "final_url": http_res.final_url,
                    "headers": http_res.headers,
                    "body": single_body,
                    "duration_ms": http_res.duration_ms,
                })
            }
            _ => Value::Null,
        };

        let (captured_vars, captured_mutations) =
            apply_capture_rules(&op.capture_rules, &result_json, effective_owning_set)?;

        // Scrub known secret values from HttpCall success body, headers, and final_url.
        if let Some(http_res) = http.as_mut() {
            let secrets = collect_http_secrets(
                self.config.secret_provider.as_ref(),
                op,
                &effective_ctx,
                var_sets.as_deref(),
                &http_rendered_headers,
            )
            .await;
            if !secrets.is_empty() {
                result_json = scrub_json_with_secret_values(result_json, &secrets);
                http_res.final_url = scrub_text_with_secret_values(&http_res.final_url, &secrets);
                let scrubbed_headers = http_res
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        (
                            scrub_text_with_secret_values(k, &secrets),
                            scrub_text_with_secret_values(v, &secrets),
                        )
                    })
                    .collect();
                http_res.headers = scrubbed_headers;
            }
        }

        // 5. Writeback guard: mutate var_sets ONLY when explicitly authorized.
        let persistent_writeback_applied = if allow_persistent_writeback {
            if let Some(sets) = var_sets {
                apply_mutations_to_sets(sets, &captured_mutations)
            } else {
                false
            }
        } else {
            false
        };

        Ok(BankOperationResult {
            operation_key: op.key.clone(),
            datasource_key,
            op_type: op.op_type,
            sql,
            redis,
            http,
            result_json,
            captured_vars,
            captured_mutations,
            persistent_writeback_applied,
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        })
    }

    async fn execute_http_operation(
        &self,
        op: &BankOperationSpec,
        template_ctx: &Value,
        default_timeout_ms: u64,
        rendered_headers_out: &mut BTreeMap<String, String>,
    ) -> Result<BankHttpExecutionResult, BilingualError> {
        let http_cfg = op.http_config.as_ref().ok_or_else(|| {
            error::invalid_http_config(
                format!("操作 `{}` 缺少 http_config", op.key),
                format!(
                    "operation `{}` is missing http_config",
                    error::sanitize_ascii(&op.key)
                ),
            )
        })?;
        if http_cfg.url.trim().is_empty() {
            return Err(error::invalid_http_config(
                format!("操作 `{}` 的 http_config.url 不能为空", op.key),
                format!(
                    "operation `{}` http_config.url must not be empty",
                    error::sanitize_ascii(&op.key)
                ),
            ));
        }

        let mut engine = TemplateEngine::new();
        let expanded_ctx = engine.expand_context_vars(template_ctx, VarExpandOptions::default())?;

        let mut rendered_url = engine.render_text(&http_cfg.url, &expanded_ctx)?;
        if !http_cfg.query.is_empty() {
            let mut parsed_url = url::Url::parse(rendered_url.trim()).map_err(|err| {
                error::invalid_http_config(
                    format!("操作 `{}` 的 URL `{rendered_url}` 无效：{err}", op.key),
                    format!(
                        "operation `{}` has invalid URL `{}`: {}",
                        error::sanitize_ascii(&op.key),
                        error::sanitize_ascii(rendered_url.trim()),
                        error::sanitize_ascii(&err.to_string())
                    ),
                )
            })?;
            {
                let mut pairs = parsed_url.query_pairs_mut();
                for (raw_k, raw_v) in &http_cfg.query {
                    let rk = if raw_k.contains("${") || raw_k.contains("$${") {
                        engine.render_text(raw_k, &expanded_ctx)?
                    } else {
                        raw_k.clone()
                    };
                    let rv = if raw_v.contains("${") || raw_v.contains("$${") {
                        engine.render_text(raw_v, &expanded_ctx)?
                    } else {
                        raw_v.clone()
                    };
                    pairs.append_pair(&rk, &rv);
                }
            }
            rendered_url = parsed_url.into();
        }
        let method = {
            let trimmed = http_cfg.method.trim();
            if trimmed.is_empty() {
                "GET".to_owned()
            } else {
                trimmed.to_ascii_uppercase()
            }
        };

        let mut headers = BTreeMap::new();
        rendered_headers_out.clear();
        for (raw_k, raw_v) in &http_cfg.headers {
            let rendered_k = if raw_k.contains("${") || raw_k.contains("$${") {
                engine.render_text(raw_k, &expanded_ctx)?
            } else {
                raw_k.clone()
            };
            let rendered_v = if raw_v.contains("${") || raw_v.contains("$${") {
                engine.render_text(raw_v, &expanded_ctx)?
            } else {
                raw_v.clone()
            };
            rendered_headers_out.insert(rendered_k.clone(), rendered_v.clone());
            headers.insert(rendered_k, rendered_v);
        }

        let body_format = http_cfg
            .body_format
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        let body_bytes = match body_format.as_deref() {
            Some("urlencoded") => {
                if !http_cfg.urlencoded.is_empty() {
                    let mut ser = url::form_urlencoded::Serializer::new(String::new());
                    for (raw_k, raw_v) in &http_cfg.urlencoded {
                        let rk = if raw_k.contains("${") || raw_k.contains("$${") {
                            engine.render_text(raw_k, &expanded_ctx)?
                        } else {
                            raw_k.clone()
                        };
                        let rv = if raw_v.contains("${") || raw_v.contains("$${") {
                            engine.render_text(raw_v, &expanded_ctx)?
                        } else {
                            raw_v.clone()
                        };
                        ser.append_pair(&rk, &rv);
                    }
                    if !headers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("content-type"))
                    {
                        headers.insert(
                            "content-type".to_owned(),
                            "application/x-www-form-urlencoded".to_owned(),
                        );
                    }
                    Some(ser.finish().into_bytes())
                } else {
                    match http_cfg.body.as_deref() {
                        None => None,
                        Some(raw_body) => {
                            let rendered =
                                if raw_body.contains("${") || raw_body.contains("$${") {
                                    engine.render_text(raw_body, &expanded_ctx)?
                                } else {
                                    raw_body.to_owned()
                                };
                            if !headers
                                .keys()
                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                            {
                                headers.insert(
                                    "content-type".to_owned(),
                                    "application/x-www-form-urlencoded".to_owned(),
                                );
                            }
                            Some(rendered.into_bytes())
                        }
                    }
                }
            }
            Some("form" | "multipart") => {
                let mut fields = Vec::new();
                for entry in &http_cfg.form_data {
                    if !entry.enabled {
                        continue;
                    }
                    let rk = if entry.key.contains("${") || entry.key.contains("$${") {
                        engine.render_text(&entry.key, &expanded_ctx)?
                    } else {
                        entry.key.clone()
                    };
                    if entry.is_file {
                        return Err(error::invalid_http_config(
                            format!(
                                "HTTP 数据银行操作 `{}` 的表单文件字段 `{rk}` 缺少本地文件内容，暂不支持直接发送文件引用",
                                op.key
                            ),
                            format!(
                                "HTTP Data Bank operation `{}` multipart file field `{}` has no inline file content",
                                error::sanitize_ascii(&op.key),
                                error::sanitize_ascii(&rk)
                            ),
                        ));
                    }
                    let rv = if entry.value.contains("${") || entry.value.contains("$${") {
                        engine.render_text(&entry.value, &expanded_ctx)?
                    } else {
                        entry.value.clone()
                    };
                    fields.push(MultipartField {
                        name: rk,
                        value: MultipartFieldValue::Text { value: rv },
                        content_type: None,
                    });
                }
                let boundary = generate_multipart_boundary();
                let (ct, encoded) = encode_multipart_form_data(&fields, &boundary);
                headers.insert("content-type".to_owned(), ct);
                Some(encoded)
            }
            _ => match http_cfg.body.as_deref() {
                None => None,
                Some(raw_body) => {
                    let rendered = if let Ok(parsed) = serde_json::from_str::<Value>(raw_body) {
                        if parsed.is_object() || parsed.is_array() {
                            if !headers
                                .keys()
                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                            {
                                headers
                                    .insert("content-type".to_owned(), "application/json".to_owned());
                            }
                            let val = engine.render_json(&parsed, &expanded_ctx)?;
                            serde_json::to_string(&val).map_err(|err| {
                                error::protocol_error(
                                    format!("序列化 HTTP 操作请求体失败：{err}"),
                                    format!(
                                        "failed to serialize HTTP operation body: {}",
                                        error::sanitize_ascii(&err.to_string())
                                    ),
                                )
                            })?
                        } else if raw_body.contains("${") || raw_body.contains("$${") {
                            engine.render_text(raw_body, &expanded_ctx)?
                        } else {
                            raw_body.to_owned()
                        }
                    } else if raw_body.contains("${") || raw_body.contains("$${") {
                        engine.render_text(raw_body, &expanded_ctx)?
                    } else {
                        raw_body.to_owned()
                    };
                    Some(rendered.into_bytes())
                }
            },
        };

        let timeout_ms = clamp_http_bank_timeout_ms(
            http_cfg
                .timeout_ms
                .filter(|&t| t > 0)
                .unwrap_or(default_timeout_ms),
            DEFAULT_HTTP_BANK_TIMEOUT_MS,
        );
        let mut req = RunnerHttpRequest::new(method, rendered_url.trim().to_owned());
        req.headers = headers;
        req.body = body_bytes;
        req.timeout_ms = Some(timeout_ms);
        req.follow_redirects = http_cfg.follow_redirects;

        let client =
            RunnerHttpClient::new(Arc::clone(&self.config.outbound_policy), self.config.caller)
                .with_local_mock_port(self.config.local_mock_port);
        let resp = tokio::time::timeout(Duration::from_millis(timeout_ms), client.execute(req))
            .await
            .map_err(|_| {
                error::timeout(
                    format!("HTTP 数据银行操作 `{}` 执行超时（{timeout_ms} ms）", op.key),
                    format!(
                        "HTTP Data Bank operation `{}` timed out after {timeout_ms} ms",
                        error::sanitize_ascii(&op.key)
                    ),
                )
            })??;

        let parsed_body = if resp.body.is_empty() {
            Value::Null
        } else if let Some(json_body) = resp.json() {
            json_body
        } else {
            Value::String(resp.body_text())
        };

        Ok(BankHttpExecutionResult {
            status_code: resp.status,
            final_url: resp.final_url,
            headers: resp.headers,
            body: parsed_body,
            duration_ms: resp.timings.total_ms,
        })
    }

    /// Probes connectivity to `ds` (`SELECT 1` for SQL, `PING` for Redis).
    pub async fn test_connection(
        &self,
        ds: &DataSourceSpec,
    ) -> Result<DataSourceHealthReport, BilingualError> {
        Self::validate_datasource_runnable(ds)?;

        let total_timeout =
            clamp_bank_timeout_ms(self.config.default_timeout_ms, DEFAULT_BANK_TIMEOUT_MS);
        let deadline = Self::compute_deadline(total_timeout);

        let probe_fut = async {
            let secret = self.resolve_secret(ds).await?;
            let latency_ms = match ds.db_type {
                DataSourceType::Sqlite | DataSourceType::Mysql | DataSourceType::Postgres => {
                    let rem_connect = Self::remaining_timeout_ms(deadline, total_timeout)?;
                    let pool = self
                        .get_or_connect_sql_pool(ds, secret.as_deref(), rem_connect)
                        .await?;
                    let rem_ping = Self::remaining_timeout_ms(deadline, total_timeout)?;
                    ping_sql_pool(&pool, rem_ping, secret.as_deref()).await?
                }
                DataSourceType::Redis => {
                    self.ping_redis_with_recovery(ds, secret.as_deref(), deadline, total_timeout)
                        .await?
                }
            };

            Ok(DataSourceHealthReport {
                datasource_key: ds.key.clone(),
                db_type: ds.db_type,
                ok: true,
                latency_ms,
            })
        };

        tokio::time::timeout(Duration::from_millis(total_timeout), probe_fut)
            .await
            .map_err(|_| {
                error::timeout(
                    format!("数据源 `{}` 连通性探测超时（{total_timeout} ms）", ds.key),
                    format!(
                        "Datasource `{}` health check timed out after {total_timeout} ms",
                        error::sanitize_ascii(&ds.key)
                    ),
                )
            })?
    }

    /// Drains cached handles and gracefully closes all SQL pools.
    pub async fn close_all(&self) {
        let sql_handles: Vec<SqlPoolHandle> = {
            let mut guard = self.sql_pools.write().await;
            guard.drain().map(|(_, pool)| pool).collect()
        };
        {
            let mut guard = self.redis_pools.write().await;
            guard.clear();
        }
        for pool in sql_handles {
            pool.close().await;
        }
    }
}

fn build_effective_bank_context(
    template_ctx: &Value,
    runtime_env: Option<&Map<String, Value>>,
    var_sets: Option<&[BankVariableSetSpec]>,
) -> Value {
    let mut root = match template_ctx {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };

    if let Some(env_map) = runtime_env {
        let env_entry = root
            .entry("env".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !env_entry.is_object() {
            *env_entry = Value::Object(Map::new());
        }
        if let Value::Object(existing_env) = env_entry {
            for (k, v) in env_map {
                existing_env.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(sets) = var_sets {
        let vars_entry = root
            .entry("vars".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !vars_entry.is_object() {
            *vars_entry = Value::Object(Map::new());
        }
        if let Value::Object(existing_vars) = vars_entry {
            for set in sets {
                let set_entry = existing_vars
                    .entry(set.slug.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(set_map) = set_entry {
                    for var in &set.variables {
                        if var.is_secret {
                            continue;
                        }
                        let sym = bank_var_symbol(var);
                        if sym.is_empty() {
                            continue;
                        }
                        if let Some(val) = &var.value {
                            set_map
                                .entry(sym.to_owned())
                                .or_insert_with(|| Value::String(val.clone()));
                        }
                    }
                }
            }
        }
    }

    Value::Object(root)
}

fn apply_capture_rules(
    rules: &[CaptureRuleSpec],
    result_json: &Value,
    owning_set_slug: &str,
) -> Result<(BTreeMap<String, Value>, Vec<CapturedVarMutation>), BilingualError> {
    let mut captured_vars = BTreeMap::new();
    let mut captured_mutations = Vec::new();

    for rule in rules {
        let path = rule.path.trim();
        let regex_pattern = rule.regex.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let mut value = if path.is_empty() {
            if regex_pattern.is_none() {
                continue;
            }
            match result_json {
                Value::String(s) => Value::String(s.clone()),
                other => Value::String(other.to_string()),
            }
        } else {
            let JsonPathResult::Present(raw_val) = eval_jsonpath(result_json, path)? else {
                continue;
            };
            raw_val.into_owned()
        };
        if let Some(pattern) = regex_pattern {
            let re = compile_linear_regex(pattern)?;
            let text = match &value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let Some(caps) = re.captures(&text) else {
                continue;
            };
            let matched = caps.get(1).or_else(|| caps.get(0)).map(|m| m.as_str());
            let Some(matched_str) = matched else {
                continue;
            };
            value = Value::String(matched_str.to_owned());
        }

        let target_set_slug = rule
            .target_set_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(owning_set_slug)
            .to_owned();

        captured_vars.insert(rule.var.clone(), value.clone());
        captured_mutations.push(CapturedVarMutation {
            target_set_slug,
            key: rule.var.clone(),
            value,
        });
    }

    Ok((captured_vars, captured_mutations))
}

fn value_to_bank_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Applies captured variable mutations onto mutable `sets`, skipping any variable marked `is_secret`.
pub fn apply_mutations_to_sets(
    sets: &mut [BankVariableSetSpec],
    mutations: &[CapturedVarMutation],
) -> bool {
    let mut wrote_any = false;
    for mutation in mutations {
        let Some(set) = sets.iter_mut().find(|s| s.slug == mutation.target_set_slug) else {
            continue;
        };
        if let Some(existing) = set
            .variables
            .iter_mut()
            .find(|v| v.name == mutation.key || v.key == mutation.key)
        {
            // Never overwrite a secret variable's plaintext value slot.
            if existing.is_secret {
                continue;
            }
            existing.value = Some(value_to_bank_string(&mutation.value));
            existing.source = "extracted".to_owned();
            wrote_any = true;
        } else {
            set.variables.push(BankVariableSpec {
                key: mutation.key.clone(),
                name: mutation.key.clone(),
                value: Some(value_to_bank_string(&mutation.value)),
                is_secret: false,
                source: "extracted".to_owned(),
                description: None,
            });
            wrote_any = true;
        }
    }
    wrote_any
}

fn looks_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("credential")
        || lower.contains("auth")
        || lower.contains("private")
}

fn is_benign_heuristic_secret_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 4 {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "true"
            | "false"
            | "none"
            | "null"
            | "bearer"
            | "basic"
            | "oauth"
            | "oauth2"
            | "oidc"
            | "apikey"
            | "digest"
            | "hmac"
            | "auto"
            | "enabled"
            | "disabled"
            | "optional"
            | "required"
    )
}

async fn collect_http_secrets(
    secret_provider: &dyn SecretProvider,
    op: &BankOperationSpec,
    effective_ctx: &Value,
    var_sets: Option<&[BankVariableSetSpec]>,
    rendered_headers: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut secrets = Vec::new();
    let push_explicit = |out: &mut Vec<String>, raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_owned());
        }
    };
    let push_heuristic = |out: &mut Vec<String>, raw: &str| {
        let trimmed = raw.trim();
        if !is_benign_heuristic_secret_value(trimmed) {
            out.push(trimmed.to_owned());
        }
    };

    if let Some(sets) = var_sets {
        for set in sets {
            for var in &set.variables {
                if !var.is_secret {
                    continue;
                }
                if let Some(val) = &var.value {
                    push_explicit(&mut secrets, val);
                }
                let sym = {
                    let name = var.name.trim();
                    if name.is_empty() {
                        var.key.trim()
                    } else {
                        name
                    }
                };
                if let Some(Value::String(val)) = effective_ctx
                    .get("vars")
                    .and_then(|v| v.get(&set.slug))
                    .and_then(|s| s.get(sym))
                {
                    push_explicit(&mut secrets, val);
                }
                let mut refs = Vec::with_capacity(5);
                for candidate in [
                    format!("bank-set/{}/{}", set.slug, var.key),
                    format!("bank-set/{}/{sym}", set.slug),
                    format!("bank/{}/{}", set.slug, var.key),
                    format!("bank/{}", var.key),
                    format!("bank/{sym}"),
                ] {
                    if !refs.contains(&candidate) {
                        refs.push(candidate);
                    }
                }
                for key_ref in refs {
                    if let Ok(Some(resolved)) = secret_provider.get_secret(&key_ref).await {
                        push_explicit(&mut secrets, &resolved);
                    }
                }
            }
        }
    }

    if let Some(env_obj) = effective_ctx.get("env").and_then(Value::as_object) {
        for (k, v) in env_obj {
            if looks_secret_key(k) {
                if let Some(s) = v.as_str() {
                    push_heuristic(&mut secrets, s);
                }
            }
        }
    }

    if let Some(vars_obj) = effective_ctx.get("vars").and_then(Value::as_object) {
        for (k, v) in vars_obj {
            if let Some(s) = v.as_str() {
                if looks_secret_key(k) {
                    push_heuristic(&mut secrets, s);
                }
            } else if let Some(set_map) = v.as_object() {
                for (inner_k, inner_v) in set_map {
                    if looks_secret_key(inner_k) {
                        if let Some(s) = inner_v.as_str() {
                            push_heuristic(&mut secrets, s);
                        }
                    }
                }
            }
        }
    }

    let collect_header_secrets = |out: &mut Vec<String>, hdrs: &BTreeMap<String, String>| {
        for (k, v) in hdrs {
            if k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("x-api-key")
                || k.eq_ignore_ascii_case("x-auth-token")
                || k.eq_ignore_ascii_case("cookie")
            {
                push_heuristic(out, v);
                if v.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) {
                    if let Some(rest) = v.get(7..) {
                        push_heuristic(out, rest);
                    }
                } else if v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("basic ")) {
                    if let Some(rest) = v.get(6..) {
                        push_heuristic(out, rest);
                    }
                }
            }
        }
    };
    collect_header_secrets(&mut secrets, rendered_headers);
    if let Some(http_cfg) = &op.http_config {
        let literal_headers: BTreeMap<String, String> = http_cfg
            .headers
            .iter()
            .filter(|(_, v)| !v.contains("${") && !v.contains("$${"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        collect_header_secrets(&mut secrets, &literal_headers);
    }

    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

fn scrub_error_secrets(mut err: BilingualError, secrets: &[String]) -> BilingualError {
    if !secrets.is_empty() {
        err.zh = scrub_text_with_secret_values(&err.zh, secrets);
        err.en = error::sanitize_ascii(&scrub_text_with_secret_values(&err.en, secrets));
    }
    err
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use serde_json::json;
    use simmock_protocol::{
        BankOperationSpec, BankOperationType, CaptureRuleSpec, DataSourceSpec, DataSourceType,
        EnvironmentScope,
    };
    use simmock_template::{
        DesktopLocalPolicy, OutboundBlockedError, OutboundContext, OutboundPolicy,
    };

    use super::*;
    use crate::redis_connector::test_resp_server::MockRespServer;

    struct TrackingSecretProvider {
        secrets: HashMap<String, String>,
        lookups: AtomicUsize,
    }

    impl TrackingSecretProvider {
        fn new(entries: &[(&str, &str)]) -> Self {
            let secrets = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            Self {
                secrets,
                lookups: AtomicUsize::new(0),
            }
        }

        fn lookup_count(&self) -> usize {
            self.lookups.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl SecretProvider for TrackingSecretProvider {
        async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(self.secrets.get(secret_ref).cloned())
        }
    }

    struct TogglePolicy {
        allow: AtomicBool,
        checks: AtomicUsize,
    }

    impl TogglePolicy {
        fn new(initial_allow: bool) -> Self {
            Self {
                allow: AtomicBool::new(initial_allow),
                checks: AtomicUsize::new(0),
            }
        }

        fn set_allow(&self, allow: bool) {
            self.allow.store(allow, Ordering::SeqCst);
        }

        fn check_count(&self) -> usize {
            self.checks.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl OutboundPolicy for TogglePolicy {
        async fn check_url(
            &self,
            url: &url::Url,
            _ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            if self.allow.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(OutboundBlockedError {
                    url: url.to_string(),
                    reason: "policy_revoked".to_owned(),
                    error: BilingualError::new(
                        "outbound.ssrf_blocked",
                        "出站策略已撤销，禁止访问目标地址",
                        "Outbound policy revoked; target host is blocked",
                    ),
                })
            }
        }
    }

    fn sqlite_ds(key: &str) -> DataSourceSpec {
        DataSourceSpec {
            key: key.to_owned(),
            name: "In-Memory SQLite".to_owned(),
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

    fn redis_ds(key: &str, port: u16, db: &str, secret_ref: Option<&str>) -> DataSourceSpec {
        DataSourceSpec {
            key: key.to_owned(),
            name: "Local Redis".to_owned(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Redis,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            database_name: db.to_owned(),
            username: String::new(),
            secret_ref: secret_ref.map(str::to_owned),
            is_enabled: true,
        }
    }

    fn sql_op(
        key: &str,
        ds_key: &str,
        sql: &str,
        is_write: bool,
        captures: Vec<CaptureRuleSpec>,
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
            max_rows: None,
            is_write,
            capture_rules: captures,
        }
    }

    fn redis_op(
        key: &str,
        ds_key: &str,
        cmd: &str,
        args: &[&str],
        is_write: bool,
        captures: Vec<CaptureRuleSpec>,
    ) -> BankOperationSpec {
        BankOperationSpec {
            key: key.to_owned(),
            name: key.to_owned(),
            op_type: BankOperationType::RedisCmd,
            datasource_key: ds_key.to_owned(),
            sql_text: None,
            redis_command: Some(cmd.to_owned()),
            redis_args: Some(args.iter().map(|s| (*s).to_owned()).collect()),
            http_config: None,
            timeout_ms: 5_000,
            max_rows: None,
            is_write,
            capture_rules: captures,
        }
    }

    #[tokio::test]
    async fn sqlite_e2e_pool_reuse_parameterized_capture_and_read_only_guard() {
        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let manager = BankConnectorManager::new(BankConnectorConfig::new(policy, secrets.clone()));
        let ds = sqlite_ds("mem_orders");

        // 1. Read-only mode blocks CREATE TABLE before secret lookup or pool creation.
        let mut ds_with_secret = ds.clone();
        ds_with_secret.secret_ref = Some("missing_ref".to_owned());
        let create_ro = sql_op(
            "create_ro",
            &ds.key,
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL)",
            false,
            vec![],
        );
        let err = manager
            .execute_operation(&ds_with_secret, &create_ro, &json!({}), &[])
            .await
            .expect_err("is_write=false must block DDL before secret lookup");
        assert_eq!(err.code, "runner.write_not_allowed");
        assert_eq!(secrets.lookup_count(), 0);

        // 2. CREATE TABLE with is_write=true
        let create_op = sql_op(
            "create_orders",
            &ds.key,
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL)",
            true,
            vec![],
        );
        manager
            .execute_operation(&ds, &create_op, &json!({}), &[])
            .await
            .expect("create table");

        // 3. INSERT using `${vars.*}` template parameterization & capture `$.affected_rows`
        let insert_op = sql_op(
            "insert_order",
            &ds.key,
            "INSERT INTO orders (id, status) VALUES (${vars.id}, ${vars.status})",
            true,
            vec![CaptureRuleSpec {
                var: "inserted_count".to_owned(),
                path: "$.affected_rows".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        let insert_res = manager
            .execute_operation(
                &ds,
                &insert_op,
                &json!({ "vars": { "id": 101, "status": "PAID" } }),
                &[],
            )
            .await
            .expect("insert order");
        assert_eq!(insert_res.op_type, BankOperationType::DbQuery);
        assert_eq!(
            insert_res.sql.as_ref().expect("sql result").affected_rows,
            1
        );
        assert_eq!(insert_res.captured_vars.get("inserted_count"), Some(&json!(1)));

        // 4. SELECT on the SAME cached :memory: pool + capture `$.rows[0].status` & skip absent path
        let select_op = sql_op(
            "select_order",
            &ds.key,
            "SELECT id, status FROM orders WHERE id = ${vars.id}",
            false,
            vec![
                CaptureRuleSpec {
                    var: "order_status".to_owned(),
                    path: "$.rows[0].status".to_owned(),
                    regex: None,
                    target_set_slug: None,
                },
                CaptureRuleSpec {
                    var: "missing_field".to_owned(),
                    path: "$.rows[0].nonexistent".to_owned(),
                    regex: None,
                    target_set_slug: None,
                },
            ],
        );
        let select_res = manager
            .execute_operation(&ds, &select_op, &json!({ "vars": { "id": 101 } }), &[])
            .await
            .expect("select order");
        assert_eq!(
            select_res.captured_vars.get("order_status"),
            Some(&json!("PAID"))
        );
        assert!(!select_res.captured_vars.contains_key("missing_field"));

        // 5. test_connection & close_all
        let health = manager.test_connection(&ds).await.expect("test connection");
        assert!(health.ok);
        assert_eq!(health.datasource_key, ds.key);
        assert_eq!(health.db_type, DataSourceType::Sqlite);
        assert!(health.latency_ms >= 0.0);

        manager.close_all().await;
    }

    #[tokio::test]
    async fn redis_e2e_template_args_guard_capture_and_policy_recheck_on_cache_hit() {
        let server = MockRespServer::start(None, Some("redis-secret-42")).await;
        let secrets = Arc::new(TrackingSecretProvider::new(&[(
            "keychain://redis_local",
            "redis-secret-42",
        )]));
        let policy = Arc::new(TogglePolicy::new(true));
        let manager = BankConnectorManager::new(BankConnectorConfig::new(
            policy.clone(),
            secrets.clone(),
        ));
        let ds = redis_ds(
            "cache_main",
            server.addr.port(),
            "2",
            Some("keychain://redis_local"),
        );

        // 1. Read-only blocks SET before secret lookup or connection
        let set_ro = redis_op(
            "set_ro",
            &ds.key,
            "SET",
            &["order:${vars.order_id}", "${vars.status}"],
            false,
            vec![],
        );
        let err = manager
            .execute_operation(
                &ds,
                &set_ro,
                &json!({ "vars": { "order_id": 77, "status": "SHIPPED" } }),
                &[],
            )
            .await
            .expect_err("SET must be rejected when is_write=false");
        assert_eq!(err.code, "runner.write_not_allowed");
        assert_eq!(secrets.lookup_count(), 0);
        assert_eq!(server.connection_count(), 0);

        // 2. SET with is_write=true renders template args and caches Redis handle
        let set_rw = redis_op(
            "set_rw",
            &ds.key,
            "SET",
            &["order:${vars.order_id}", "${vars.status}"],
            true,
            vec![],
        );
        let set_res = manager
            .execute_operation(
                &ds,
                &set_rw,
                &json!({ "vars": { "order_id": 77, "status": "SHIPPED" } }),
                &[],
            )
            .await
            .expect("SET with is_write=true");
        assert_eq!(set_res.op_type, BankOperationType::RedisCmd);
        assert_eq!(set_res.result_json, json!({ "command": "SET", "value": "OK" }));
        assert_eq!(server.connection_count(), 1);

        // 3. GET reuses cached Redis handle & extracts `$.value`
        let get_op = redis_op(
            "get_order",
            &ds.key,
            "GET",
            &["order:${vars.order_id}"],
            false,
            vec![CaptureRuleSpec {
                var: "cached_status".to_owned(),
                path: "$.value".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        let get_res = manager
            .execute_operation(&ds, &get_op, &json!({ "vars": { "order_id": 77 } }), &[])
            .await
            .expect("GET");
        assert_eq!(
            get_res.captured_vars.get("cached_status"),
            Some(&json!("SHIPPED"))
        );
        assert_eq!(server.connection_count(), 1, "expected cached Redis handle reuse");

        // 4. test_connection succeeds while policy allows
        let health = manager.test_connection(&ds).await.expect("redis ping health");
        assert!(health.ok);
        assert_eq!(health.db_type, DataSourceType::Redis);

        // 5. Revoking OutboundPolicy MUST block even when pool handle is already cached!
        let checks_before = policy.check_count();
        policy.set_allow(false);
        let blocked = manager
            .execute_operation(&ds, &get_op, &json!({ "vars": { "order_id": 77 } }), &[])
            .await
            .expect_err("revoked policy must block cached handle");
        assert_eq!(blocked.code, "outbound.ssrf_blocked");
        assert!(policy.check_count() > checks_before);

        manager.close_all().await;
    }

    #[tokio::test]
    async fn validates_disabled_server_managed_type_mismatch_missing_secret_and_bad_jsonpath() {
        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let manager = BankConnectorManager::new(BankConnectorConfig::new(policy, secrets));

        // 1. Disabled datasource
        let mut disabled = sqlite_ds("ds_disabled");
        disabled.is_enabled = false;
        let op = sql_op("q", &disabled.key, "SELECT 1", false, vec![]);
        let err = manager
            .execute_operation(&disabled, &op, &json!({}), &[])
            .await
            .expect_err("disabled ds must fail");
        assert_eq!(err.code, "runner.datasource_disabled");
        assert!(err.en.is_ascii());

        // 2. Server-managed placeholder
        let managed = DataSourceSpec {
            key: "ds_server".to_owned(),
            name: "Managed PG".to_owned(),
            scope: EnvironmentScope::Server,
            managed_by_server: true,
            db_type: DataSourceType::Postgres,
            host: "<server-managed>".to_owned(),
            port: Some(5432),
            database_name: "prod".to_owned(),
            username: "ro".to_owned(),
            secret_ref: Some("server-preset://pg".to_owned()),
            is_enabled: true,
        };
        let err = manager
            .execute_operation(&managed, &op, &json!({}), &[])
            .await
            .expect_err("server-managed placeholder must fail");
        assert_eq!(err.code, "runner.datasource_server_managed");
        assert!(err.en.is_ascii());

        // 3. Operation type vs datasource type mismatch
        let sqlite = sqlite_ds("ds_sqlite");
        let r_op = redis_op("r", &sqlite.key, "GET", &["k"], false, vec![]);
        let err = manager
            .execute_operation(&sqlite, &r_op, &json!({}), &[])
            .await
            .expect_err("RedisCmd on SQLite must fail");
        assert_eq!(err.code, "runner.datasource_type_mismatch");
        assert!(err.en.is_ascii());

        let redis = redis_ds("ds_redis", 6379, "0", None);
        let err = manager
            .execute_operation(&redis, &op, &json!({}), &[])
            .await
            .expect_err("DbQuery on Redis must fail");
        assert_eq!(err.code, "runner.datasource_type_mismatch");
        assert!(err.en.is_ascii());

        // 4. Missing secret
        let mut need_secret = sqlite_ds("ds_secret");
        need_secret.secret_ref = Some("keychain://does_not_exist".to_owned());
        let err = manager
            .execute_operation(&need_secret, &op, &json!({}), &[])
            .await
            .expect_err("missing secret must fail");
        assert_eq!(err.code, "runner.secret_not_found");
        assert!(err.en.is_ascii());

        // 5. Invalid JSONPath in capture_rules returns clean bilingual error
        let bad_capture = sql_op(
            "bad_jp",
            &sqlite.key,
            "SELECT 1 AS ok",
            false,
            vec![CaptureRuleSpec {
                var: "x".to_owned(),
                path: "$..recursive_unsupported".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        let err = manager
            .execute_operation(&sqlite, &bad_capture, &json!({}), &[])
            .await
            .expect_err("invalid JSONPath must fail");
        assert_eq!(err.code, "matcher.invalid_jsonpath");
        assert!(err.en.is_ascii());
    }

    #[tokio::test]
    async fn config_clamps_limits_passes_explicit_params_and_guards_rendered_redis_subcommands() {
        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let cfg = BankConnectorConfig::new(policy, secrets)
            .with_max_connections_per_pool(999)
            .with_default_timeout_ms(0)
            .with_default_max_rows(2);
        assert_eq!(cfg.max_connections_per_pool(), 32);
        assert_eq!(cfg.default_timeout_ms(), DEFAULT_BANK_TIMEOUT_MS);
        assert_eq!(cfg.default_max_rows(), 2);

        let manager = BankConnectorManager::new(cfg);
        let debug_str = format!("{manager:?}");
        assert!(debug_str.contains("BankConnectorManager"));

        // Explicit params + default_max_rows truncation on SQLite
        let ds = sqlite_ds("mem_explicit");
        manager
            .execute_operation(
                &ds,
                &sql_op(
                    "ddl",
                    &ds.key,
                    "CREATE TABLE items (id INTEGER PRIMARY KEY, tag TEXT)",
                    true,
                    vec![],
                ),
                &json!({}),
                &[],
            )
            .await
            .expect("create table");

        for (id, tag) in [(1, "a"), (2, "b"), (3, "c")] {
            manager
                .execute_operation(
                    &ds,
                    &sql_op(
                        "ins",
                        &ds.key,
                        "INSERT INTO items (id, tag) VALUES (?, ?)",
                        true,
                        vec![],
                    ),
                    &json!({}),
                    &[json!(id), json!(tag)],
                )
                .await
                .expect("insert with explicit params");
        }

        let sel = manager
            .execute_operation(
                &ds,
                &sql_op("sel", &ds.key, "SELECT id, tag FROM items ORDER BY id", false, vec![]),
                &json!({}),
                &[],
            )
            .await
            .expect("select truncated");
        let sql_res = sel.sql.expect("sql res");
        assert_eq!(sql_res.row_count, 2);
        assert!(sql_res.truncated);

        // Rendered Redis subcommand guard blocks non-allowlisted OBJECT subcommand before connect
        let redis = redis_ds("r_guard", 6379, "0", None);
        let obj_op = redis_op(
            "obj_help",
            &redis.key,
            "OBJECT",
            &["${vars.sub}", "k1"],
            false,
            vec![],
        );
        let err = manager
            .execute_operation(&redis, &obj_op, &json!({ "vars": { "sub": "HELP" } }), &[])
            .await
            .expect_err("rendered OBJECT HELP must be blocked in read-only mode");
        assert_eq!(err.code, "runner.write_not_allowed");

        // Raw non-template Redis args (including scalar rendering & untouched literals)
        let server = MockRespServer::start(None, None).await;
        let live_redis = redis_ds("r_live", server.addr.port(), "0", None);
        let set_scalar = redis_op(
            "set_scalar",
            &live_redis.key,
            "SET",
            &["raw$literal", "${vars.num}"],
            true,
            vec![],
        );
        manager
            .execute_operation(&live_redis, &set_scalar, &json!({ "vars": { "num": 42 } }), &[])
            .await
            .expect("SET with scalar template and raw literal");
        let get_scalar = redis_op(
            "get_scalar",
            &live_redis.key,
            "GET",
            &["raw$literal"],
            false,
            vec![CaptureRuleSpec {
                var: "val".to_owned(),
                path: "$.value".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        let got = manager
            .execute_operation(&live_redis, &get_scalar, &json!({}), &[])
            .await
            .expect("GET raw literal");
        assert_eq!(got.captured_vars.get("val"), Some(&json!("42")));

        manager.close_all().await;
    }

    #[tokio::test]
    async fn redis_evicts_dropped_cached_handle_and_transparently_recovers() {
        let server = MockRespServer::start(None, Some("recover-secret")).await;
        let secrets = Arc::new(TrackingSecretProvider::new(&[(
            "keychain://redis_recover",
            "recover-secret",
        )]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let manager = BankConnectorManager::new(BankConnectorConfig::new(policy, secrets));
        let ds = redis_ds(
            "cache_recover",
            server.addr.port(),
            "1",
            Some("keychain://redis_recover"),
        );

        // 1. Prime cache and persist a key on connection #1.
        let set_op = redis_op(
            "set_k",
            &ds.key,
            "SET",
            &["session:1", "active"],
            true,
            vec![],
        );
        manager
            .execute_operation(&ds, &set_op, &json!({}), &[])
            .await
            .expect("initial SET succeeds");
        assert_eq!(server.connection_count(), 1);

        // 2. Simulate abrupt TCP drop/server restart closing connection #1.
        server.drop_active_connections().await;

        // 3. Next execute_operation must detect the dropped cached handle, evict it,
        //    transparently open connection #2, and succeed!
        let get_op = redis_op(
            "get_k",
            &ds.key,
            "GET",
            &["session:1"],
            false,
            vec![CaptureRuleSpec {
                var: "state".to_owned(),
                path: "$.value".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        let res = manager
            .execute_operation(&ds, &get_op, &json!({}), &[])
            .await
            .expect("execute_operation must recover transparently after TCP drop");
        assert_eq!(res.captured_vars.get("state"), Some(&json!("active")));
        assert_eq!(
            server.connection_count(),
            2,
            "expected exactly one reconnect after first connection dropped"
        );

        // 4. Drop connection #2 as well and verify test_connection also transparently recovers!
        server.drop_active_connections().await;
        let health = manager
            .test_connection(&ds)
            .await
            .expect("test_connection must recover transparently after TCP drop");
        assert!(health.ok);
        assert_eq!(
            server.connection_count(),
            3,
            "expected reconnect on test_connection after second drop"
        );

        manager.close_all().await;
    }

    #[tokio::test]
    async fn huge_timeout_is_clamped_without_panic_and_write_select_with_keyword_var_fetches_rows()
    {
        assert_eq!(
            clamp_bank_timeout_ms(0, DEFAULT_BANK_TIMEOUT_MS),
            DEFAULT_BANK_TIMEOUT_MS
        );
        assert_eq!(clamp_bank_timeout_ms(0, 0), 1);
        assert_eq!(clamp_bank_timeout_ms(0, u64::MAX), MAX_BANK_TIMEOUT_MS);
        assert_eq!(clamp_bank_timeout_ms(u64::MAX, 5_000), MAX_BANK_TIMEOUT_MS);
        assert_eq!(clamp_bank_timeout_ms(250, 5_000), 250);

        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let cfg =
            BankConnectorConfig::new(policy, secrets).with_default_timeout_ms(u64::MAX);
        assert_eq!(cfg.default_timeout_ms(), MAX_BANK_TIMEOUT_MS);

        let manager = BankConnectorManager::new(cfg);
        let ds = sqlite_ds("mem_huge_timeout");

        // execute_operation with op.timeout_ms == u64::MAX must never panic on deadline arithmetic
        let mut create_op = sql_op(
            "ddl",
            &ds.key,
            "CREATE TABLE flags (id INTEGER PRIMARY KEY, flag TEXT NOT NULL)",
            true,
            vec![],
        );
        create_op.timeout_ms = u64::MAX;
        manager
            .execute_operation(&ds, &create_op, &json!({}), &[])
            .await
            .expect("create table with u64::MAX timeout");

        let mut ins_op = sql_op(
            "ins",
            &ds.key,
            "INSERT INTO flags (id, flag) VALUES (1, 'enabled')",
            true,
            vec![],
        );
        ins_op.timeout_ms = u64::MAX;
        manager
            .execute_operation(&ds, &ins_op, &json!({}), &[])
            .await
            .expect("insert with u64::MAX timeout");

        // Bonus P3 verification: `is_write = true` with `SELECT ... WHERE flag = ${set}`
        // where `set` is a template var whose name coincides with a SQL write keyword must still fetch rows!
        let mut sel_op = sql_op(
            "sel_var_named_set",
            &ds.key,
            "SELECT id, flag FROM flags WHERE flag = ${set}",
            true,
            vec![CaptureRuleSpec {
                var: "matched_id".to_owned(),
                path: "$.rows[0].id".to_owned(),
                regex: None,
                target_set_slug: None,
            }],
        );
        sel_op.timeout_ms = u64::MAX;
        let res = manager
            .execute_operation(&ds, &sel_op, &json!({ "set": "enabled" }), &[])
            .await
            .expect("SELECT with ${set} and u64::MAX timeout must fetch rows without panic");
        assert_eq!(res.sql.as_ref().expect("sql res").row_count, 1);
        assert_eq!(res.captured_vars.get("matched_id"), Some(&json!(1)));

        let health = manager
            .test_connection(&ds)
            .await
            .expect("test_connection with clamped MAX_BANK_TIMEOUT_MS must not panic");
        assert!(health.ok);

        manager.close_all().await;
    }

    #[tokio::test]
    async fn update_sqlite_root_reloads_and_evicts_cached_sqlite_pools() {
        let base_dir = std::env::temp_dir().join(format!(
            "simmock-hot-sqlite-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let disabled_dir = base_dir.join("disabled");
        let active_dir = base_dir.join("active");
        std::fs::create_dir_all(&active_dir).expect("create active dir");
        let db_file = active_dir.join("demo.db");
        std::fs::write(&db_file, b"").expect("touch sqlite file");

        let mut ds = sqlite_ds("hot_sqlite");
        ds.database_name = "demo.db".to_owned();

        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let cfg = BankConnectorConfig::new(policy, secrets).with_sqlite_root(Some(disabled_dir.clone()));
        let manager = BankConnectorManager::new(cfg);

        // 1. Initially pointing at disabled_dir -> demo.db does not exist there / fails
        let err = manager
            .test_connection(&ds)
            .await
            .expect_err("missing sqlite file under disabled_dir must fail");
        assert!(!err.code.is_empty());

        // 2. Hot-update sqlite_root to active_dir -> succeeds and creates table
        manager.update_sqlite_root(Some(active_dir.clone())).await;
        assert_eq!(manager.sqlite_root().await, Some(active_dir));
        let create_op = sql_op(
            "create_items",
            &ds.key,
            "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT)",
            true,
            vec![],
        );
        manager
            .execute_operation(&ds, &create_op, &json!({}), &[])
            .await
            .expect("sqlite under active_dir succeeds after hot update");

        // 3. Hot-update back to disabled_dir -> cached pool evicted and query rejected
        manager.update_sqlite_root(Some(disabled_dir)).await;
        let query_op = sql_op(
            "select_items",
            &ds.key,
            "SELECT id FROM items",
            false,
            vec![],
        );
        assert!(
            manager
                .execute_operation(&ds, &query_op, &json!({}), &[])
                .await
                .is_err(),
            "old cached sqlite pool must be evicted after update_sqlite_root"
        );

        manager.close_all().await;
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn execute_operation_expands_chained_vars_and_rejects_cycles() {
        let ds = sqlite_ds("ds_expand");
        let secrets = Arc::new(TrackingSecretProvider::new(&[]));
        let policy = Arc::new(DesktopLocalPolicy::new());
        let cfg = BankConnectorConfig::new(policy, secrets);
        let manager = BankConnectorManager::new(cfg);

        let create_op = sql_op(
            "create_items",
            &ds.key,
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)",
            true,
            vec![],
        );
        manager
            .execute_operation(&ds, &create_op, &json!({}), &[])
            .await
            .expect("create table");

        let insert_op = sql_op(
            "insert_item",
            &ds.key,
            "INSERT INTO items (name) VALUES (${vars.global.full_name})",
            true,
            vec![],
        );
        let chained_ctx = json!({
            "vars": {
                "global": {
                    "base": "alpha",
                    "full_name": "${vars.global.base}-beta"
                }
            }
        });
        manager
            .execute_operation(&ds, &insert_op, &chained_ctx, &[])
            .await
            .expect("chained var expanded in sql");

        let select_op = sql_op(
            "select_items",
            &ds.key,
            "SELECT name FROM items",
            false,
            vec![],
        );
        let res = manager
            .execute_operation(&ds, &select_op, &json!({}), &[])
            .await
            .expect("select inserted row");
        assert_eq!(res.result_json["rows"][0]["name"], json!("alpha-beta"));

        let cycle_ctx = json!({
            "vars": {
                "global": {
                    "a": "${vars.global.b}",
                    "b": "${vars.global.a}"
                }
            }
        });
        let err = manager
            .execute_operation(&ds, &select_op, &cycle_ctx, &[])
            .await
            .expect_err("var cycle must fail");
        assert_eq!(err.code, "template.var_cycle_detected");

        // Redis branch also expands chained vars and rejects cycles before connecting
        let rds = redis_ds("redis_expand", 6399, "0", None);
        let redis_op = BankOperationSpec {
            key: "get_key".to_owned(),
            name: "Get Key".to_owned(),
            datasource_key: rds.key.clone(),
            op_type: BankOperationType::RedisCmd,
            sql_text: None,
            redis_command: Some("GET".to_owned()),
            redis_args: Some(vec!["${vars.global.full_name}".to_owned()]),
            http_config: None,
            is_write: false,
            max_rows: None,
            timeout_ms: 1000,
            capture_rules: vec![],
        };
        let redis_err = manager
            .execute_operation(&rds, &redis_op, &cycle_ctx, &[])
            .await
            .expect_err("redis var cycle must fail before connect");
        assert_eq!(redis_err.code, "template.var_cycle_detected");

        manager.close_all().await;
    }

    #[tokio::test]
    async fn bank_http_call_respects_outbound_policy_and_captures_to_target_set() {
        use simmock_protocol::{BankHttpConfigSpec, BankVariableSetSpec, BankVariableSpec};
        use simmock_template::{OutboundBlockedError, OutboundContext, OutboundPolicy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct DenyAllPolicy;

        #[async_trait::async_trait]
        impl OutboundPolicy for DenyAllPolicy {
            async fn check_url(
                &self,
                url: &url::Url,
                _ctx: &OutboundContext,
            ) -> Result<(), OutboundBlockedError> {
                Err(OutboundBlockedError::new(
                    url.to_string(),
                    "test_deny_all",
                    BilingualError::new(
                        "policy.outbound_blocked",
                        "测试策略禁止出站请求",
                        "outbound request blocked by test policy",
                    ),
                ))
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback target");
        let port = listener.local_addr().expect("local addr").port();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = r#"{"auth":{"header":"Bearer tok-98765"},"trace":"tr-42"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let op = BankOperationSpec {
            key: "fetch_token".to_owned(),
            name: "Fetch Token".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: "${env.API_BASE}/token".to_owned(),
                query: BTreeMap::new(),
                headers: BTreeMap::from([("X-Client".to_owned(), "simmock".to_owned())]),
                body_format: None,
                body: Some(r#"{"scope":"${vars.uat_auth.scope}"}"#.to_owned()),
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
                    path: "$.body.auth.header".to_owned(),
                    regex: Some(r"Bearer\s+(tok-\d+)".to_owned()),
                    target_set_slug: None,
                },
                CaptureRuleSpec {
                    var: "last_trace".to_owned(),
                    path: "$.body.trace".to_owned(),
                    regex: None,
                    target_set_slug: Some("audit".to_owned()),
                },
            ],
        };

        let mut env_map = serde_json::Map::new();
        env_map.insert(
            "API_BASE".to_owned(),
            json!(format!("http://127.0.0.1:{port}")),
        );
        let mut var_sets = vec![
            BankVariableSetSpec {
                slug: "uat_auth".to_owned(),
                name: "UAT Auth".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: vec![BankVariableSpec {
                    key: "scope".to_owned(),
                    name: "scope".to_owned(),
                    value: Some("read".to_owned()),
                    is_secret: false,
                    source: "manual".to_owned(),
                    description: None,
                }],
                operations: vec![op.clone()],
            },
            BankVariableSetSpec {
                slug: "audit".to_owned(),
                name: "Audit".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: Vec::new(),
                operations: Vec::new(),
            },
        ];

        // 1. Deny policy must block the outbound HttpCall before connecting.
        let deny_manager = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DenyAllPolicy),
            Arc::new(TrackingSecretProvider::new(&[])),
        ));
        let blocked_err = deny_manager
            .execute_operation_with_sets(
                None,
                &op,
                "uat_auth",
                &json!({}),
                &[],
                Some(&env_map),
                Some(&mut var_sets),
                true,
            )
            .await
            .expect_err("deny policy must block http_call");
        assert!(
            blocked_err.code.contains("outbound") || blocked_err.code.contains("blocked"),
            "unexpected error code: {}",
            blocked_err.code
        );

        // 2. DesktopLocalPolicy invokes loopback target, applies JSONPath + regex,
        // and routes captures to owning set (default) or explicit target_set_slug.
        let allow_manager = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::new()),
            Arc::new(TrackingSecretProvider::new(&[])),
        ));
        let res = allow_manager
            .execute_operation_with_sets(
                None,
                &op,
                "uat_auth",
                &json!({}),
                &[],
                Some(&env_map),
                Some(&mut var_sets),
                true,
            )
            .await
            .expect("http_call should succeed under DesktopLocalPolicy");
        assert_eq!(res.op_type, BankOperationType::HttpCall);
        assert!(res.persistent_writeback_applied);
        assert_eq!(res.captured_vars.get("token"), Some(&json!("tok-98765")));
        assert_eq!(res.captured_vars.get("last_trace"), Some(&json!("tr-42")));
        assert_eq!(
            res.captured_mutations,
            vec![
                CapturedVarMutation {
                    target_set_slug: "uat_auth".to_owned(),
                    key: "token".to_owned(),
                    value: json!("tok-98765"),
                },
                CapturedVarMutation {
                    target_set_slug: "audit".to_owned(),
                    key: "last_trace".to_owned(),
                    value: json!("tr-42"),
                },
            ]
        );
        assert_eq!(
            var_sets[0]
                .variables
                .iter()
                .find(|v| v.name == "token")
                .and_then(|v| v.value.as_deref()),
            Some("tok-98765")
        );
        assert_eq!(
            var_sets[1]
                .variables
                .iter()
                .find(|v| v.name == "last_trace")
                .and_then(|v| v.value.as_deref()),
            Some("tr-42")
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn mock_execution_never_persists_set_mutations() {
        use simmock_protocol::{BankHttpConfigSpec, BankVariableSetSpec, BankVariableSpec};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind counter target");
        let port = listener.local_addr().expect("local addr").port();
        let server_task = tokio::spawn(async move {
            let mut seq = 1u64;
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let current = seq;
                seq += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let body = format!(r#"{{"counter":{current}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let op = BankOperationSpec {
            key: "bump_counter".to_owned(),
            name: "Bump Counter".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/next"),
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
            capture_rules: vec![CaptureRuleSpec {
                var: "counter".to_owned(),
                path: "$.body.counter".to_owned(),
                regex: None,
                target_set_slug: Some("test".to_owned()),
            }],
        };

        let mut base_sets = vec![BankVariableSetSpec {
            slug: "test".to_owned(),
            name: "Test".to_owned(),
            description: String::new(),
            is_builtin: false,
            variables: vec![BankVariableSpec {
                key: "counter".to_owned(),
                name: "counter".to_owned(),
                value: Some("0".to_owned()),
                is_secret: false,
                source: "manual".to_owned(),
                description: None,
            }],
            operations: vec![op.clone()],
        }];
        let snapshot_before = base_sets.clone();

        let manager = Arc::new(BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::new()),
            Arc::new(TrackingSecretProvider::new(&[])),
        )));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let mgr = Arc::clone(&manager);
            let op_clone = op.clone();
            handles.push(tokio::spawn(async move {
                mgr.execute_operation_with_sets(
                    None,
                    &op_clone,
                    "test",
                    &json!({}),
                    &[],
                    None,
                    None,
                    false,
                )
                .await
            }));
        }
        for handle in handles {
            let res = handle
                .await
                .expect("join")
                .expect("concurrent read-only http_call");
            assert!(!res.persistent_writeback_applied);
            assert_eq!(res.captured_mutations.len(), 1);
            assert_eq!(res.captured_mutations[0].target_set_slug, "test");
            assert_eq!(res.captured_mutations[0].key, "counter");
        }

        // Even when a caller passes Some(&mut base_sets), allow_persistent_writeback == false
        // MUST leave base_sets completely untouched.
        let guarded = manager
            .execute_operation_with_sets(
                None,
                &op,
                "test",
                &json!({}),
                &[],
                None,
                Some(&mut base_sets),
                false,
            )
            .await
            .expect("guarded call succeeds");
        assert!(!guarded.persistent_writeback_applied);
        assert_eq!(guarded.captured_mutations.len(), 1);
        assert_eq!(base_sets, snapshot_before);

        server_task.abort();
    }

    #[tokio::test]
    async fn http_call_renders_json_directives_escaped_templates_and_scrubs_secrets_in_errors() {
        use simmock_protocol::{BankHttpConfigSpec, BankVariableSetSpec, BankVariableSpec};
        use simmock_template::{OutboundBlockedError, OutboundContext, OutboundPolicy};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let port = listener.local_addr().expect("addr").port();
        let captured_body = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_body_clone = Arc::clone(&captured_body);
        let server_task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            if let Some((_, body)) = raw.split_once("\r\n\r\n") {
                *captured_body_clone.lock().await = body.to_owned();
            }
            let resp_body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        });

        let directive_op = BankOperationSpec {
            key: "send_directive".to_owned(),
            name: "Send Directive".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/echo"),
                query: BTreeMap::new(),
                headers: BTreeMap::new(),
                // Intentionally no `${` anywhere in raw JSON: tests JSON AST `$set`/`$if` and `$${...}`!
                body_format: None,
                body: Some(
                    r#"{"$set":{"mode":"fast"},"enabled":{"$if":"mode == 'fast'","$then":true,"$else":false},"literal":"$${keep}"}"#
                        .to_owned(),
                ),
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(2_000),
                follow_redirects: false,
            }),
            timeout_ms: 3_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };

        let mgr = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::new()),
            Arc::new(TrackingSecretProvider::new(&[])),
        ));
        let res = mgr
            .execute_operation_with_sets(
                None,
                &directive_op,
                "global",
                &json!({}),
                &[],
                None,
                None,
                false,
            )
            .await
            .expect("directive body renders cleanly");
        assert_eq!(res.http.as_ref().map(|h| h.status_code), Some(200));
        let sent_json: Value =
            serde_json::from_str(&captured_body.lock().await).expect("valid echoed JSON");
        assert_eq!(sent_json, json!({ "enabled": true, "literal": "${keep}" }));
        server_task.abort();

        // Verify secrets in env, var_sets (via SecretProvider), and Authorization header are scrubbed.
        struct LeakyDenyPolicy;

        #[async_trait::async_trait]
        impl OutboundPolicy for LeakyDenyPolicy {
            async fn check_url(
                &self,
                url: &url::Url,
                _ctx: &OutboundContext,
            ) -> Result<(), OutboundBlockedError> {
                Err(OutboundBlockedError::new(
                    url.to_string(),
                    "test_leaky_block",
                    BilingualError::new(
                        "policy.outbound_blocked",
                        format!("禁止访问 {url}"),
                        format!("blocked {url}"),
                    ),
                ))
            }
        }

        let env_secret = "env-super-secret-888";
        let set_secret = "set-super-secret-999";
        let jwt_secret = "eyJ-test-jwt";
        let session_secret = "sess-998877";
        let mut env_map = serde_json::Map::new();
        env_map.insert("API_TOKEN".to_owned(), json!(env_secret));
        env_map.insert("MY_JWT".to_owned(), json!(jwt_secret));
        env_map.insert("SESSION_VAL".to_owned(), json!(session_secret));
        // Benign heuristic-matching entries must NOT corrupt IPs/ports/text in error messages.
        env_map.insert("AUTH_MODE".to_owned(), json!("1"));
        env_map.insert("TOKEN_TTL".to_owned(), json!("0"));
        env_map.insert("AUTH_ENABLED".to_owned(), json!("true"));
        let mut sets = vec![BankVariableSetSpec {
            slug: "uat_auth".to_owned(),
            name: "UAT Auth".to_owned(),
            description: String::new(),
            is_builtin: false,
            variables: vec![BankVariableSpec {
                key: "client_secret".to_owned(),
                name: "client_secret".to_owned(),
                value: None,
                is_secret: true,
                source: "manual".to_owned(),
                description: None,
            }],
            operations: Vec::new(),
        }];

        let leaky_op = BankOperationSpec {
            key: "leaky_call".to_owned(),
            name: "Leaky Call".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "GET".to_owned(),
                url: format!(
                    "http://127.0.0.1:9999/?e=${{env.API_TOKEN}}&s={set_secret}&j=${{env.MY_JWT}}&x=${{env.SESSION_VAL}}"
                ),
                query: BTreeMap::new(),
                headers: BTreeMap::from([
                    ("Authorization".to_owned(), "Bearer ${env.MY_JWT}".to_owned()),
                    ("X-Auth-Token".to_owned(), "${env.SESSION_VAL}".to_owned()),
                ]),
                body_format: None,
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(1_000),
                follow_redirects: false,
            }),
            timeout_ms: 2_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };

        let secret_mgr = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(LeakyDenyPolicy),
            Arc::new(TrackingSecretProvider::new(&[(
                "bank/uat_auth/client_secret",
                set_secret,
            )])),
        ));
        let err = secret_mgr
            .execute_operation_with_sets(
                None,
                &leaky_op,
                "uat_auth",
                &json!({}),
                &[],
                Some(&env_map),
                Some(&mut sets),
                false,
            )
            .await
            .expect_err("policy blocks leaky request");
        assert!(!err.zh.contains(env_secret) && !err.en.contains(env_secret));
        assert!(!err.zh.contains(set_secret) && !err.en.contains(set_secret));
        assert!(!err.zh.contains(jwt_secret) && !err.en.contains(jwt_secret));
        assert!(!err.zh.contains(session_secret) && !err.en.contains(session_secret));
        assert!(
            err.en.contains("127.0.0.1:9999") && err.zh.contains("127.0.0.1:9999"),
            "benign AUTH_MODE=1 / TOKEN_TTL=0 / AUTH_ENABLED=true must not corrupt IP/port: {err:?}"
        );
    }

    #[tokio::test]
    async fn collect_header_secrets_handles_non_ascii_authorization_without_panic() {
        use simmock_protocol::BankHttpConfigSpec;
        use simmock_template::{OutboundBlockedError, OutboundContext, OutboundPolicy};

        struct NonAsciiEchoDenyPolicy {
            leaked: String,
        }

        #[async_trait::async_trait]
        impl OutboundPolicy for NonAsciiEchoDenyPolicy {
            async fn check_url(
                &self,
                url: &url::Url,
                _ctx: &OutboundContext,
            ) -> Result<(), OutboundBlockedError> {
                Err(OutboundBlockedError::new(
                    url.to_string(),
                    "test_non_ascii_block",
                    BilingualError::new(
                        "policy.outbound_blocked",
                        format!("拒绝请求 header={}", self.leaked),
                        format!("blocked header={}", error::sanitize_ascii(&self.leaked)),
                    ),
                ))
            }
        }

        for header_val in ["éééé", "aééé", "basic ééé"] {
            let op = BankOperationSpec {
                key: "non_ascii_auth".to_owned(),
                name: "Non-ASCII Auth".to_owned(),
                op_type: BankOperationType::HttpCall,
                datasource_key: String::new(),
                sql_text: None,
                redis_command: None,
                redis_args: None,
                http_config: Some(BankHttpConfigSpec {
                    method: "GET".to_owned(),
                    url: "http://127.0.0.1:9999/check".to_owned(),
                    query: BTreeMap::new(),
                    headers: BTreeMap::from([(
                        "Authorization".to_owned(),
                        header_val.to_owned(),
                    )]),
                    body_format: None,
                    body: None,
                    form_data: Vec::new(),
                    urlencoded: BTreeMap::new(),
                    timeout_ms: Some(1_000),
                    follow_redirects: false,
                }),
                timeout_ms: 2_000,
                max_rows: None,
                is_write: false,
                capture_rules: Vec::new(),
            };

            let mgr = BankConnectorManager::new(BankConnectorConfig::new(
                Arc::new(NonAsciiEchoDenyPolicy {
                    leaked: header_val.to_owned(),
                }),
                Arc::new(TrackingSecretProvider::new(&[])),
            ));
            let err = mgr
                .execute_operation_with_sets(None, &op, "global", &json!({}), &[], None, None, false)
                .await
                .expect_err("non-ASCII auth request should fail cleanly without panicking");
            assert!(
                !err.zh.contains(header_val),
                "non-ASCII header `{header_val}` must be scrubbed from zh error: {}",
                err.zh
            );
            assert!(err.en.is_ascii());
        }
    }

    #[tokio::test]
    async fn header_render_error_scrubs_prior_dynamic_header_and_preserves_missing_template_var() {
        use simmock_protocol::BankHttpConfigSpec;

        let mgr = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(TrackingSecretProvider::new(&[])),
        ));

        // (a) Header #1 (`Authorization`) renders a dynamic secret before header #2 (`X-Zfail`)
        // fails rendering with an undefined-variable error echoing that secret value.
        let dyn_secret = "dyn_hdr_secret_98765";
        let op_partial = BankOperationSpec {
            key: "partial_hdr_fail".to_owned(),
            name: "Partial Header Fail".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "GET".to_owned(),
                url: "http://127.0.0.1:9999/check".to_owned(),
                query: BTreeMap::new(),
                headers: BTreeMap::from([
                    (
                        "Authorization".to_owned(),
                        "Bearer ${'dyn_hdr_' ~ 'secret_98765'}".to_owned(),
                    ),
                    (
                        "X-Zfail".to_owned(),
                        "${env.dyn_hdr_secret_98765}".to_owned(),
                    ),
                ]),
                body_format: None,
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(1_000),
                follow_redirects: false,
            }),
            timeout_ms: 2_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };
        let err_partial = mgr
            .execute_operation_with_sets(
                None,
                &op_partial,
                "global",
                &json!({ "env": {} }),
                &[],
                None,
                None,
                false,
            )
            .await
            .expect_err("header #2 failure should return scrubbed error");
        assert!(
            !err_partial.zh.contains(dyn_secret) && !err_partial.en.contains(dyn_secret),
            "prior rendered dynamic header secret must be scrubbed on later header error: {err_partial:?}"
        );
        assert!(
            err_partial.zh.contains("[REDACTED]") && err_partial.en.contains("[REDACTED]"),
            "expected [REDACTED] replacement for echoed dynamic header secret: {err_partial:?}"
        );

        // (b) Unrendered template in Authorization header must not be added to scrub list,
        // so undefined-variable diagnostics preserve `MISSING_TOKEN`.
        let op_missing = BankOperationSpec {
            key: "missing_env_token_hdr".to_owned(),
            name: "Missing Env Token Header".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "GET".to_owned(),
                url: "http://127.0.0.1:9999/check".to_owned(),
                query: BTreeMap::new(),
                headers: BTreeMap::from([(
                    "Authorization".to_owned(),
                    "Bearer ${env.MISSING_TOKEN}".to_owned(),
                )]),
                body_format: None,
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(1_000),
                follow_redirects: false,
            }),
            timeout_ms: 2_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };
        let err_missing = mgr
            .execute_operation_with_sets(
                None,
                &op_missing,
                "global",
                &json!({ "env": {} }),
                &[],
                None,
                None,
                false,
            )
            .await
            .expect_err("missing env var in Authorization header must fail");
        assert!(
            err_missing.zh.contains("MISSING_TOKEN") && err_missing.en.contains("MISSING_TOKEN"),
            "raw template string must not redact MISSING_TOKEN from diagnostic error: {err_missing:?}"
        );
        assert!(
            !err_missing.zh.contains("[REDACTED]") && !err_missing.en.contains("[REDACTED]"),
            "unrendered template header must not trigger [REDACTED]: {err_missing:?}"
        );
    }

    #[tokio::test]
    async fn collect_http_secrets_scrubs_bank_set_secret_by_var_key_when_name_differs() {
        use simmock_protocol::{BankHttpConfigSpec, BankVariableSetSpec, BankVariableSpec};
        use simmock_template::{OutboundBlockedError, OutboundContext, OutboundPolicy};

        let secret_val = "bank_set_key_secret_4242";
        struct EchoUrlDenyPolicy;

        #[async_trait::async_trait]
        impl OutboundPolicy for EchoUrlDenyPolicy {
            async fn check_url(
                &self,
                url: &url::Url,
                _ctx: &OutboundContext,
            ) -> Result<(), OutboundBlockedError> {
                Err(OutboundBlockedError::new(
                    url.to_string(),
                    "test_bank_set_block",
                    BilingualError::new(
                        "policy.outbound_blocked",
                        format!("拒绝请求 {url}"),
                        format!("blocked {url}"),
                    ),
                ))
            }
        }

        let mut sets = vec![BankVariableSetSpec {
            slug: "billing".to_owned(),
            name: "Billing".to_owned(),
            description: String::new(),
            is_builtin: false,
            variables: vec![BankVariableSpec {
                key: "stripe_key".to_owned(),
                name: "STRIPE_DISPLAY_TOKEN".to_owned(),
                value: None,
                is_secret: true,
                source: "manual".to_owned(),
                description: None,
            }],
            operations: Vec::new(),
        }];

        let op = BankOperationSpec {
            key: "bank_set_scrub".to_owned(),
            name: "Bank Set Scrub".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:9999/?leaked={secret_val}"),
                query: BTreeMap::new(),
                headers: BTreeMap::new(),
                body_format: None,
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(1_000),
                follow_redirects: false,
            }),
            timeout_ms: 2_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        };

        let mgr = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(EchoUrlDenyPolicy),
            Arc::new(TrackingSecretProvider::new(&[(
                "bank-set/billing/stripe_key",
                secret_val,
            )])),
        ));
        let err = mgr
            .execute_operation_with_sets(
                None,
                &op,
                "billing",
                &json!({}),
                &[],
                None,
                Some(&mut sets),
                false,
            )
            .await
            .expect_err("policy should block request and scrub bank-set secret");
        assert!(
            !err.zh.contains(secret_val) && !err.en.contains(secret_val),
            "secret stored at bank-set/<slug>/<var.key> must be scrubbed when var.name != var.key: {err:?}"
        );
        assert!(
            err.zh.contains("[REDACTED]") && err.en.contains("[REDACTED]"),
            "expected [REDACTED] placeholder in scrubbed error: {err:?}"
        );
    }

    #[tokio::test]
    async fn w06_http_call_query_urlencoded_regex_capture_timeout_and_success_scrubbing() {
        use simmock_protocol::{BankHttpConfigSpec, BankVariableSetSpec, BankVariableSpec};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert_eq!(MAX_HTTP_BANK_TIMEOUT_MS, 120_000);
        assert_eq!(clamp_http_bank_timeout_ms(0, 0), 5_000);
        assert_eq!(clamp_http_bank_timeout_ms(300_000, 0), 120_000);

        let secret_val = "live_bank_resp_secret_8899";
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp_body = format!(
                r#"{{"echo_token":"{secret_val}","note":"session=sess_42"}}"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo: {secret_val}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            sock.write_all(resp.as_bytes()).await.expect("write");
            req
        });

        let mut sets = vec![BankVariableSetSpec {
            slug: "uat".to_owned(),
            name: "UAT".to_owned(),
            description: String::new(),
            is_builtin: false,
            variables: vec![BankVariableSpec {
                key: "api_key".to_owned(),
                name: "api_key".to_owned(),
                value: None,
                is_secret: true,
                source: "manual".to_owned(),
                description: None,
            }],
            operations: Vec::new(),
        }];

        let op = BankOperationSpec {
            key: "post_form".to_owned(),
            name: "Post Form".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/submit?existing=1"),
                query: BTreeMap::from([("extra".to_owned(), "two".to_owned())]),
                headers: BTreeMap::new(),
                body_format: Some("urlencoded".to_owned()),
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::from([("grant_type".to_owned(), "client_credentials".to_owned())]),
                timeout_ms: Some(15_000),
                follow_redirects: false,
            }),
            timeout_ms: 0,
            max_rows: None,
            is_write: false,
            capture_rules: vec![CaptureRuleSpec {
                var: "session_id".to_owned(),
                path: String::new(),
                regex: Some(r"session=(sess_\d+)".to_owned()),
                target_set_slug: None,
            }],
        };

        let mgr = BankConnectorManager::new(BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::new()),
            Arc::new(TrackingSecretProvider::new(&[("bank-set/uat/api_key", secret_val)])),
        ));
        let res = mgr
            .execute_operation_with_sets(None, &op, "uat", &json!({}), &[], None, Some(&mut sets), false)
            .await
            .expect("http_call succeeds");
        let raw_req = server.await.expect("server join");
        assert!(raw_req.contains("existing=1"), "raw_req={raw_req}");
        assert!(raw_req.contains("extra=two"), "raw_req={raw_req}");
        assert!(raw_req.to_ascii_lowercase().contains("application/x-www-form-urlencoded"));
        assert!(raw_req.contains("grant_type=client_credentials"));

        // Regex-only capture rule worked on result_json string.
        assert_eq!(res.captured_vars.get("session_id"), Some(&json!("sess_42")));
        // Single-body optimization: http.body is Value::Null while result_json["body"] holds scrubbed body.
        assert_eq!(res.http.as_ref().map(|h| &h.body), Some(&Value::Null));
        let dumped = res.result_json.to_string();
        assert!(!dumped.contains(secret_val), "body/headers leaked secret: {dumped}");
        assert!(dumped.contains("[REDACTED]"));
        let echoed_hdr = res
            .http
            .as_ref()
            .and_then(|h| h.headers.get("x-echo"))
            .map(String::as_str)
            .unwrap_or("");
        assert!(!echoed_hdr.contains(secret_val));
        assert!(echoed_hdr.contains("[REDACTED]"));

        // Multipart file field without inline content returns explicit error.
        let file_op = BankOperationSpec {
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: format!("http://127.0.0.1:{port}/upload"),
                query: BTreeMap::new(),
                headers: BTreeMap::new(),
                body_format: Some("multipart".to_owned()),
                body: None,
                form_data: vec![simmock_protocol::BankHttpFormFieldSpec {
                    key: "avatar".to_owned(),
                    value: String::new(),
                    enabled: true,
                    is_file: true,
                    file_path: Some("/tmp/a.png".to_owned()),
                }],
                urlencoded: BTreeMap::new(),
                timeout_ms: Some(1_000),
                follow_redirects: false,
            }),
            ..op
        };
        let file_err = mgr
            .execute_operation_with_sets(None, &file_op, "uat", &json!({}), &[], None, None, false)
            .await
            .expect_err("file upload without inline content must fail");
        assert!(file_err.en.contains("inline file content"));
    }
}
