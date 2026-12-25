//! Pure-Rust SQLite, MySQL, and PostgreSQL connectors for Data Bank operations.
//!
//! Enforces host-injected [`OutboundPolicy`] checks before any MySQL/PostgreSQL TCP dial,
//! canonicalized `sqlite_root` containment for local SQLite files, hard connection pool
//! clamping (`1..=32`), streaming `max_rows` truncation, full SQL-to-JSON column decoding,
//! and secret scrubbing on every driver error.

use std::fmt::{self, Write as _};
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures_util::TryStreamExt as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_protocol::{DataSourceSpec, DataSourceType};
use simmock_template::{OutboundCaller, OutboundContext, OutboundPolicy};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlRow};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow, PgValueFormat};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{Column as _, Row as _, TypeInfo as _, ValueRef as _};

use crate::bank_guard::{
    is_preceded_by_ident, parse_dollar_quote_delimiter, SqlDialect, SqlStatementKind,
};
use crate::error::{self, BilingualError};
use crate::sql_compiler::{CompiledSqlQuery, SqlBindValue};

/// Hard upper bound on connections per Data Bank SQL pool.
pub const MAX_BANK_POOL_CONNECTIONS: u32 = 32;

/// Default connection pool size when callers pass `0`.
pub const DEFAULT_BANK_POOL_CONNECTIONS: u32 = 8;

/// Default timeout in milliseconds for SQL connect, ping, and query operations.
pub const DEFAULT_BANK_TIMEOUT_MS: u64 = 10_000;

/// Hard upper bound on Data Bank connect, ping, and operation timeouts (24 hours).
pub const MAX_BANK_TIMEOUT_MS: u64 = 86_400_000;

/// Default maximum row count returned by a single SQL query.
pub const DEFAULT_SQL_MAX_ROWS: u32 = 1_000;

/// Hard upper bound on rows returned by a single SQL query.
pub const HARD_MAX_SQL_ROWS: u32 = 10_000;

const SERVER_MANAGED_HOST: &str = "<server-managed>";

/// Clamps requested SQL pool max connections to `1..=MAX_BANK_POOL_CONNECTIONS` (`0` defaults to `8`).
#[must_use]
pub const fn clamp_pool_max_connections(requested: u32) -> u32 {
    if requested == 0 {
        DEFAULT_BANK_POOL_CONNECTIONS
    } else if requested > MAX_BANK_POOL_CONNECTIONS {
        MAX_BANK_POOL_CONNECTIONS
    } else {
        requested
    }
}

/// Clamps requested SQL `max_rows` to `1..=HARD_MAX_SQL_ROWS` (`None` or `Some(0)` defaults to `1_000`).
#[must_use]
pub const fn clamp_sql_max_rows(requested: Option<u32>) -> u32 {
    match requested {
        None | Some(0) => DEFAULT_SQL_MAX_ROWS,
        Some(n) if n > HARD_MAX_SQL_ROWS => HARD_MAX_SQL_ROWS,
        Some(n) => n,
    }
}

/// Clamps requested timeout in milliseconds to `1..=MAX_BANK_TIMEOUT_MS`,
/// falling back to `default_ms` (clamped to `1..=MAX_BANK_TIMEOUT_MS`) when `requested == 0`.
#[must_use]
pub const fn clamp_bank_timeout_ms(requested: u64, default_ms: u64) -> u64 {
    if requested == 0 {
        if default_ms < 1 {
            1
        } else if default_ms > MAX_BANK_TIMEOUT_MS {
            MAX_BANK_TIMEOUT_MS
        } else {
            default_ms
        }
    } else if requested > MAX_BANK_TIMEOUT_MS {
        MAX_BANK_TIMEOUT_MS
    } else {
        requested
    }
}

#[must_use]
const fn effective_timeout_ms(timeout_ms: u64) -> u64 {
    clamp_bank_timeout_ms(timeout_ms, DEFAULT_BANK_TIMEOUT_MS)
}

/// Resolved target path for a SQLite datasource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteTargetPath {
    /// Ephemeral in-memory SQLite database (`:memory:`).
    Memory,
    /// Local filesystem SQLite database path.
    File(PathBuf),
}

/// Structured result of executing a parameterized SQL query or statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SqlExecutionResult {
    /// SQL dialect executed.
    pub dialect: SqlDialect,
    /// Result column names in order (empty for non-returning statements or 0-row results).
    pub columns: Vec<String>,
    /// Result rows converted into JSON objects keyed by column name.
    pub rows: Vec<serde_json::Map<String, serde_json::Value>>,
    /// Number of rows returned in `rows`.
    pub row_count: usize,
    /// Whether additional rows existed beyond the effective `max_rows` limit.
    pub truncated: bool,
    /// Number of rows modified by a write statement.
    pub affected_rows: u64,
    /// Optional last inserted row identifier (SQLite / MySQL).
    pub last_insert_id: Option<i64>,
    /// Execution duration in milliseconds.
    pub duration_ms: f64,
}

/// Pooled SQL connection handle across SQLite, MySQL, and PostgreSQL.
#[derive(Clone)]
pub enum SqlPoolHandle {
    /// SQLite connection pool.
    Sqlite(sqlx::SqlitePool),
    /// MySQL connection pool.
    Mysql(sqlx::MySqlPool),
    /// PostgreSQL connection pool.
    Postgres(sqlx::PgPool),
}

impl fmt::Debug for SqlPoolHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(pool) => f
                .debug_struct("SqlPoolHandle::Sqlite")
                .field("size", &pool.size())
                .field("num_idle", &pool.num_idle())
                .finish(),
            Self::Mysql(pool) => f
                .debug_struct("SqlPoolHandle::Mysql")
                .field("size", &pool.size())
                .field("num_idle", &pool.num_idle())
                .finish(),
            Self::Postgres(pool) => f
                .debug_struct("SqlPoolHandle::Postgres")
                .field("size", &pool.size())
                .field("num_idle", &pool.num_idle())
                .finish(),
        }
    }
}

impl SqlPoolHandle {
    /// Returns the SQL dialect associated with this pool handle.
    #[must_use]
    pub fn dialect(&self) -> SqlDialect {
        match self {
            Self::Sqlite(_) => SqlDialect::Sqlite,
            Self::Mysql(_) => SqlDialect::Mysql,
            Self::Postgres(_) => SqlDialect::Postgres,
        }
    }

    /// Gracefully closes all connections in this pool.
    pub async fn close(&self) {
        match self {
            Self::Sqlite(pool) => pool.close().await,
            Self::Mysql(pool) => pool.close().await,
            Self::Postgres(pool) => pool.close().await,
        }
    }
}

/// Host-supplied context controlling policy enforcement, pooling, timeouts, and SQLite path rooting.
#[derive(Clone, Copy)]
pub struct SqlConnectContext<'a> {
    /// Host outbound network policy enforced prior to dialing MySQL/PostgreSQL.
    pub outbound_policy: &'a dyn OutboundPolicy,
    /// Core subsystem initiating the connection.
    pub caller: OutboundCaller,
    /// Local mock server port when running in desktop companion mode.
    pub local_mock_port: Option<u16>,
    /// Requested maximum pool connections (clamped to `1..=32`).
    pub max_connections: u32,
    /// Connect timeout in milliseconds (`0` falls back to `DEFAULT_BANK_TIMEOUT_MS`).
    pub timeout_ms: u64,
    /// Optional workspace root confining local SQLite files.
    pub sqlite_root: Option<&'a Path>,
}

impl fmt::Debug for SqlConnectContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlConnectContext")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("max_connections", &self.max_connections)
            .field("timeout_ms", &self.timeout_ms)
            .field("sqlite_root", &self.sqlite_root)
            .finish()
    }
}

/// Maps a [`DataSourceType`] to its [`SqlDialect`], rejecting non-SQL types such as Redis.
///
/// # Errors
///
/// Returns `runner.datasource_type_mismatch` when `db_type` is `DataSourceType::Redis`.
pub fn datasource_dialect(db_type: DataSourceType) -> Result<SqlDialect, BilingualError> {
    match db_type {
        DataSourceType::Mysql => Ok(SqlDialect::Mysql),
        DataSourceType::Postgres => Ok(SqlDialect::Postgres),
        DataSourceType::Sqlite => Ok(SqlDialect::Sqlite),
        DataSourceType::Redis => Err(error::datasource_type_mismatch(
            "Redis 数据源不支持 SQL 连接器",
            "Redis datasource is not supported by the SQL connector",
        )),
    }
}

/// Builds a synthetic `http://<host>:<port>` URL for [`OutboundPolicy::check_url`] pre-dial checks.
///
/// Reusable by both SQL connectors (MySQL / PostgreSQL) and Redis connectors.
///
/// # Errors
///
/// - Returns `runner.invalid_datasource` for SQLite datasources, empty or malformed hosts, or port `0`.
/// - Returns `runner.datasource_server_managed` when `ds.host` or `ds.database_name` is `<server-managed>`.
pub fn build_policy_url_for_datasource(ds: &DataSourceSpec) -> Result<url::Url, BilingualError> {
    let default_port = match ds.db_type {
        DataSourceType::Mysql => 3306_u16,
        DataSourceType::Postgres => 5432_u16,
        DataSourceType::Redis => 6379_u16,
        DataSourceType::Sqlite => {
            return Err(error::invalid_datasource(
                "SQLite 数据源为本地文件或内存数据库，不支持构造网络策略 URL",
                "SQLite datasource is a local file or in-memory database and cannot build a network policy URL",
            ));
        }
    };

    let host = ds.host.trim();
    if host == SERVER_MANAGED_HOST || ds.database_name.trim() == SERVER_MANAGED_HOST {
        return Err(error::datasource_server_managed(&ds.key));
    }
    if host.is_empty() {
        return Err(error::invalid_datasource(
            format!("数据源 `{}` 的主机名不能为空", ds.key),
            format!("host for datasource `{}` must not be empty", ds.key),
        ));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control() || matches!(c, '@' | '/' | '?' | '#' | '\\'))
    {
        return Err(error::invalid_datasource(
            format!("数据源 `{}` 的主机名包含非法字符", ds.key),
            format!(
                "host for datasource `{}` contains forbidden characters",
                ds.key
            ),
        ));
    }

    let port = match ds.port {
        Some(0) => {
            return Err(error::invalid_datasource(
                format!("数据源 `{}` 的端口不能为 0", ds.key),
                format!("port for datasource `{}` must not be 0", ds.key),
            ));
        }
        Some(p) => p,
        None => default_port,
    };

    let host_formatted = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(error::invalid_datasource(
            format!("数据源 `{}` 的主机名格式无效（非合法 IPv6 禁止包含冒号或方括号）", ds.key),
            format!(
                "host for datasource `{}` is invalid (colons or brackets require a valid raw IPv6 literal)",
                ds.key
            ),
        ));
    } else {
        host.to_owned()
    };

    let raw_url = format!("http://{host_formatted}:{port}");
    let parsed = url::Url::parse(&raw_url).map_err(|err| {
        error::invalid_datasource(
            format!("无法为数据源 `{}` 构造合法的网络策略 URL：{err}", ds.key),
            format!(
                "failed to construct valid policy URL for datasource `{}`: {err}",
                ds.key
            ),
        )
    })?;

    if parsed.host().is_none()
        || parsed.port_or_known_default() != Some(port)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(error::invalid_datasource(
            format!("数据源 `{}` 的主机或端口解析结果异常", ds.key),
            format!(
                "datasource `{}` host or port produced an unexpected URL structure",
                ds.key
            ),
        ));
    }

    Ok(parsed)
}

/// Resolves and validates a SQLite datasource target path, enforcing `sqlite_root` containment
/// (including canonicalization and symlink-escape rejection) when `sqlite_root` is provided.
///
/// # Errors
///
/// - Returns `runner.datasource_type_mismatch` if `ds.db_type != DataSourceType::Sqlite`.
/// - Returns `runner.datasource_server_managed` if host/database is `<server-managed>`.
/// - Returns `runner.invalid_datasource` on empty paths, `file:` URI smuggling, NUL/control bytes,
///   path traversal (`..`), absolute paths under `sqlite_root`, or symlinks escaping `sqlite_root`.
pub fn resolve_sqlite_path(
    ds: &DataSourceSpec,
    sqlite_root: Option<&Path>,
) -> Result<SqliteTargetPath, BilingualError> {
    if ds.db_type != DataSourceType::Sqlite {
        return Err(error::datasource_type_mismatch(
            "仅 SQLite 数据源支持解析 SQLite 文件路径",
            "only SQLite datasources support SQLite path resolution",
        ));
    }

    let db_trimmed = ds.database_name.trim();
    let host_trimmed = ds.host.trim();
    if db_trimmed == SERVER_MANAGED_HOST || host_trimmed == SERVER_MANAGED_HOST {
        return Err(error::datasource_server_managed(&ds.key));
    }

    let raw_path = if !db_trimmed.is_empty() {
        db_trimmed
    } else {
        host_trimmed
    };

    if raw_path.is_empty() {
        return Err(error::invalid_datasource(
            format!("SQLite 数据源 `{}` 的路径不能为空", ds.key),
            format!("SQLite path for datasource `{}` must not be empty", ds.key),
        ));
    }

    if raw_path.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(error::invalid_datasource(
            format!("SQLite 数据源 `{}` 的路径包含非法控制字符", ds.key),
            format!(
                "SQLite path for datasource `{}` contains forbidden control characters",
                ds.key
            ),
        ));
    }

    if raw_path == ":memory:" {
        return Ok(SqliteTargetPath::Memory);
    }

    if raw_path.len() >= 5 && raw_path[..5].eq_ignore_ascii_case("file:") {
        return Err(error::invalid_datasource(
            format!("SQLite 数据源 `{}` 禁止使用 `file:` URI 语法", ds.key),
            format!(
                "SQLite datasource `{}` forbids `file:` URI syntax",
                ds.key
            ),
        ));
    }

    let Some(root) = sqlite_root else {
        return Ok(SqliteTargetPath::File(PathBuf::from(raw_path)));
    };

    let rel = Path::new(raw_path);
    if rel.is_absolute() {
        return Err(error::invalid_datasource(
            format!(
                "配置了 sqlite_root 时，SQLite 数据源 `{}` 禁止使用绝对路径",
                ds.key
            ),
            format!(
                "SQLite datasource `{}` forbids absolute paths when sqlite_root is configured",
                ds.key
            ),
        ));
    }

    let mut normal_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => normal_parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(error::invalid_datasource(
                    format!("SQLite 数据源 `{}` 路径包含越界组件，已拒绝", ds.key),
                    format!(
                        "SQLite path for datasource `{}` contains forbidden traversal or root component",
                        ds.key
                    ),
                ));
            }
        }
    }

    if normal_parts.is_empty() {
        return Err(error::invalid_datasource(
            format!("SQLite 数据源 `{}` 路径必须指向具体数据库文件", ds.key),
            format!(
                "SQLite path for datasource `{}` must reference a concrete database file",
                ds.key
            ),
        ));
    }

    let canonical_root = std::fs::canonicalize(root).map_err(|err| {
        error::invalid_datasource(
            format!("无法规范化 sqlite_root 目录：{err}"),
            format!("failed to canonicalize sqlite_root directory: {err}"),
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(error::invalid_datasource(
            "sqlite_root 必须指向已存在的目录",
            "sqlite_root must point to an existing directory",
        ));
    }

    // Walk component-by-component to catch existing symlinks, dangling symlinks, and
    // symlinked ancestor directories that resolve outside `canonical_root`.
    let mut current = canonical_root.clone();
    let mut missing_branch = false;
    for (idx, part) in normal_parts.iter().enumerate() {
        let is_last = idx + 1 == normal_parts.len();
        let next = current.join(part);

        if missing_branch {
            current = next;
            continue;
        }

        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&next).map_err(|err| {
                        error::invalid_datasource(
                            format!(
                                "SQLite 数据源 `{}` 命中无效或悬空符号链接，已拒绝：{err}",
                                ds.key
                            ),
                            format!(
                                "SQLite path for datasource `{}` hits an invalid or dangling symlink: {err}",
                                ds.key
                            ),
                        )
                    })?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err(error::invalid_datasource(
                            format!(
                                "SQLite 数据源 `{}` 符号链接逃逸出 sqlite_root，已拒绝",
                                ds.key
                            ),
                            format!(
                                "SQLite symlink for datasource `{}` escapes sqlite_root",
                                ds.key
                            ),
                        ));
                    }
                    current = resolved;
                } else {
                    let resolved = std::fs::canonicalize(&next).map_err(|err| {
                        error::invalid_datasource(
                            format!("无法规范化 SQLite 路径组件：{err}"),
                            format!("failed to canonicalize SQLite path component: {err}"),
                        )
                    })?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err(error::invalid_datasource(
                            format!("SQLite 数据源 `{}` 路径超出 sqlite_root 范围", ds.key),
                            format!(
                                "SQLite path for datasource `{}` escapes sqlite_root",
                                ds.key
                            ),
                        ));
                    }
                    current = resolved;
                }

                if is_last && current.is_dir() {
                    return Err(error::invalid_datasource(
                        format!("SQLite 数据源 `{}` 路径指向目录而非文件", ds.key),
                        format!(
                            "SQLite path for datasource `{}` points to a directory rather than a file",
                            ds.key
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing_branch = true;
                current = next;
            }
            Err(err) => {
                return Err(error::invalid_datasource(
                    format!("无法检查 SQLite 目标路径：{err}"),
                    format!("failed to inspect SQLite target path: {err}"),
                ));
            }
        }
    }

    if !current.starts_with(&canonical_root) || current == canonical_root {
        return Err(error::invalid_datasource(
            format!("SQLite 数据源 `{}` 路径超出 sqlite_root 范围", ds.key),
            format!(
                "SQLite path for datasource `{}` escapes sqlite_root",
                ds.key
            ),
        ));
    }

    Ok(SqliteTargetPath::File(current))
}

/// Opens a pooled SQL connection for SQLite, MySQL, or PostgreSQL.
///
/// - Enforces [`OutboundPolicy::check_url`] before any MySQL/PostgreSQL TCP connection is attempted.
/// - Enforces `sqlite_root` containment for SQLite files.
/// - Clamps pool connections to `1..=32` (`:memory:` SQLite uses `1` connection to preserve table visibility).
/// - Wraps the entire policy check + connection handshake in `timeout_ms`.
/// - Scrubs `secret` from any driver error message.
pub async fn connect_sql_pool(
    ds: &DataSourceSpec,
    secret: Option<&str>,
    ctx: &SqlConnectContext<'_>,
) -> Result<SqlPoolHandle, BilingualError> {
    let dialect = datasource_dialect(ds.db_type)?;
    let timeout_ms = effective_timeout_ms(ctx.timeout_ms);
    let timeout_dur = Duration::from_millis(timeout_ms);
    let max_conns = clamp_pool_max_connections(ctx.max_connections);

    let connect_fut = async {
        match dialect {
            SqlDialect::Sqlite => {
                let target = resolve_sqlite_path(ds, ctx.sqlite_root)?;
                let pool = match target {
                    SqliteTargetPath::Memory => {
                        let opts = SqliteConnectOptions::new()
                            .in_memory(true)
                            .shared_cache(false);
                        SqlitePoolOptions::new()
                            .max_connections(1)
                            .min_connections(1)
                            .idle_timeout(None)
                            .max_lifetime(None)
                            .acquire_timeout(timeout_dur)
                            .connect_with(opts)
                            .await
                    }
                    SqliteTargetPath::File(path) => {
                        let opts = SqliteConnectOptions::new()
                            .filename(&path)
                            .create_if_missing(true);
                        SqlitePoolOptions::new()
                            .max_connections(max_conns)
                            .acquire_timeout(timeout_dur)
                            .connect_with(opts)
                            .await
                    }
                }
                .map_err(|err| format_scrubbed_connect_error(&err.to_string(), secret, "SQLite"))?;
                Ok(SqlPoolHandle::Sqlite(pool))
            }
            SqlDialect::Mysql => {
                let policy_url = build_policy_url_for_datasource(ds)?;
                let outbound_ctx = OutboundContext {
                    caller: Some(ctx.caller),
                    local_mock_port: ctx.local_mock_port,
                    hop_count: 0,
                };
                let checked_addrs = ctx
                    .outbound_policy
                    .resolve_and_check_url(&policy_url, &outbound_ctx)
                    .await
                    .map_err(BilingualError::from)?;

                let (host, port) =
                    if let Some(first_addr) = checked_addrs.as_deref().and_then(|a| a.first()) {
                        (first_addr.ip().to_string(), first_addr.port())
                    } else {
                        (ds.host.trim().to_owned(), ds.port.unwrap_or(3306))
                    };
                let mut opts = MySqlConnectOptions::new().host(&host).port(port);
                let username = ds.username.trim();
                if !username.is_empty() {
                    opts = opts.username(username);
                }
                if let Some(pwd) = secret.filter(|s| !s.is_empty()) {
                    opts = opts.password(pwd);
                }
                if !ds.database_name.trim().is_empty() {
                    opts = opts.database(ds.database_name.trim());
                }

                let pool = MySqlPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(timeout_dur)
                    .connect_with(opts)
                    .await
                    .map_err(|err| {
                        format_scrubbed_connect_error(&err.to_string(), secret, "MySQL")
                    })?;
                Ok(SqlPoolHandle::Mysql(pool))
            }
            SqlDialect::Postgres => {
                let policy_url = build_policy_url_for_datasource(ds)?;
                let outbound_ctx = OutboundContext {
                    caller: Some(ctx.caller),
                    local_mock_port: ctx.local_mock_port,
                    hop_count: 0,
                };
                let checked_addrs = ctx
                    .outbound_policy
                    .resolve_and_check_url(&policy_url, &outbound_ctx)
                    .await
                    .map_err(BilingualError::from)?;

                let (host, port) =
                    if let Some(first_addr) = checked_addrs.as_deref().and_then(|a| a.first()) {
                        (first_addr.ip().to_string(), first_addr.port())
                    } else {
                        (ds.host.trim().to_owned(), ds.port.unwrap_or(5432))
                    };
                let mut opts = PgConnectOptions::new().host(&host).port(port);
                let username = ds.username.trim();
                if !username.is_empty() {
                    opts = opts.username(username);
                }
                if let Some(pwd) = secret.filter(|s| !s.is_empty()) {
                    opts = opts.password(pwd);
                }
                if !ds.database_name.trim().is_empty() {
                    opts = opts.database(ds.database_name.trim());
                }

                let pool = PgPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(timeout_dur)
                    .connect_with(opts)
                    .await
                    .map_err(|err| {
                        format_scrubbed_connect_error(&err.to_string(), secret, "PostgreSQL")
                    })?;
                Ok(SqlPoolHandle::Postgres(pool))
            }
        }
    };

    tokio::time::timeout(timeout_dur, connect_fut)
        .await
        .map_err(|_| {
            error::timeout(
                format!("数据库连接超时（{timeout_ms} ms）"),
                format!("Database connection timed out after {timeout_ms} ms"),
            )
        })?
}

/// Executes a compiled parameterized SQL query or statement on `pool`.
///
/// - Verifies that `pool.dialect() == compiled.dialect`.
/// - Streams row-producing statements (`ReadOnly`, row-locking `SELECT`, `EXPLAIN`, `SHOW`,
///   query `PRAGMA`, writable CTE + `SELECT`, or DML with unquoted `RETURNING` clause)
///   up to `clamp_sql_max_rows(max_rows)` and sets `truncated = true` when extra rows exist.
/// - Executes non-returning writes via `execute`, capturing `affected_rows` and `last_insert_id`.
/// - Wraps execution in `timeout_ms` and scrubs `secret` from all driver errors.
pub async fn execute_sql_query(
    pool: &SqlPoolHandle,
    compiled: &CompiledSqlQuery,
    kind: SqlStatementKind,
    max_rows: Option<u32>,
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<SqlExecutionResult, BilingualError> {
    let dialect = pool.dialect();
    if dialect != compiled.dialect {
        return Err(error::datasource_type_mismatch(
            format!(
                "连接池方言（{dialect:?}）与编译后 SQL 方言（{:?}）不匹配",
                compiled.dialect
            ),
            format!(
                "Pool dialect ({dialect:?}) does not match compiled SQL dialect ({:?})",
                compiled.dialect
            ),
        ));
    }

    let effective_ms = effective_timeout_ms(timeout_ms);
    let timeout_dur = Duration::from_millis(effective_ms);
    let limit = clamp_sql_max_rows(max_rows) as usize;
    let row_mode = if kind == SqlStatementKind::ReadOnly {
        ResultRowMode::RowsOnly
    } else {
        classify_sql_result_row_mode(&compiled.sql, dialect)
    };
    let fetches_rows = row_mode != ResultRowMode::ExecuteOnly;
    let started = Instant::now();

    if kind == SqlStatementKind::ReadOnly {
        return match pool {
            SqlPoolHandle::Sqlite(sqlite_pool) => {
                let mut conn = tokio::time::timeout(timeout_dur, sqlite_pool.acquire())
                    .await
                    .map_err(|_| {
                        error::timeout(
                            format!("SQL 查询执行超时（{effective_ms} ms）"),
                            format!("SQL query execution timed out after {effective_ms} ms"),
                        )
                    })?
                    .map_err(|err| format_scrubbed_query_error(&err.to_string(), secret, "SQLite"))?;

                sqlx::query("PRAGMA query_only = ON")
                    .execute(&mut *conn)
                    .await
                    .map_err(|err| format_scrubbed_query_error(&err.to_string(), secret, "SQLite"))?;

                let exec_res = tokio::time::timeout(timeout_dur, async {
                    let query = bind_sqlite_params(sqlx::query(&compiled.sql), &compiled.params);
                    let mut stream = query.fetch(&mut *conn);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "SQLite")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(sqlite_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows: 0,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                })
                .await;

                if sqlx::query("PRAGMA query_only = OFF")
                    .execute(&mut *conn)
                    .await
                    .is_err()
                {
                    let _ = conn.close().await;
                }

                exec_res.map_err(|_| {
                    error::timeout(
                        format!("SQL 查询执行超时（{effective_ms} ms）"),
                        format!("SQL query execution timed out after {effective_ms} ms"),
                    )
                })?
            }
            SqlPoolHandle::Mysql(mysql_pool) => {
                let mut conn = tokio::time::timeout(timeout_dur, mysql_pool.acquire())
                    .await
                    .map_err(|_| {
                        error::timeout(
                            format!("SQL 查询执行超时（{effective_ms} ms）"),
                            format!("SQL query execution timed out after {effective_ms} ms"),
                        )
                    })?
                    .map_err(|err| format_scrubbed_query_error(&err.to_string(), secret, "MySQL"))?;

                sqlx::query("START TRANSACTION READ ONLY")
                    .execute(&mut *conn)
                    .await
                    .map_err(|err| format_scrubbed_query_error(&err.to_string(), secret, "MySQL"))?;

                let exec_res = tokio::time::timeout(timeout_dur, async {
                    let query = bind_mysql_params(sqlx::query(&compiled.sql), &compiled.params);
                    let mut stream = query.fetch(&mut *conn);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "MySQL")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(mysql_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows: 0,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                })
                .await;

                if sqlx::query("ROLLBACK").execute(&mut *conn).await.is_err() {
                    let _ = conn.close().await;
                }

                exec_res.map_err(|_| {
                    error::timeout(
                        format!("SQL 查询执行超时（{effective_ms} ms）"),
                        format!("SQL query execution timed out after {effective_ms} ms"),
                    )
                })?
            }
            SqlPoolHandle::Postgres(pg_pool) => {
                let mut tx = tokio::time::timeout(timeout_dur, pg_pool.begin())
                    .await
                    .map_err(|_| {
                        error::timeout(
                            format!("SQL 查询执行超时（{effective_ms} ms）"),
                            format!("SQL query execution timed out after {effective_ms} ms"),
                        )
                    })?
                    .map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "PostgreSQL")
                    })?;

                sqlx::query("SET TRANSACTION READ ONLY")
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "PostgreSQL")
                    })?;

                let exec_res = tokio::time::timeout(timeout_dur, async {
                    let query = bind_postgres_params(sqlx::query(&compiled.sql), &compiled.params);
                    let mut stream = query.fetch(&mut *tx);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "PostgreSQL")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(postgres_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows: 0,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                })
                .await;

                let _ = tx.rollback().await;

                exec_res.map_err(|_| {
                    error::timeout(
                        format!("SQL 查询执行超时（{effective_ms} ms）"),
                        format!("SQL query execution timed out after {effective_ms} ms"),
                    )
                })?
            }
        };
    }

    let exec_fut = async {
        match pool {
            SqlPoolHandle::Sqlite(sqlite_pool) => {
                let query = bind_sqlite_params(sqlx::query(&compiled.sql), &compiled.params);
                if fetches_rows {
                    let mut stream = query.fetch(sqlite_pool);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "SQLite")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(sqlite_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    let affected_rows = if row_mode == ResultRowMode::ReturningDml {
                        row_count as u64
                    } else {
                        0
                    };
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                } else {
                    let done = query.execute(sqlite_pool).await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "SQLite")
                    })?;
                    Ok(SqlExecutionResult {
                        dialect,
                        columns: Vec::new(),
                        rows: Vec::new(),
                        row_count: 0,
                        truncated: false,
                        affected_rows: done.rows_affected(),
                        last_insert_id: Some(done.last_insert_rowid()),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                }
            }
            SqlPoolHandle::Mysql(mysql_pool) => {
                let query = bind_mysql_params(sqlx::query(&compiled.sql), &compiled.params);
                if fetches_rows {
                    let mut stream = query.fetch(mysql_pool);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "MySQL")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(mysql_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    let affected_rows = if row_mode == ResultRowMode::ReturningDml {
                        row_count as u64
                    } else {
                        0
                    };
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                } else {
                    let done = query.execute(mysql_pool).await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "MySQL")
                    })?;
                    Ok(SqlExecutionResult {
                        dialect,
                        columns: Vec::new(),
                        rows: Vec::new(),
                        row_count: 0,
                        truncated: false,
                        affected_rows: done.rows_affected(),
                        last_insert_id: i64::try_from(done.last_insert_id()).ok(),
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                }
            }
            SqlPoolHandle::Postgres(pg_pool) => {
                let query = bind_postgres_params(sqlx::query(&compiled.sql), &compiled.params);
                if fetches_rows {
                    let mut stream = query.fetch(pg_pool);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
                    let mut truncated = false;

                    while let Some(row) = stream.try_next().await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "PostgreSQL")
                    })? {
                        if rows.len() >= limit {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                        }
                        rows.push(postgres_row_to_map(&row));
                    }
                    drop(stream);

                    let row_count = rows.len();
                    let affected_rows = if row_mode == ResultRowMode::ReturningDml {
                        row_count as u64
                    } else {
                        0
                    };
                    Ok(SqlExecutionResult {
                        dialect,
                        columns,
                        rows,
                        row_count,
                        truncated,
                        affected_rows,
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                } else {
                    let done = query.execute(pg_pool).await.map_err(|err| {
                        format_scrubbed_query_error(&err.to_string(), secret, "PostgreSQL")
                    })?;
                    Ok(SqlExecutionResult {
                        dialect,
                        columns: Vec::new(),
                        rows: Vec::new(),
                        row_count: 0,
                        truncated: false,
                        affected_rows: done.rows_affected(),
                        last_insert_id: None,
                        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    })
                }
            }
        }
    };

    tokio::time::timeout(timeout_dur, exec_fut)
        .await
        .map_err(|_| {
            error::timeout(
                format!("SQL 查询执行超时（{effective_ms} ms）"),
                format!("SQL query execution timed out after {effective_ms} ms"),
            )
        })?
}

/// Executes a lightweight `SELECT 1` liveness probe and returns elapsed latency in milliseconds.
pub async fn ping_sql_pool(
    pool: &SqlPoolHandle,
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<f64, BilingualError> {
    let effective_ms = effective_timeout_ms(timeout_ms);
    let timeout_dur = Duration::from_millis(effective_ms);
    let started = Instant::now();

    let ping_fut = async {
        match pool {
            SqlPoolHandle::Sqlite(sqlite_pool) => sqlx::query("SELECT 1")
                .execute(sqlite_pool)
                .await
                .map(|_| ())
                .map_err(|err| format_scrubbed_connect_error(&err.to_string(), secret, "SQLite")),
            SqlPoolHandle::Mysql(mysql_pool) => sqlx::query("SELECT 1")
                .execute(mysql_pool)
                .await
                .map(|_| ())
                .map_err(|err| format_scrubbed_connect_error(&err.to_string(), secret, "MySQL")),
            SqlPoolHandle::Postgres(pg_pool) => sqlx::query("SELECT 1")
                .execute(pg_pool)
                .await
                .map(|_| ())
                .map_err(|err| {
                    format_scrubbed_connect_error(&err.to_string(), secret, "PostgreSQL")
                }),
        }
    };

    tokio::time::timeout(timeout_dur, ping_fut)
        .await
        .map_err(|_| {
            error::timeout(
                format!("数据库连通性探测超时（{effective_ms} ms）"),
                format!("Database health probe timed out after {effective_ms} ms"),
            )
        })??;

    Ok(started.elapsed().as_secs_f64() * 1000.0)
}

fn format_scrubbed_connect_error(
    raw: &str,
    secret: Option<&str>,
    dialect_label: &str,
) -> BilingualError {
    let scrubbed = error::scrub_secret(raw, secret);
    let ascii = error::sanitize_ascii(&scrubbed);
    error::db_connect_failed(
        format!("{dialect_label} 连接失败：{scrubbed}"),
        format!("{dialect_label} connection failed: {ascii}"),
    )
}

fn format_scrubbed_query_error(
    raw: &str,
    secret: Option<&str>,
    dialect_label: &str,
) -> BilingualError {
    let scrubbed = error::scrub_secret(raw, secret);
    let ascii = error::sanitize_ascii(&scrubbed);
    error::db_query_failed(
        format!("{dialect_label} 查询执行失败：{scrubbed}"),
        format!("{dialect_label} query execution failed: {ascii}"),
    )
}

fn bind_sqlite_params<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    params: &'q [SqlBindValue],
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    for param in params {
        query = match param {
            SqlBindValue::Null => query.bind(Option::<String>::None),
            SqlBindValue::Bool(v) => query.bind(*v),
            SqlBindValue::Int(v) => query.bind(*v),
            SqlBindValue::Float(v) => query.bind(*v),
            SqlBindValue::String(v) => query.bind(v.as_str()),
            SqlBindValue::Json(v) => query.bind(v.to_string()),
        };
    }
    query
}

fn bind_mysql_params<'q>(
    mut query: sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments>,
    params: &'q [SqlBindValue],
) -> sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments> {
    for param in params {
        query = match param {
            SqlBindValue::Null => query.bind(Option::<String>::None),
            SqlBindValue::Bool(v) => query.bind(*v),
            SqlBindValue::Int(v) => query.bind(*v),
            SqlBindValue::Float(v) => query.bind(*v),
            SqlBindValue::String(v) => query.bind(v.as_str()),
            SqlBindValue::Json(v) => query.bind(v.to_string()),
        };
    }
    query
}

/// Zero-sized untyped PostgreSQL `NULL` marker emitting OID `0` (`UNKNOWN`) so PostgreSQL
/// infers the target column type without forcing `TEXT` OID coercion.
#[derive(Debug, Clone, Copy)]
struct PgUntypedNull;

impl sqlx::Type<sqlx::Postgres> for PgUntypedNull {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
    }

    fn compatible(_ty: &sqlx::postgres::PgTypeInfo) -> bool {
        true
    }
}

impl sqlx::Encode<'_, sqlx::Postgres> for PgUntypedNull {
    fn encode_by_ref(
        &self,
        _buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        Ok(sqlx::encode::IsNull::Yes)
    }
}

fn bind_postgres_params<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    params: &'q [SqlBindValue],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for param in params {
        query = match param {
            SqlBindValue::Null => query.bind(PgUntypedNull),
            SqlBindValue::Bool(v) => query.bind(*v),
            SqlBindValue::Int(v) => query.bind(*v),
            SqlBindValue::Float(v) => query.bind(*v),
            SqlBindValue::String(v) => query.bind(v.as_str()),
            SqlBindValue::Json(v) => query.bind(sqlx::types::Json(v)),
        };
    }
    query
}

fn json_number_from_f64(value: f64) -> serde_json::Value {
    serde_json::Number::from_f64(value)
        .map_or(serde_json::Value::Null, serde_json::Value::Number)
}

fn encode_base64_value(bytes: &[u8]) -> serde_json::Value {
    serde_json::Value::String(format!("base64:{}", BASE64_STANDARD.encode(bytes)))
}

fn sqlite_row_to_map(row: &SqliteRow) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::with_capacity(row.columns().len());
    for (idx, col) in row.columns().iter().enumerate() {
        let value = sqlite_cell_to_json(row, idx, col.type_info().name());
        map.insert(col.name().to_owned(), value);
    }
    map
}

fn sqlite_cell_to_json(row: &SqliteRow, idx: usize, declared_type: &str) -> serde_json::Value {
    let Ok(raw) = row.try_get_raw(idx) else {
        return serde_json::Value::Null;
    };
    if raw.is_null() {
        return serde_json::Value::Null;
    }

    let raw_type = raw.type_info().name().to_ascii_uppercase();
    let declared_upper = declared_type.to_ascii_uppercase();

    match raw_type.as_str() {
        "NULL" => serde_json::Value::Null,
        "BOOLEAN" => row
            .try_get::<bool, _>(idx)
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null),
        "INTEGER" => {
            if let Ok(n) = row.try_get::<i64, _>(idx) {
                if matches!(declared_upper.as_str(), "BOOLEAN" | "BOOL") && (n == 0 || n == 1) {
                    serde_json::Value::Bool(n != 0)
                } else {
                    serde_json::Value::from(n)
                }
            } else {
                serde_json::Value::Null
            }
        }
        "REAL" => row
            .try_get::<f64, _>(idx)
            .map(json_number_from_f64)
            .unwrap_or(serde_json::Value::Null),
        "TEXT" => row
            .try_get::<String, _>(idx)
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
        "BLOB" => row
            .try_get::<Vec<u8>, _>(idx)
            .map(|b| encode_base64_value(&b))
            .unwrap_or(serde_json::Value::Null),
        _ => {
            if let Ok(s) = row.try_get::<String, _>(idx) {
                serde_json::Value::String(s)
            } else if let Ok(i) = row.try_get::<i64, _>(idx) {
                serde_json::Value::from(i)
            } else if let Ok(f) = row.try_get::<f64, _>(idx) {
                json_number_from_f64(f)
            } else if let Ok(b) = row.try_get::<Vec<u8>, _>(idx) {
                encode_base64_value(&b)
            } else {
                serde_json::Value::Null
            }
        }
    }
}

fn mysql_row_to_map(row: &MySqlRow) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::with_capacity(row.columns().len());
    for (idx, col) in row.columns().iter().enumerate() {
        let value = mysql_cell_to_json(row, idx);
        map.insert(col.name().to_owned(), value);
    }
    map
}

fn mysql_cell_to_json(row: &MySqlRow, idx: usize) -> serde_json::Value {
    let Ok(raw) = row.try_get_raw(idx) else {
        return serde_json::Value::Null;
    };
    if raw.is_null() {
        return serde_json::Value::Null;
    }

    let type_name = raw.type_info().name().to_ascii_uppercase();
    match type_name.as_str() {
        "NULL" => serde_json::Value::Null,
        "BOOLEAN" | "BOOL" => row
            .try_get::<bool, _>(idx)
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null),
        "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => row
            .try_get::<i64, _>(idx)
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
        "TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED" | "INT UNSIGNED"
        | "BIGINT UNSIGNED" | "YEAR" => row
            .try_get::<u64, _>(idx)
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
        "FLOAT" | "DOUBLE" => row
            .try_get::<f64, _>(idx)
            .map(json_number_from_f64)
            .unwrap_or(serde_json::Value::Null),
        "JSON" => row
            .try_get::<serde_json::Value, _>(idx)
            .or_else(|_| {
                row.try_get::<String, _>(idx)
                    .map(serde_json::Value::String)
            })
            .unwrap_or(serde_json::Value::Null),
        "DATE" => row
            .try_get::<chrono::NaiveDate, _>(idx)
            .map(|d| serde_json::Value::String(d.to_string()))
            .unwrap_or(serde_json::Value::Null),
        "TIME" => row
            .try_get::<chrono::NaiveTime, _>(idx)
            .map(|t| serde_json::Value::String(t.to_string()))
            .unwrap_or(serde_json::Value::Null),
        "DATETIME" => row
            .try_get::<chrono::NaiveDateTime, _>(idx)
            .map(|dt| serde_json::Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
            .unwrap_or(serde_json::Value::Null),
        "TIMESTAMP" => row
            .try_get::<chrono::DateTime<chrono::Utc>, _>(idx)
            .map(|dt| serde_json::Value::String(dt.to_rfc3339()))
            .unwrap_or(serde_json::Value::Null),
        "CHAR" | "VARCHAR" | "TINYTEXT" | "TEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => {
            row.try_get::<String, _>(idx)
                .map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null)
        }
        "BINARY" | "VARBINARY" | "TINYBLOB" | "BLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BIT"
        | "GEOMETRY" => row
            .try_get::<Vec<u8>, _>(idx)
            .map(|b| encode_base64_value(&b))
            .unwrap_or(serde_json::Value::Null),
        "DECIMAL" => {
            if let Ok(s) = row.try_get_unchecked::<String, _>(idx) {
                serde_json::Value::String(s)
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(idx) {
                match String::from_utf8(bytes) {
                    Ok(s) => serde_json::Value::String(s),
                    Err(err) => encode_base64_value(err.as_bytes()),
                }
            } else {
                serde_json::Value::Null
            }
        }
        _ => {
            if let Ok(s) = row.try_get::<String, _>(idx) {
                serde_json::Value::String(s)
            } else if let Ok(i) = row.try_get::<i64, _>(idx) {
                serde_json::Value::from(i)
            } else if let Ok(u) = row.try_get::<u64, _>(idx) {
                serde_json::Value::from(u)
            } else if let Ok(f) = row.try_get::<f64, _>(idx) {
                json_number_from_f64(f)
            } else if let Ok(b) = row.try_get::<Vec<u8>, _>(idx) {
                encode_base64_value(&b)
            } else if let Ok(s) = row.try_get_unchecked::<String, _>(idx) {
                serde_json::Value::String(s)
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(idx) {
                match String::from_utf8(bytes) {
                    Ok(s) => serde_json::Value::String(s),
                    Err(err) => encode_base64_value(err.as_bytes()),
                }
            } else {
                serde_json::Value::Null
            }
        }
    }
}

fn postgres_row_to_map(row: &PgRow) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::with_capacity(row.columns().len());
    for (idx, col) in row.columns().iter().enumerate() {
        let value = postgres_cell_to_json(row, idx);
        map.insert(col.name().to_owned(), value);
    }
    map
}

fn postgres_cell_to_json(row: &PgRow, idx: usize) -> serde_json::Value {
    let Ok(raw) = row.try_get_raw(idx) else {
        return serde_json::Value::Null;
    };
    if raw.is_null() {
        return serde_json::Value::Null;
    }

    let type_name = raw.type_info().name().to_ascii_uppercase();
    match type_name.as_str() {
        "BOOL" => row
            .try_get::<bool, _>(idx)
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null),
        "INT2" => row
            .try_get::<i16, _>(idx)
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
        "INT4" => row
            .try_get::<i32, _>(idx)
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
        "INT8" => row
            .try_get::<i64, _>(idx)
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
        "OID" => row
            .try_get::<sqlx::postgres::types::Oid, _>(idx)
            .map(|oid| serde_json::Value::from(oid.0))
            .unwrap_or(serde_json::Value::Null),
        "FLOAT4" => row
            .try_get::<f32, _>(idx)
            .map(|f| json_number_from_f64(f64::from(f)))
            .unwrap_or(serde_json::Value::Null),
        "FLOAT8" => row
            .try_get::<f64, _>(idx)
            .map(json_number_from_f64)
            .unwrap_or(serde_json::Value::Null),
        "JSON" | "JSONB" => row
            .try_get::<serde_json::Value, _>(idx)
            .or_else(|_| {
                row.try_get::<String, _>(idx)
                    .map(serde_json::Value::String)
            })
            .unwrap_or(serde_json::Value::Null),
        "TEXT" | "VARCHAR" | "CHAR" | "BPCHAR" | "NAME" | "CITEXT" | "UNKNOWN" => row
            .try_get::<String, _>(idx)
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
        "DATE" => row
            .try_get::<chrono::NaiveDate, _>(idx)
            .map(|d| serde_json::Value::String(d.to_string()))
            .unwrap_or(serde_json::Value::Null),
        "TIME" => row
            .try_get::<chrono::NaiveTime, _>(idx)
            .map(|t| serde_json::Value::String(t.to_string()))
            .unwrap_or(serde_json::Value::Null),
        "TIMESTAMP" => row
            .try_get::<chrono::NaiveDateTime, _>(idx)
            .map(|dt| serde_json::Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
            .unwrap_or(serde_json::Value::Null),
        "TIMESTAMPTZ" => row
            .try_get::<chrono::DateTime<chrono::Utc>, _>(idx)
            .map(|dt| serde_json::Value::String(dt.to_rfc3339()))
            .unwrap_or(serde_json::Value::Null),
        "BYTEA" => row
            .try_get::<Vec<u8>, _>(idx)
            .map(|b| encode_base64_value(&b))
            .unwrap_or(serde_json::Value::Null),
        "NUMERIC" | "DECIMAL" => {
            if raw.format() == PgValueFormat::Text {
                raw.as_str()
                    .map(|s| serde_json::Value::String(s.to_owned()))
                    .unwrap_or(serde_json::Value::Null)
            } else if let Ok(bytes) = raw.as_bytes() {
                decode_pg_binary_numeric(bytes)
                    .map(serde_json::Value::String)
                    .unwrap_or_else(|| encode_base64_value(bytes))
            } else {
                serde_json::Value::Null
            }
        }
        "UUID" => {
            if let Ok(s) = raw.as_str() {
                serde_json::Value::String(s.to_owned())
            } else if let Ok(bytes) = raw.as_bytes() {
                format_uuid_bytes(bytes)
                    .map(serde_json::Value::String)
                    .unwrap_or_else(|| encode_base64_value(bytes))
            } else {
                serde_json::Value::Null
            }
        }
        _ => {
            if let Ok(s) = row.try_get::<String, _>(idx) {
                serde_json::Value::String(s)
            } else if raw.format() == PgValueFormat::Text {
                raw.as_str()
                    .map(|s| serde_json::Value::String(s.to_owned()))
                    .unwrap_or(serde_json::Value::Null)
            } else if let Ok(bytes) = raw.as_bytes() {
                encode_base64_value(bytes)
            } else {
                serde_json::Value::Null
            }
        }
    }
}

fn format_uuid_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Decodes PostgreSQL's `numeric_send` binary wire format into an exact decimal string.
///
/// Wire layout: big-endian `(ndigits: u16, weight: i16, sign: u16, dscale: u16)` followed by
/// `ndigits` big-endian base-10000 `u16` digits (`0..=9999`).
pub(crate) fn decode_pg_binary_numeric(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let ndigits = u16::from_be_bytes([bytes[0], bytes[1]]);
    let weight = i16::from_be_bytes([bytes[2], bytes[3]]);
    let sign = u16::from_be_bytes([bytes[4], bytes[5]]);
    let dscale = u16::from_be_bytes([bytes[6], bytes[7]]);

    let expected_len = 8usize.checked_add(usize::from(ndigits).checked_mul(2)?)?;
    if bytes.len() != expected_len {
        return None;
    }

    const NUMERIC_POS: u16 = 0x0000;
    const NUMERIC_NEG: u16 = 0x4000;
    const NUMERIC_NAN: u16 = 0xC000;
    const NUMERIC_PINF: u16 = 0xD000;
    const NUMERIC_NINF: u16 = 0xF000;
    const NUMERIC_DSCALE_MAX: u16 = 0x3FFF;

    match sign {
        NUMERIC_NAN => return (ndigits == 0).then(|| "NaN".to_owned()),
        NUMERIC_PINF => return (ndigits == 0).then(|| "Infinity".to_owned()),
        NUMERIC_NINF => return (ndigits == 0).then(|| "-Infinity".to_owned()),
        NUMERIC_POS | NUMERIC_NEG => {}
        _ => return None,
    }

    if dscale > NUMERIC_DSCALE_MAX {
        return None;
    }

    let mut digits = Vec::with_capacity(usize::from(ndigits));
    let (digit_chunks, remainder) = bytes[8..].as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for &chunk in digit_chunks {
        let d = u16::from_be_bytes(chunk);
        if d >= 10_000 {
            return None;
        }
        digits.push(d);
    }

    let dscale_usize = usize::from(dscale);
    if digits.is_empty() || digits.iter().all(|&d| d == 0) {
        if dscale_usize == 0 {
            return Some("0".to_owned());
        }
        let mut out = String::with_capacity(2 + dscale_usize);
        out.push_str("0.");
        for _ in 0..dscale_usize {
            out.push('0');
        }
        return Some(out);
    }

    let is_neg = sign == NUMERIC_NEG;
    let weight_i32 = i32::from(weight);
    let ndigits_i32 = digits.len() as i32;
    let mut out = String::new();
    if is_neg {
        out.push('-');
    }

    if weight_i32 < 0 {
        out.push('0');
    } else {
        let mut wrote_int = false;
        for group_idx in 0..=weight_i32 {
            let d = if group_idx < ndigits_i32 {
                digits[group_idx as usize]
            } else {
                0
            };
            if !wrote_int {
                if d != 0 {
                    let _ = write!(out, "{d}");
                    wrote_int = true;
                }
            } else {
                let _ = write!(out, "{d:04}");
            }
        }
        if !wrote_int {
            out.push('0');
        }
    }

    if dscale_usize > 0 {
        out.push('.');
        let mut remaining = dscale_usize;
        let mut frac_group: i32 = 1;
        while remaining > 0 {
            let digit_idx = weight_i32 + frac_group;
            let d = if digit_idx >= 0 && digit_idx < ndigits_i32 {
                digits[digit_idx as usize]
            } else {
                0
            };
            let group_chars = [
                (b'0' + (d / 1000) as u8) as char,
                (b'0' + ((d / 100) % 10) as u8) as char,
                (b'0' + ((d / 10) % 10) as u8) as char,
                (b'0' + (d % 10) as u8) as char,
            ];
            let take = remaining.min(4);
            for ch in group_chars.iter().take(take) {
                out.push(*ch);
            }
            remaining -= take;
            frac_group += 1;
        }
    }

    Some(out)
}

/// Execution mode deciding whether a SQL statement should be streamed for result rows
/// (`fetch`) or executed for mutation counts only (`execute`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResultRowMode {
    /// Query-like statement returning result rows with `affected_rows = 0`
    /// (e.g., locking `SELECT`, `EXPLAIN`, `SHOW`, query `PRAGMA`, writable CTE + `SELECT`).
    RowsOnly,
    /// DML statement (`INSERT`/`UPDATE`/`DELETE`/`MERGE`/`REPLACE`) with top-level `RETURNING`
    /// returning result rows and setting `affected_rows = rows.len()`.
    ReturningDml,
    /// Non-row-returning statement executed via `execute()` to capture `affected_rows` and
    /// `last_insert_id`.
    ExecuteOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RowModeToken {
    Word(String),
    QuotedIdent,
    StringLiteral,
    LParen,
    RParen,
    Comma,
    Dot,
    Equals,
    Semicolon,
    Other,
}

/// Classifies whether a SQL statement produces result rows (`RowsOnly` / `ReturningDml`)
/// or only mutation counts (`ExecuteOnly`), using lexical rules synchronized with `bank_guard`.
pub(crate) fn classify_sql_result_row_mode(sql: &str, dialect: SqlDialect) -> ResultRowMode {
    let tokens = tokenize_row_mode_sql(sql, dialect);
    let stmt = match tokens.iter().position(|tok| *tok == RowModeToken::Semicolon) {
        Some(pos) => &tokens[..pos],
        None => &tokens[..],
    };
    let Some(first) = stmt.first() else {
        return ResultRowMode::ExecuteOnly;
    };

    if matches!(first, RowModeToken::Word(w) if w == "WITH") {
        let Some(main_stmt) = skip_with_ctes(stmt) else {
            return ResultRowMode::ExecuteOnly;
        };
        return classify_non_cte_statement(main_stmt, dialect);
    }

    classify_non_cte_statement(stmt, dialect)
}

fn classify_non_cte_statement(tokens: &[RowModeToken], dialect: SqlDialect) -> ResultRowMode {
    match tokens.first() {
        Some(RowModeToken::Word(w)) => match w.as_str() {
            "SELECT" => {
                if has_top_level_into(tokens, 0) {
                    ResultRowMode::ExecuteOnly
                } else {
                    ResultRowMode::RowsOnly
                }
            }
            "VALUES" | "TABLE" | "EXPLAIN" | "SHOW" => ResultRowMode::RowsOnly,
            "PRAGMA" if dialect == SqlDialect::Sqlite => {
                if tokens.contains(&RowModeToken::Equals) {
                    ResultRowMode::ExecuteOnly
                } else {
                    ResultRowMode::RowsOnly
                }
            }
            "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "REPLACE" => {
                if has_top_level_returning(tokens) {
                    ResultRowMode::ReturningDml
                } else {
                    ResultRowMode::ExecuteOnly
                }
            }
            _ => ResultRowMode::ExecuteOnly,
        },
        Some(RowModeToken::LParen) => {
            let lead_parens = tokens
                .iter()
                .take_while(|tok| **tok == RowModeToken::LParen)
                .count();
            match tokens.get(lead_parens) {
                Some(RowModeToken::Word(w)) if w == "SELECT" => {
                    if has_top_level_into(&tokens[lead_parens..], 0) {
                        ResultRowMode::ExecuteOnly
                    } else {
                        ResultRowMode::RowsOnly
                    }
                }
                Some(RowModeToken::Word(w)) if matches!(w.as_str(), "VALUES" | "TABLE") => {
                    ResultRowMode::RowsOnly
                }
                _ => ResultRowMode::ExecuteOnly,
            }
        }
        _ => ResultRowMode::ExecuteOnly,
    }
}

fn skip_with_ctes(tokens: &[RowModeToken]) -> Option<&[RowModeToken]> {
    let mut i = 1usize;
    if matches!(tokens.get(i), Some(RowModeToken::Word(w)) if w == "RECURSIVE") {
        i += 1;
    }

    loop {
        // CTE name: unquoted or quoted identifier
        match tokens.get(i) {
            Some(RowModeToken::Word(_) | RowModeToken::QuotedIdent) => i += 1,
            _ => return None,
        }

        // Optional column list `(col1, col2, ...)`
        if tokens.get(i) == Some(&RowModeToken::LParen) {
            i = skip_balanced_parens(tokens, i)?;
        }

        // `AS`
        if !matches!(tokens.get(i), Some(RowModeToken::Word(w)) if w == "AS") {
            return None;
        }
        i += 1;

        // Optional `[NOT] MATERIALIZED`
        if matches!(tokens.get(i), Some(RowModeToken::Word(w)) if w == "NOT")
            && matches!(tokens.get(i + 1), Some(RowModeToken::Word(w)) if w == "MATERIALIZED")
        {
            i += 2;
        } else if matches!(tokens.get(i), Some(RowModeToken::Word(w)) if w == "MATERIALIZED") {
            i += 1;
        }

        // Required CTE subquery `( ... )`
        if tokens.get(i) != Some(&RowModeToken::LParen) {
            return None;
        }
        i = skip_balanced_parens(tokens, i)?;

        // Optional PostgreSQL `SEARCH ...` / `CYCLE ...` clauses after a CTE body
        while matches!(tokens.get(i), Some(RowModeToken::Word(w)) if matches!(w.as_str(), "SEARCH" | "CYCLE"))
        {
            i += 1;
            while let Some(tok) = tokens.get(i) {
                match tok {
                    RowModeToken::Comma => break,
                    RowModeToken::LParen => {
                        i = skip_balanced_parens(tokens, i)?;
                    }
                    RowModeToken::Word(w)
                        if matches!(
                            w.as_str(),
                            "SELECT"
                                | "VALUES"
                                | "TABLE"
                                | "INSERT"
                                | "UPDATE"
                                | "DELETE"
                                | "MERGE"
                                | "REPLACE"
                                | "SEARCH"
                                | "CYCLE"
                        ) =>
                    {
                        break;
                    }
                    _ => i += 1,
                }
            }
        }

        if tokens.get(i) == Some(&RowModeToken::Comma) {
            i += 1;
            continue;
        }
        return Some(&tokens[i..]);
    }
}

fn skip_balanced_parens(tokens: &[RowModeToken], open_idx: usize) -> Option<usize> {
    if tokens.get(open_idx) != Some(&RowModeToken::LParen) {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while let Some(tok) = tokens.get(i) {
        match tok {
            RowModeToken::LParen => depth += 1,
            RowModeToken::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn has_top_level_into(tokens: &[RowModeToken], target_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut prev_was_dot = false;
    for tok in tokens {
        match tok {
            RowModeToken::LParen => {
                depth += 1;
                prev_was_dot = false;
            }
            RowModeToken::RParen => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                prev_was_dot = false;
            }
            RowModeToken::Dot => {
                prev_was_dot = true;
            }
            RowModeToken::Word(w) => {
                if depth == target_depth && w == "INTO" && !prev_was_dot {
                    return true;
                }
                prev_was_dot = false;
            }
            _ => {
                prev_was_dot = false;
            }
        }
    }
    false
}

fn has_top_level_returning(tokens: &[RowModeToken]) -> bool {
    let mut depth = 0usize;
    let mut prev_was_dot = false;
    let mut prev_word: Option<&str> = None;

    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            RowModeToken::LParen => {
                depth += 1;
                prev_was_dot = false;
                prev_word = None;
            }
            RowModeToken::RParen => {
                depth = depth.saturating_sub(1);
                prev_was_dot = false;
                prev_word = None;
            }
            RowModeToken::Dot => {
                prev_was_dot = true;
                prev_word = None;
            }
            RowModeToken::Word(word) => {
                if depth == 0
                    && word == "RETURNING"
                    && !prev_was_dot
                    && !prev_word.is_some_and(|w| {
                        matches!(
                            w,
                            "SET"
                                | "WHERE"
                                | "AND"
                                | "OR"
                                | "ON"
                                | "AS"
                                | "BY"
                                | "FROM"
                                | "INTO"
                                | "TABLE"
                                | "COLUMN"
                                | "UPDATE"
                        )
                    })
                    && tokens.get(idx + 1) != Some(&RowModeToken::Equals)
                {
                    return true;
                }
                prev_was_dot = false;
                prev_word = Some(word.as_str());
            }
            _ => {
                prev_was_dot = false;
                prev_word = None;
            }
        }
    }

    false
}

fn tokenize_row_mode_sql(sql: &str, dialect: SqlDialect) -> Vec<RowModeToken> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut idx = 0usize;
    let mut tokens = Vec::new();

    while idx < len {
        let byte = bytes[idx];

        if byte.is_ascii_whitespace() {
            idx += 1;
            continue;
        }

        // Single-line `--` comment
        if byte == b'-' && idx + 1 < len && bytes[idx + 1] == b'-' {
            let starts_comment = match dialect {
                SqlDialect::Mysql => {
                    idx + 2 == len
                        || bytes[idx + 2].is_ascii_whitespace()
                        || bytes[idx + 2].is_ascii_control()
                }
                SqlDialect::Postgres | SqlDialect::Sqlite => true,
            };
            if starts_comment {
                idx += 2;
                while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                    idx += 1;
                }
                continue;
            }
        }

        // MySQL `#` comment
        if dialect == SqlDialect::Mysql && byte == b'#' {
            idx += 1;
            while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                idx += 1;
            }
            continue;
        }

        // Block comment `/* ... */`
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            let nested = dialect == SqlDialect::Postgres;
            idx += 2;
            let mut depth = 1usize;
            while idx < len && depth > 0 {
                if nested && bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && idx + 1 < len && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            continue;
        }

        // PostgreSQL escape string `E'...'` (guarded against identifier suffix like `col$e'...'`)
        if dialect == SqlDialect::Postgres
            && matches!(byte, b'E' | b'e')
            && idx + 1 < len
            && bytes[idx + 1] == b'\''
            && !is_preceded_by_ident(sql, idx, dialect)
        {
            idx += 2;
            skip_quoted(sql, &mut idx, b'\'', true);
            tokens.push(RowModeToken::StringLiteral);
            continue;
        }

        // Single-quoted literal `'...'`
        if byte == b'\'' {
            idx += 1;
            skip_quoted(sql, &mut idx, b'\'', dialect == SqlDialect::Mysql);
            tokens.push(RowModeToken::StringLiteral);
            continue;
        }

        // Double-quoted identifier / string `"..."`
        if byte == b'"' {
            idx += 1;
            skip_quoted(sql, &mut idx, b'"', dialect == SqlDialect::Mysql);
            tokens.push(RowModeToken::QuotedIdent);
            continue;
        }

        // Backtick identifier (MySQL / SQLite)
        if matches!(dialect, SqlDialect::Mysql | SqlDialect::Sqlite) && byte == b'`' {
            idx += 1;
            skip_quoted(sql, &mut idx, b'`', false);
            tokens.push(RowModeToken::QuotedIdent);
            continue;
        }

        // Bracket identifier (SQLite)
        if dialect == SqlDialect::Sqlite && byte == b'[' {
            idx += 1;
            while idx < len {
                if bytes[idx] == b']' {
                    idx += 1;
                    break;
                }
                idx += 1;
            }
            tokens.push(RowModeToken::QuotedIdent);
            continue;
        }

        // PostgreSQL dollar-quoted string `$tag$...$tag$` (guarded against embedded `$` in idents)
        if dialect == SqlDialect::Postgres && byte == b'$' {
            if !is_preceded_by_ident(sql, idx, dialect) {
                if let Some(delim) = parse_dollar_quote_delimiter(&sql[idx..]) {
                    let body_start = idx + delim.len();
                    if let Some(rel_end) = sql[body_start..].find(delim) {
                        idx = body_start + rel_end + delim.len();
                    } else {
                        idx = len;
                    }
                    tokens.push(RowModeToken::StringLiteral);
                    continue;
                }
            }
            idx += 1;
            tokens.push(RowModeToken::Other);
            continue;
        }

        // Numeric literal: `123`, `1.5`, `.5`, `1.e-3`
        if byte.is_ascii_digit()
            || (byte == b'.' && idx + 1 < len && bytes[idx + 1].is_ascii_digit())
        {
            while idx < len && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx < len && bytes[idx] == b'.' {
                idx += 1;
                while idx < len && bytes[idx].is_ascii_digit() {
                    idx += 1;
                }
            }
            if idx < len && matches!(bytes[idx], b'e' | b'E') {
                let mut exp_idx = idx + 1;
                if exp_idx < len && matches!(bytes[exp_idx], b'+' | b'-') {
                    exp_idx += 1;
                }
                let digit_start = exp_idx;
                while exp_idx < len && bytes[exp_idx].is_ascii_digit() {
                    exp_idx += 1;
                }
                if exp_idx > digit_start {
                    idx = exp_idx;
                }
            }
            tokens.push(RowModeToken::Other);
            continue;
        }

        match byte {
            b'(' => {
                idx += 1;
                tokens.push(RowModeToken::LParen);
                continue;
            }
            b')' => {
                idx += 1;
                tokens.push(RowModeToken::RParen);
                continue;
            }
            b',' => {
                idx += 1;
                tokens.push(RowModeToken::Comma);
                continue;
            }
            b'.' => {
                idx += 1;
                tokens.push(RowModeToken::Dot);
                continue;
            }
            b'=' => {
                idx += 1;
                tokens.push(RowModeToken::Equals);
                continue;
            }
            b';' => {
                idx += 1;
                tokens.push(RowModeToken::Semicolon);
                continue;
            }
            _ => {}
        }

        let Some(ch) = sql[idx..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            idx += ch.len_utf8();
            continue;
        }
        if ch.is_alphabetic() || ch == '_' {
            let start = idx;
            idx += ch.len_utf8();
            while let Some(next_ch) = sql[idx..].chars().next() {
                if next_ch.is_alphanumeric() || next_ch == '_' || next_ch == '$' {
                    idx += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(RowModeToken::Word(sql[start..idx].to_ascii_uppercase()));
            continue;
        }

        idx += ch.len_utf8();
        tokens.push(RowModeToken::Other);
    }

    tokens
}

fn skip_quoted(sql: &str, idx: &mut usize, quote: u8, allow_backslash: bool) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    while *idx < len {
        let byte = bytes[*idx];
        if allow_backslash && byte == b'\\' {
            *idx += 1;
            if *idx < len {
                if let Some(ch) = sql[*idx..].chars().next() {
                    *idx += ch.len_utf8();
                }
            }
        } else if byte == quote {
            if *idx + 1 < len && bytes[*idx + 1] == quote {
                *idx += 2;
            } else {
                *idx += 1;
                return;
            }
        } else {
            *idx += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use simmock_protocol::{DataSourceSpec, DataSourceType, EnvironmentScope};
    use simmock_template::{
        DesktopLocalPolicy, OutboundBlockedError, OutboundCaller, OutboundContext, OutboundPolicy,
        ServerStrictPolicy, TemplateEngine,
    };

    use super::*;
    use crate::bank_guard::{validate_sql_access_for_dialect, SqlDialect, SqlStatementKind};
    use crate::sql_compiler::compile_parameterized_sql;

    fn make_ds(
        db_type: DataSourceType,
        host: &str,
        port: Option<u16>,
        db_name: &str,
    ) -> DataSourceSpec {
        DataSourceSpec {
            key: "ds_test".to_owned(),
            name: "Test Datasource".to_owned(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type,
            host: host.to_owned(),
            port,
            database_name: db_name.to_owned(),
            username: "tester".to_owned(),
            secret_ref: None,
            is_enabled: true,
        }
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "simmock_sql_connector_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn clamps_pool_connections_and_max_rows() {
        assert_eq!(clamp_pool_max_connections(0), DEFAULT_BANK_POOL_CONNECTIONS);
        assert_eq!(clamp_pool_max_connections(1), 1);
        assert_eq!(clamp_pool_max_connections(16), 16);
        assert_eq!(clamp_pool_max_connections(32), MAX_BANK_POOL_CONNECTIONS);
        assert_eq!(clamp_pool_max_connections(64), MAX_BANK_POOL_CONNECTIONS);

        assert_eq!(clamp_sql_max_rows(None), DEFAULT_SQL_MAX_ROWS);
        assert_eq!(clamp_sql_max_rows(Some(0)), DEFAULT_SQL_MAX_ROWS);
        assert_eq!(clamp_sql_max_rows(Some(25)), 25);
        assert_eq!(clamp_sql_max_rows(Some(10_000)), HARD_MAX_SQL_ROWS);
        assert_eq!(clamp_sql_max_rows(Some(99_999)), HARD_MAX_SQL_ROWS);
    }

    #[test]
    fn datasource_dialect_maps_sql_and_rejects_redis() {
        assert_eq!(
            datasource_dialect(DataSourceType::Mysql).expect("mysql"),
            SqlDialect::Mysql
        );
        assert_eq!(
            datasource_dialect(DataSourceType::Postgres).expect("postgres"),
            SqlDialect::Postgres
        );
        assert_eq!(
            datasource_dialect(DataSourceType::Sqlite).expect("sqlite"),
            SqlDialect::Sqlite
        );
        let err = datasource_dialect(DataSourceType::Redis).expect_err("redis rejected");
        assert_eq!(err.code, "runner.datasource_type_mismatch");
        assert!(err.en.is_ascii());
    }

    #[test]
    fn build_policy_url_handles_defaults_ipv6_and_rejects_invalid_hosts() {
        let mysql_ds = make_ds(DataSourceType::Mysql, "::1", None, "app");
        let url = build_policy_url_for_datasource(&mysql_ds).expect("ipv6 mysql url");
        assert_eq!(url.as_str(), "http://[::1]:3306/");

        let pg_ds = make_ds(DataSourceType::Postgres, "db.example.com", None, "app");
        let url = build_policy_url_for_datasource(&pg_ds).expect("pg default port");
        assert_eq!(url.as_str(), "http://db.example.com:5432/");

        let redis_ds = make_ds(DataSourceType::Redis, "cache.example.com", None, "0");
        let url = build_policy_url_for_datasource(&redis_ds).expect("redis default port");
        assert_eq!(url.as_str(), "http://cache.example.com:6379/");

        let custom_port = make_ds(DataSourceType::Postgres, "10.0.0.5", Some(15432), "app");
        let url = build_policy_url_for_datasource(&custom_port).expect("custom port");
        assert_eq!(url.as_str(), "http://10.0.0.5:15432/");

        // Reject SQLite
        let sqlite_ds = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        let err = build_policy_url_for_datasource(&sqlite_ds).expect_err("sqlite rejected");
        assert_eq!(err.code, "runner.invalid_datasource");

        // Reject <server-managed>
        let mut managed = make_ds(DataSourceType::Mysql, "<server-managed>", None, "app");
        managed.managed_by_server = true;
        let err = build_policy_url_for_datasource(&managed).expect_err("server-managed rejected");
        assert_eq!(err.code, "runner.datasource_server_managed");

        // Reject port 0
        let zero_port = make_ds(DataSourceType::Mysql, "db.example.com", Some(0), "app");
        let err = build_policy_url_for_datasource(&zero_port).expect_err("port 0 rejected");
        assert_eq!(err.code, "runner.invalid_datasource");

        // Reject malformed hosts
        for bad_host in [
            "",
            "   ",
            "user@evil.com",
            "evil.com/path",
            "evil.com?x=1",
            "evil.com#frag",
            "evil.com\\sub",
            "evil host.com",
            "evil\x07.com",
            "evil.com:9999",
        ] {
            let ds = make_ds(DataSourceType::Mysql, bad_host, Some(3306), "app");
            let err = build_policy_url_for_datasource(&ds)
                .expect_err(&format!("bad host `{bad_host}` must fail"));
            assert_eq!(err.code, "runner.invalid_datasource");
            assert!(err.en.is_ascii());
        }
    }

    #[test]
    fn resolve_sqlite_path_enforces_root_containment_and_blocks_symlinks() {
        let root = unique_temp_dir("root");
        let outside = unique_temp_dir("outside");
        let outside_file = outside.join("secret.db");
        std::fs::write(&outside_file, b"").expect("create outside file");

        // :memory: always allowed
        let mem_ds = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        assert_eq!(
            resolve_sqlite_path(&mem_ds, Some(&root)).expect("memory allowed"),
            SqliteTargetPath::Memory
        );

        // Falls back to host when database_name is empty
        let host_fallback_ds = make_ds(DataSourceType::Sqlite, ":memory:", None, "");
        assert_eq!(
            resolve_sqlite_path(&host_fallback_ds, Some(&root)).expect("host fallback memory"),
            SqliteTargetPath::Memory
        );

        // Valid relative path inside root
        let ok_ds = make_ds(DataSourceType::Sqlite, "", None, "nested/app.db");
        std::fs::create_dir_all(root.join("nested")).expect("create nested");
        let resolved = resolve_sqlite_path(&ok_ds, Some(&root)).expect("valid nested path");
        match resolved {
            SqliteTargetPath::File(p) => {
                assert!(p.starts_with(std::fs::canonicalize(&root).expect("canon root")));
                assert!(p.ends_with("nested/app.db"));
            }
            SqliteTargetPath::Memory => panic!("expected file target"),
        }

        // Reject traversal, absolute path, file: URI smuggling, NUL byte, empty, curdir
        for bad in [
            "../outside.db",
            "nested/../../outside.db",
            "/etc/passwd",
            "file:test.db?mode=rwc",
            "FILE:test.db",
            "bad\0.db",
            "",
            ".",
        ] {
            let ds = make_ds(DataSourceType::Sqlite, "", None, bad);
            let err = resolve_sqlite_path(&ds, Some(&root))
                .expect_err(&format!("bad sqlite path `{bad}` must fail"));
            assert_eq!(err.code, "runner.invalid_datasource");
            assert!(err.en.is_ascii());
        }

        // Symlink pointing outside root (existing target, dangling target, and parent dir symlink)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let escape_file_link = root.join("escape_file.db");
            symlink(&outside_file, &escape_file_link).expect("create file symlink");
            let ds = make_ds(DataSourceType::Sqlite, "", None, "escape_file.db");
            let err = resolve_sqlite_path(&ds, Some(&root)).expect_err("symlink escape rejected");
            assert_eq!(err.code, "runner.invalid_datasource");

            let dangling_link = root.join("dangling_escape.db");
            symlink(outside.join("new_outside.db"), &dangling_link).expect("create dangling link");
            let ds = make_ds(DataSourceType::Sqlite, "", None, "dangling_escape.db");
            let err =
                resolve_sqlite_path(&ds, Some(&root)).expect_err("dangling symlink rejected");
            assert_eq!(err.code, "runner.invalid_datasource");

            let escape_dir_link = root.join("dir_escape");
            symlink(&outside, &escape_dir_link).expect("create dir symlink");
            let ds = make_ds(DataSourceType::Sqlite, "", None, "dir_escape/brand_new.db");
            let err = resolve_sqlite_path(&ds, Some(&root))
                .expect_err("symlinked parent dir escape rejected");
            assert_eq!(err.code, "runner.invalid_datasource");
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn result_row_mode_classifier_handles_returning_locking_select_cte_explain_and_pragma() {
        // DML with top-level RETURNING -> ReturningDml
        assert_eq!(
            classify_sql_result_row_mode(
                "INSERT INTO t (a) VALUES (1) RETURNING id",
                SqlDialect::Postgres
            ),
            ResultRowMode::ReturningDml
        );
        assert_eq!(
            classify_sql_result_row_mode(
                "DELETE FROM t WHERE id = ? returning *",
                SqlDialect::Sqlite
            ),
            ResultRowMode::ReturningDml
        );
        assert_eq!(
            classify_sql_result_row_mode(
                "WITH cte AS (SELECT 1 AS id) DELETE FROM t WHERE id IN (SELECT id FROM cte) RETURNING id",
                SqlDialect::Postgres
            ),
            ResultRowMode::ReturningDml
        );
        assert_eq!(
            classify_sql_result_row_mode(
                "UPDATE t SET a = 1 WHERE col = a$b$ RETURNING id -- $b$",
                SqlDialect::Postgres
            ),
            ResultRowMode::ReturningDml
        );

        // Non-returning DML -> ExecuteOnly
        for (sql, dialect) in [
            ("INSERT INTO t (note) VALUES ('RETURNING id')", SqlDialect::Postgres),
            ("INSERT INTO t (note) VALUES ($$RETURNING id$$)", SqlDialect::Postgres),
            ("UPDATE t SET returning = 1 -- RETURNING id", SqlDialect::Sqlite),
            ("UPDATE t SET t.returning = 1 /* RETURNING * */", SqlDialect::Postgres),
            ("INSERT INTO t (returning) VALUES (1)", SqlDialect::Sqlite),
            ("DELETE FROM t WHERE returning IS NULL", SqlDialect::Postgres),
            ("WITH cte AS (SELECT 1) DELETE FROM t", SqlDialect::Postgres),
            ("WITH cte AS (INSERT INTO a VALUES (1) RETURNING id) UPDATE b SET x = 1", SqlDialect::Postgres),
            ("SELECT * INTO backup FROM t", SqlDialect::Postgres),
            ("SELECT a INTO @v FROM t", SqlDialect::Mysql),
            ("WITH cte AS (DELETE FROM t RETURNING id) SELECT * INTO backup FROM cte", SqlDialect::Postgres),
            ("PRAGMA foreign_keys = ON", SqlDialect::Sqlite),
            ("PRAGMA main.journal_mode = WAL", SqlDialect::Sqlite),
        ] {
            assert_eq!(
                classify_sql_result_row_mode(sql, dialect),
                ResultRowMode::ExecuteOnly,
                "expected ExecuteOnly for `{sql}` ({dialect:?})"
            );
        }

        // Row-producing statements under is_write = true -> RowsOnly
        for (sql, dialect) in [
            ("SELECT * FROM t FOR UPDATE", SqlDialect::Postgres),
            ("SELECT * FROM t FOR SHARE", SqlDialect::Postgres),
            ("SELECT * FROM t LOCK IN SHARE MODE", SqlDialect::Mysql),
            ("SELECT t.into FROM t FOR UPDATE", SqlDialect::Postgres),
            ("SELECT * FROM t AS a$b$ FOR UPDATE -- $b$", SqlDialect::Postgres),
            (
                "WITH cte AS (DELETE FROM t RETURNING id) SELECT * FROM cte",
                SqlDialect::Postgres,
            ),
            (
                "WITH RECURSIVE a(x) AS MATERIALIZED (SELECT 1), b AS NOT MATERIALIZED (INSERT INTO t VALUES (1) RETURNING id) SELECT * FROM b",
                SqlDialect::Postgres,
            ),
            ("EXPLAIN ANALYZE DELETE FROM t", SqlDialect::Postgres),
            ("EXPLAIN QUERY PLAN INSERT INTO t (a) VALUES (1)", SqlDialect::Sqlite),
            ("SHOW CREATE TABLE t", SqlDialect::Mysql),
            ("PRAGMA table_info(t)", SqlDialect::Sqlite),
            ("PRAGMA journal_mode", SqlDialect::Sqlite),
        ] {
            assert_eq!(
                classify_sql_result_row_mode(sql, dialect),
                ResultRowMode::RowsOnly,
                "expected RowsOnly for `{sql}` ({dialect:?})"
            );
        }
    }

    #[tokio::test]
    async fn sqlite_write_mode_preserves_rows_for_explain_pragma_and_returning() {
        let policy = DesktopLocalPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 1,
            timeout_ms: 5_000,
            sqlite_root: None,
        };
        let ds = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        let pool = connect_sql_pool(&ds, None, &ctx)
            .await
            .expect("connect sqlite :memory:");

        let create = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)".to_owned(),
            params: Vec::new(),
        };
        execute_sql_query(&pool, &create, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("create items");

        // 1. EXPLAIN QUERY PLAN INSERT ... SELECT & EXPLAIN INSERT under Write must return plan rows
        let explain_insert = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "EXPLAIN QUERY PLAN INSERT INTO items (name) SELECT name FROM items".to_owned(),
            params: Vec::new(),
        };
        let explain_res = execute_sql_query(
            &pool,
            &explain_insert,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("EXPLAIN QUERY PLAN INSERT ... SELECT should return rows");
        assert!(
            explain_res.row_count >= 1,
            "expected plan rows, got {explain_res:?}"
        );
        assert_eq!(explain_res.affected_rows, 0);

        let explain_bytecode = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "EXPLAIN INSERT INTO items (name) VALUES ('widget')".to_owned(),
            params: Vec::new(),
        };
        let bytecode_res = execute_sql_query(
            &pool,
            &explain_bytecode,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("EXPLAIN INSERT should return bytecode plan rows");
        assert!(
            bytecode_res.row_count >= 1,
            "expected bytecode rows, got {bytecode_res:?}"
        );
        assert_eq!(bytecode_res.affected_rows, 0);

        // 2. PRAGMA table_info(items) under Write must return schema rows
        let pragma_info = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "PRAGMA table_info(items)".to_owned(),
            params: Vec::new(),
        };
        let pragma_res = execute_sql_query(
            &pool,
            &pragma_info,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("PRAGMA table_info should return column rows");
        assert_eq!(pragma_res.row_count, 2);
        assert_eq!(pragma_res.affected_rows, 0);
        let col_names: Vec<&str> = pragma_res
            .rows
            .iter()
            .filter_map(|row| row.get("name").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(col_names, vec!["id", "name"]);

        // 3. PRAGMA foreign_keys = ON executes cleanly, then query PRAGMA foreign_keys returns row
        let pragma_set = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "PRAGMA foreign_keys = ON".to_owned(),
            params: Vec::new(),
        };
        let set_res = execute_sql_query(
            &pool,
            &pragma_set,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("PRAGMA foreign_keys = ON should succeed");
        assert_eq!(set_res.row_count, 0);

        let pragma_get = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "PRAGMA foreign_keys".to_owned(),
            params: Vec::new(),
        };
        let get_res = execute_sql_query(
            &pool,
            &pragma_get,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("PRAGMA foreign_keys query should return row");
        assert_eq!(get_res.row_count, 1);
        assert_eq!(get_res.rows[0].get("foreign_keys"), Some(&json!(1)));

        // 4. INSERT ... RETURNING id, name returns inserted row and sets affected_rows = 1
        let insert_returning = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "INSERT INTO items (name) VALUES (?) RETURNING id, name".to_owned(),
            params: vec![SqlBindValue::String("alpha".to_owned())],
        };
        let ret_res = execute_sql_query(
            &pool,
            &insert_returning,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("INSERT ... RETURNING should return row");
        assert_eq!(ret_res.row_count, 1);
        assert_eq!(ret_res.affected_rows, 1);
        assert_eq!(ret_res.rows[0].get("id"), Some(&json!(1)));
        assert_eq!(ret_res.rows[0].get("name"), Some(&json!("alpha")));

        // 5. Read-only execution enforces SQLite PRAGMA query_only=ON without poisoning pooled writes
        let read_only_err = execute_sql_query(
            &pool,
            &CompiledSqlQuery {
                dialect: SqlDialect::Sqlite,
                sql: "INSERT INTO items (name) VALUES ('blocked-by-query-only')".to_owned(),
                params: Vec::new(),
            },
            SqlStatementKind::ReadOnly,
            None,
            5_000,
            None,
        )
        .await
        .expect_err("SQLite PRAGMA query_only=ON must reject writes in ReadOnly mode");
        assert_eq!(read_only_err.code, "runner.db_query_failed");

        execute_sql_query(
            &pool,
            &CompiledSqlQuery {
                dialect: SqlDialect::Sqlite,
                sql: "INSERT INTO items (name) VALUES ('after-readonly')".to_owned(),
                params: Vec::new(),
            },
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("shared pool write must recover PRAGMA query_only=OFF cleanly");

        pool.close().await;
    }

    #[test]
    fn decode_pg_binary_numeric_handles_exact_decimals_specials_and_malformed_bytes() {
        fn encode_pg_numeric(weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + digits.len() * 2);
            out.extend_from_slice(&(digits.len() as u16).to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&sign.to_be_bytes());
            out.extend_from_slice(&dscale.to_be_bytes());
            for &d in digits {
                out.extend_from_slice(&d.to_be_bytes());
            }
            out
        }

        // Zero with and without fractional scale
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x0000, 0, &[])),
            Some("0".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x0000, 2, &[])),
            Some("0.00".to_owned())
        );

        // Positive and negative integers
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x0000, 0, &[42])),
            Some("42".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x4000, 0, &[42])),
            Some("-42".to_owned())
        );

        // Multi-group decimals and negative sub-1 decimals
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(1, 0x0000, 4, &[1, 2345, 6700])),
            Some("12345.6700".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(-1, 0x4000, 3, &[50])),
            Some("-0.005".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(-2, 0x0000, 7, &[50])),
            Some("0.0000005".to_owned())
        );

        // Large high-precision values (including stripped trailing zero integer groups)
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(5, 0x0000, 0, &[1])),
            Some("100000000000000000000".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(
                5,
                0x0000,
                8,
                &[1, 0, 0, 0, 0, 0, 1234, 5678]
            )),
            Some("100000000000000000000.12345678".to_owned())
        );

        // Special IEEE-like PG NUMERIC values
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0xC000, 0, &[])),
            Some("NaN".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0xD000, 0, &[])),
            Some("Infinity".to_owned())
        );
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0xF000, 0, &[])),
            Some("-Infinity".to_owned())
        );

        // Malformed wire payloads -> None
        assert_eq!(decode_pg_binary_numeric(&[]), None);
        assert_eq!(decode_pg_binary_numeric(&[0, 1, 0, 0, 0, 0, 0]), None);
        // Declared ndigits=1 but missing digit payload
        assert_eq!(decode_pg_binary_numeric(&[0, 1, 0, 0, 0, 0, 0, 0]), None);
        // Digit >= 10_000
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x0000, 0, &[10_000])),
            None
        );
        // Unknown sign
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x1234, 0, &[1])),
            None
        );
        // Special sign with non-zero ndigits
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0xC000, 0, &[1])),
            None
        );
        // dscale > 0x3FFF
        assert_eq!(
            decode_pg_binary_numeric(&encode_pg_numeric(0, 0x0000, 0x4000, &[1])),
            None
        );
    }

    #[test]
    fn build_policy_url_rejects_server_managed_database_name() {
        let ds = make_ds(
            DataSourceType::Postgres,
            "db.example.com",
            Some(5432),
            "<server-managed>",
        );
        let err = build_policy_url_for_datasource(&ds)
            .expect_err("<server-managed> database_name must be rejected");
        assert_eq!(err.code, "runner.datasource_server_managed");
        assert!(err.en.is_ascii());
    }

    #[tokio::test]
    async fn sqlite_memory_full_crud_typed_values_injection_immunity_and_ping() {
        let policy = DesktopLocalPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 4,
            timeout_ms: 5_000,
            sqlite_root: None,
        };
        let ds = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        let pool = connect_sql_pool(&ds, None, &ctx)
            .await
            .expect("connect memory sqlite");

        // Debug representation must be safe and non-empty
        let dbg = format!("{pool:?}");
        assert!(dbg.contains("Sqlite"));

        // Ping works
        let latency_ms = ping_sql_pool(&pool, 5_000, None)
            .await
            .expect("ping sqlite");
        assert!(latency_ms >= 0.0);

        let mut engine = TemplateEngine::new();
        let empty_ctx = json!({});

        // 1. CREATE TABLE
        let create_sql = "CREATE TABLE items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            active BOOLEAN NOT NULL,
            score REAL,
            meta TEXT,
            note TEXT,
            raw_blob BLOB
        )";
        let compiled_create =
            compile_parameterized_sql(create_sql, SqlDialect::Sqlite, &mut engine, &empty_ctx, &[])
                .expect("compile create");
        let create_res = execute_sql_query(
            &pool,
            &compiled_create,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("create table");
        assert_eq!(create_res.dialect, SqlDialect::Sqlite);

        // 2. Parameterized INSERT with all SqlBindValue types + BLOB literal
        let insert_ctx = json!({
            "vars": {
                "name": "widget",
                "active": true,
                "score": 9.5,
                "global": {
                    "meta": {"tier": "gold", "tags": [1, 2]}
                },
                "note": null
            }
        });
        let insert_sql = "INSERT INTO items (name, active, score, meta, note, raw_blob) \
                          VALUES (${vars.name}, ${vars.active}, ${vars.score}, ${vars.global.meta}, ${vars.note}, X'DEADBEEF')";
        let compiled_insert = compile_parameterized_sql(
            insert_sql,
            SqlDialect::Sqlite,
            &mut engine,
            &insert_ctx,
            &[],
        )
        .expect("compile insert");
        let insert_res = execute_sql_query(
            &pool,
            &compiled_insert,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("insert row");
        assert_eq!(insert_res.affected_rows, 1);
        assert_eq!(insert_res.last_insert_id, Some(1));

        // 3. Parameterized SELECT verifying typed JSON conversion
        let select_sql =
            "SELECT id, name, active, score, meta, note, raw_blob FROM items WHERE name = ${vars.name}";
        let compiled_select = compile_parameterized_sql(
            select_sql,
            SqlDialect::Sqlite,
            &mut engine,
            &insert_ctx,
            &[],
        )
        .expect("compile select");
        let analysis =
            validate_sql_access_for_dialect(&compiled_select.sql, SqlDialect::Sqlite, false)
                .expect("read-only check");
        let select_res =
            execute_sql_query(&pool, &compiled_select, analysis.kind, None, 5_000, None)
                .await
                .expect("select row");

        assert_eq!(select_res.row_count, 1);
        assert!(!select_res.truncated);
        assert_eq!(
            select_res.columns,
            vec!["id", "name", "active", "score", "meta", "note", "raw_blob"]
        );
        let row = &select_res.rows[0];
        assert_eq!(row.get("id"), Some(&json!(1)));
        assert_eq!(row.get("name"), Some(&json!("widget")));
        assert_eq!(row.get("active"), Some(&json!(true)));
        assert_eq!(row.get("score"), Some(&json!(9.5)));
        assert_eq!(row.get("note"), Some(&serde_json::Value::Null));
        assert_eq!(row.get("raw_blob"), Some(&json!("base64:3q2+7w==")));
        let meta_str = row.get("meta").and_then(|v| v.as_str()).expect("meta string");
        let parsed_meta: serde_json::Value = serde_json::from_str(meta_str).expect("valid json");
        assert_eq!(parsed_meta, json!({"tier": "gold", "tags": [1, 2]}));

        // 4. SQL injection immunity: malicious payload stays bound as parameter
        let sqli_ctx = json!({
            "vars": {
                "name": "widget' OR '1'='1'; DROP TABLE items; --"
            }
        });
        let compiled_sqli = compile_parameterized_sql(
            "SELECT id, name FROM items WHERE name = ${vars.name}",
            SqlDialect::Sqlite,
            &mut engine,
            &sqli_ctx,
            &[],
        )
        .expect("compile sqli");
        let sqli_res = execute_sql_query(
            &pool,
            &compiled_sqli,
            SqlStatementKind::ReadOnly,
            None,
            5_000,
            None,
        )
        .await
        .expect("execute sqli query");
        assert_eq!(sqli_res.row_count, 0);

        // Verify table is completely intact after injection attempt
        let verify_compiled = compile_parameterized_sql(
            "SELECT COUNT(*) AS cnt FROM items",
            SqlDialect::Sqlite,
            &mut engine,
            &empty_ctx,
            &[],
        )
        .expect("compile count");
        let verify_res = execute_sql_query(
            &pool,
            &verify_compiled,
            SqlStatementKind::ReadOnly,
            None,
            5_000,
            None,
        )
        .await
        .expect("count rows");
        assert_eq!(verify_res.rows[0].get("cnt"), Some(&json!(1)));

        // 5. INSERT ... RETURNING returns rows cleanly
        let ret_compiled = compile_parameterized_sql(
            "INSERT INTO items (name, active) VALUES ('returned', 0) RETURNING id, name, active",
            SqlDialect::Sqlite,
            &mut engine,
            &empty_ctx,
            &[],
        )
        .expect("compile returning");
        let ret_res = execute_sql_query(
            &pool,
            &ret_compiled,
            SqlStatementKind::Write,
            None,
            5_000,
            None,
        )
        .await
        .expect("execute returning");
        assert_eq!(ret_res.row_count, 1);
        assert_eq!(ret_res.affected_rows, 1);
        assert_eq!(ret_res.rows[0].get("name"), Some(&json!("returned")));
        assert_eq!(ret_res.rows[0].get("active"), Some(&json!(false)));

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_temp_file_streaming_max_rows_truncation() {
        let root = unique_temp_dir("trunc");
        let policy = DesktopLocalPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 2,
            timeout_ms: 5_000,
            sqlite_root: Some(&root),
        };
        let ds = make_ds(DataSourceType::Sqlite, "", None, "data.sqlite");
        let pool = connect_sql_pool(&ds, None, &ctx)
            .await
            .expect("connect file sqlite");

        let mut engine = TemplateEngine::new();
        let empty = json!({});

        let create = compile_parameterized_sql(
            "CREATE TABLE nums (n INTEGER PRIMARY KEY)",
            SqlDialect::Sqlite,
            &mut engine,
            &empty,
            &[],
        )
        .expect("compile");
        execute_sql_query(&pool, &create, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("create");

        for i in 1..=5 {
            let ins = compile_parameterized_sql(
                "INSERT INTO nums (n) VALUES (${vars.n})",
                SqlDialect::Sqlite,
                &mut engine,
                &json!({"vars": {"n": i}}),
                &[],
            )
            .expect("compile ins");
            execute_sql_query(&pool, &ins, SqlStatementKind::Write, None, 5_000, None)
                .await
                .expect("insert");
        }

        let sel = compile_parameterized_sql(
            "SELECT n FROM nums ORDER BY n ASC",
            SqlDialect::Sqlite,
            &mut engine,
            &empty,
            &[],
        )
        .expect("compile sel");

        let truncated_res = execute_sql_query(
            &pool,
            &sel,
            SqlStatementKind::ReadOnly,
            Some(2),
            5_000,
            None,
        )
        .await
        .expect("query truncated");
        assert_eq!(truncated_res.row_count, 2);
        assert_eq!(truncated_res.rows.len(), 2);
        assert!(truncated_res.truncated);
        assert_eq!(truncated_res.rows[0].get("n"), Some(&json!(1)));
        assert_eq!(truncated_res.rows[1].get("n"), Some(&json!(2)));

        let exact_res = execute_sql_query(
            &pool,
            &sel,
            SqlStatementKind::ReadOnly,
            Some(5),
            5_000,
            None,
        )
        .await
        .expect("query exact");
        assert_eq!(exact_res.row_count, 5);
        assert!(!exact_res.truncated);

        pool.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_mysql_and_postgres_before_tcp_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sentinel");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);

        let bg = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let policy = ServerStrictPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 4,
            timeout_ms: 5_000,
            sqlite_root: None,
        };

        for db_type in [DataSourceType::Mysql, DataSourceType::Postgres] {
            let ds = make_ds(db_type, "127.0.0.1", Some(port), "app");
            let err = connect_sql_pool(&ds, Some("top-secret-pw"), &ctx)
                .await
                .expect_err("ssrf must block before TCP dial");
            assert_eq!(err.code, "outbound.ssrf_blocked");
            assert!(!err.zh.contains("top-secret-pw"));
            assert!(!err.en.contains("top-secret-pw"));
            assert!(err.en.is_ascii());
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "sentinel TCP listener must receive zero connections"
        );
        bg.abort();
    }

    struct SlowOutboundPolicy(Duration);

    #[async_trait::async_trait]
    impl OutboundPolicy for SlowOutboundPolicy {
        async fn check_url(
            &self,
            _url: &url::Url,
            _ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            tokio::time::sleep(self.0).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn slow_outbound_policy_triggers_timeout_in_connect_sql_pool() {
        let policy = SlowOutboundPolicy(Duration::from_millis(500));
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 2,
            timeout_ms: 50,
            sqlite_root: None,
        };
        let ds = make_ds(DataSourceType::Postgres, "127.0.0.1", Some(5432), "app");
        let err = connect_sql_pool(&ds, Some("pw"), &ctx)
            .await
            .expect_err("must time out");
        assert_eq!(err.code, "runner.timeout");
        assert!(err.en.is_ascii());
    }

    #[tokio::test]
    async fn driver_errors_scrub_secrets_and_keep_ascii_english() {
        let policy = DesktopLocalPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 1,
            timeout_ms: 5_000,
            sqlite_root: None,
        };
        let ds = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        let pool = connect_sql_pool(&ds, None, &ctx).await.expect("connect");

        let secret = "S3cr3t@Pass/word#99";
        let compiled = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: format!("SELECT * FROM \"nonexistent_{secret}\""),
            params: Vec::new(),
        };
        let err = execute_sql_query(
            &pool,
            &compiled,
            SqlStatementKind::ReadOnly,
            None,
            5_000,
            Some(secret),
        )
        .await
        .expect_err("query must fail");
        assert_eq!(err.code, "runner.db_query_failed");
        assert!(!err.zh.contains(secret), "zh leaked secret: {}", err.zh);
        assert!(!err.en.contains(secret), "en leaked secret: {}", err.en);
        assert!(err.zh.contains("[REDACTED]"));
        assert!(err.en.contains("[REDACTED]"));
        assert!(err.en.is_ascii());

        // Also test connect error scrubbing directly (plain + percent-encoded + non-ASCII)
        let connect_err = format_scrubbed_connect_error(
            &format!("auth failed for password `{secret}` url=S3cr3t%40Pass%2Fword%2399 用户"),
            Some(secret),
            "PostgreSQL",
        );
        assert_eq!(connect_err.code, "runner.db_connect_failed");
        assert!(!connect_err.zh.contains(secret));
        assert!(!connect_err.en.contains(secret));
        assert!(!connect_err.en.contains("%40"));
        assert!(connect_err.en.is_ascii());

        // Also verify dialect mismatch is caught before executing
        let wrong_dialect = CompiledSqlQuery {
            dialect: SqlDialect::Postgres,
            sql: "SELECT 1".to_owned(),
            params: Vec::new(),
        };
        let err = execute_sql_query(
            &pool,
            &wrong_dialect,
            SqlStatementKind::ReadOnly,
            None,
            5_000,
            None,
        )
        .await
        .expect_err("dialect mismatch must fail");
        assert_eq!(err.code, "runner.datasource_type_mismatch");
        assert!(err.en.is_ascii());

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_memory_pools_are_strictly_isolated_across_datasources() {
        let policy = DesktopLocalPolicy::default();
        let ctx = SqlConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            max_connections: 4,
            timeout_ms: 5_000,
            sqlite_root: None,
        };
        let mut ds_a = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        ds_a.key = "mem_a".to_owned();
        let mut ds_b = make_ds(DataSourceType::Sqlite, "", None, ":memory:");
        ds_b.key = "mem_b".to_owned();

        let (pool_a, pool_b) = tokio::try_join!(
            connect_sql_pool(&ds_a, None, &ctx),
            connect_sql_pool(&ds_b, None, &ctx),
        )
        .expect("connect two isolated in-memory sqlite pools");

        let create = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "CREATE TABLE secret_notes (val TEXT NOT NULL)".to_owned(),
            params: Vec::new(),
        };
        let insert_a = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "INSERT INTO secret_notes (val) VALUES (?)".to_owned(),
            params: vec![SqlBindValue::String("only_in_a".to_owned())],
        };
        let insert_b = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "INSERT INTO secret_notes (val) VALUES (?)".to_owned(),
            params: vec![SqlBindValue::String("only_in_b".to_owned())],
        };
        let select = CompiledSqlQuery {
            dialect: SqlDialect::Sqlite,
            sql: "SELECT val FROM secret_notes".to_owned(),
            params: Vec::new(),
        };

        execute_sql_query(&pool_a, &create, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("create table in pool_a");
        execute_sql_query(&pool_a, &insert_a, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("insert in pool_a");

        // pool_b must NOT see pool_a's table
        let err = execute_sql_query(&pool_b, &select, SqlStatementKind::ReadOnly, None, 5_000, None)
            .await
            .expect_err("pool_b must not see pool_a table");
        assert_eq!(err.code, "runner.db_query_failed");

        // Creating an identically named table in pool_b keeps rows completely separate
        execute_sql_query(&pool_b, &create, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("create table in pool_b");
        execute_sql_query(&pool_b, &insert_b, SqlStatementKind::Write, None, 5_000, None)
            .await
            .expect("insert in pool_b");

        let rows_a =
            execute_sql_query(&pool_a, &select, SqlStatementKind::ReadOnly, None, 5_000, None)
                .await
                .expect("select pool_a");
        let rows_b =
            execute_sql_query(&pool_b, &select, SqlStatementKind::ReadOnly, None, 5_000, None)
                .await
                .expect("select pool_b");

        assert_eq!(rows_a.row_count, 1);
        assert_eq!(rows_a.rows[0].get("val"), Some(&json!("only_in_a")));
        assert_eq!(rows_b.row_count, 1);
        assert_eq!(rows_b.rows[0].get("val"), Some(&json!("only_in_b")));

        pool_a.close().await;
        pool_b.close().await;
    }

    #[test]
    fn postgres_untyped_null_and_json_bind_emit_expected_oids_and_is_null() {
        use sqlx::{Encode as _, Execute as _};

        let null_type = <PgUntypedNull as sqlx::Type<sqlx::Postgres>>::type_info();
        assert_eq!(
            null_type,
            sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
        );
        assert_eq!(
            null_type.oid(),
            Some(sqlx::postgres::types::Oid(0)),
            "PgUntypedNull must emit UNKNOWN OID 0"
        );

        let mut buf = sqlx::postgres::PgArgumentBuffer::default();
        let is_null = PgUntypedNull
            .encode_by_ref(&mut buf)
            .expect("encode PgUntypedNull");
        assert!(matches!(is_null, sqlx::encode::IsNull::Yes));

        let json_type =
            <sqlx::types::Json<&serde_json::Value> as sqlx::Type<sqlx::Postgres>>::type_info();
        assert_eq!(json_type.name(), "JSONB");

        let params = vec![
            SqlBindValue::Null,
            SqlBindValue::Bool(true),
            SqlBindValue::Int(42),
            SqlBindValue::Float(3.5),
            SqlBindValue::String("hello".to_owned()),
            SqlBindValue::Json(json!({"k": "v"})),
        ];
        let mut query = bind_postgres_params(
            sqlx::query("SELECT $1, $2, $3, $4, $5, $6"),
            &params,
        );
        let args = query
            .take_arguments()
            .expect("take encoded postgres arguments")
            .expect("arguments present");
        let _ = args;
    }
}
