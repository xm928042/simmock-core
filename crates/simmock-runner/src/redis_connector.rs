//! Pure-Rust Redis connector for Data Bank operations.
//!
//! Enforces host-injected [`OutboundPolicy`] checks before any TCP dial,
//! programmatic `redis::ConnectionInfo` construction (never concatenating password URLs),
//! lossless RESP-to-JSON conversion, timeouts, and secret scrubbing on every driver error.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_protocol::{DataSourceSpec, DataSourceType};
use simmock_template::{OutboundCaller, OutboundContext, OutboundPolicy};

use crate::error::{self, BilingualError};
use crate::sql_connector::{
    build_policy_url_for_datasource, clamp_bank_timeout_ms, DEFAULT_BANK_TIMEOUT_MS,
};

const MAX_REDIS_DB_INDEX: i64 = 65_535;
const SERVER_MANAGED_HOST: &str = "<server-managed>";

static NEXT_REDIS_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

#[must_use]
const fn effective_timeout_ms(timeout_ms: u64) -> u64 {
    clamp_bank_timeout_ms(timeout_ms, DEFAULT_BANK_TIMEOUT_MS)
}

/// Internal classification of a Redis command/ping failure for cache eviction & retry decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedisFailureKind {
    /// Connection dropped, I/O failure, or unrecoverable multiplexed connection state.
    ConnectionDropped,
    /// Operation exceeded its timeout budget.
    Timeout,
    /// Application/server-level Redis error on an otherwise healthy connection.
    Command,
}

/// Returns `true` when `err` indicates that the underlying Redis connection is broken or dropped.
#[must_use]
pub(crate) fn is_redis_connection_error(err: &redis::RedisError) -> bool {
    err.is_connection_dropped() || err.is_io_error() || err.is_unrecoverable_error()
}

/// Structured result of executing a single Redis command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RedisExecutionResult {
    /// Normalized ASCII uppercase Redis command executed.
    pub command: String,
    /// Redis RESP response losslessly converted into JSON.
    pub value: serde_json::Value,
    /// Execution duration in milliseconds.
    pub duration_ms: f64,
}

/// Host-supplied context controlling policy enforcement and timeouts for Redis connections.
#[derive(Clone, Copy)]
pub struct RedisConnectContext<'a> {
    /// Host outbound network policy enforced prior to dialing Redis.
    pub outbound_policy: &'a dyn OutboundPolicy,
    /// Core subsystem initiating the connection.
    pub caller: OutboundCaller,
    /// Local mock server port when running in desktop companion mode.
    pub local_mock_port: Option<u16>,
    /// Connect timeout in milliseconds (`0` falls back to `DEFAULT_BANK_TIMEOUT_MS`).
    pub timeout_ms: u64,
}

impl fmt::Debug for RedisConnectContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConnectContext")
            .field("caller", &self.caller)
            .field("local_mock_port", &self.local_mock_port)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Multiplexed asynchronous Redis connection handle with redacted `Debug` output.
#[derive(Clone)]
pub struct RedisPoolHandle {
    id: u64,
    conn: redis::aio::MultiplexedConnection,
    host: String,
    port: u16,
    db: i64,
}

impl fmt::Debug for RedisPoolHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisPoolHandle")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("db", &self.db)
            .finish()
    }
}

impl RedisPoolHandle {
    /// Returns the monotonic handle identifier used for safe cache eviction.
    #[must_use]
    pub(crate) const fn handle_id(&self) -> u64 {
        self.id
    }

    /// Returns the target Redis hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the target Redis TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the selected Redis logical database index.
    #[must_use]
    pub const fn db(&self) -> i64 {
        self.db
    }
}

/// Parses a Redis logical database index from `database_name` (empty -> `0`, valid `0..=65535`).
///
/// # Errors
///
/// Returns `runner.invalid_datasource` when `database_name` is negative, non-numeric, or above `65535`.
pub fn parse_redis_db_index(database_name: &str) -> Result<i64, BilingualError> {
    let trimmed = database_name.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }

    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error::invalid_datasource(
            format!("无效的 Redis 数据库索引 `{trimmed}`（必须为 0..={MAX_REDIS_DB_INDEX} 的非负整数）"),
            format!(
                "Invalid Redis database index `{}` (must be an integer in 0..={MAX_REDIS_DB_INDEX})",
                error::sanitize_ascii(trimmed)
            ),
        ));
    }

    let parsed = trimmed.parse::<i64>().map_err(|_| {
        error::invalid_datasource(
            format!("Redis 数据库索引 `{trimmed}` 超出有效范围（0..={MAX_REDIS_DB_INDEX}）"),
            format!(
                "Redis database index `{}` is out of valid range (0..={MAX_REDIS_DB_INDEX})",
                error::sanitize_ascii(trimmed)
            ),
        )
    })?;

    if !(0..=MAX_REDIS_DB_INDEX).contains(&parsed) {
        return Err(error::invalid_datasource(
            format!("Redis 数据库索引 `{parsed}` 超出允许范围（0..={MAX_REDIS_DB_INDEX}）"),
            format!(
                "Redis database index `{parsed}` exceeds allowed range (0..={MAX_REDIS_DB_INDEX})"
            ),
        ));
    }

    Ok(parsed)
}

fn bulk_bytes_to_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => format!("base64:{}", BASE64_STANDARD.encode(bytes)),
    }
}

fn redis_map_key_to_string(key: &redis::Value) -> String {
    match key {
        redis::Value::BulkString(bytes) => bulk_bytes_to_string(bytes),
        redis::Value::SimpleString(s) => s.clone(),
        redis::Value::Okay => "OK".to_owned(),
        redis::Value::VerbatimString { text, .. } => text.clone(),
        other => {
            let json = redis_value_to_json(other);
            match json {
                serde_json::Value::String(s) => s,
                non_str => non_str.to_string(),
            }
        }
    }
}

/// Losslessly converts a [`redis::Value`] into a [`serde_json::Value`].
#[must_use]
pub fn redis_value_to_json(value: &redis::Value) -> serde_json::Value {
    match value {
        redis::Value::Nil => serde_json::Value::Null,
        redis::Value::Int(i) => serde_json::Value::Number((*i).into()),
        redis::Value::BulkString(bytes) => serde_json::Value::String(bulk_bytes_to_string(bytes)),
        redis::Value::SimpleString(s) => serde_json::Value::String(s.clone()),
        redis::Value::Okay => serde_json::Value::String("OK".to_owned()),
        redis::Value::Array(items) | redis::Value::Set(items) => {
            serde_json::Value::Array(items.iter().map(redis_value_to_json).collect())
        }
        redis::Value::Map(pairs) => {
            let mut map = serde_json::Map::with_capacity(pairs.len());
            for (k, v) in pairs {
                map.insert(redis_map_key_to_string(k), redis_value_to_json(v));
            }
            serde_json::Value::Object(map)
        }
        redis::Value::Attribute { data, .. } => redis_value_to_json(data),
        redis::Value::Boolean(b) => serde_json::Value::Bool(*b),
        redis::Value::Double(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        redis::Value::BigNumber(bn) => serde_json::Value::String(bn.to_string()),
        redis::Value::VerbatimString { text, .. } => serde_json::Value::String(text.clone()),
        redis::Value::Push { kind, data } => serde_json::json!({
            "kind": format!("{kind:?}"),
            "data": data.iter().map(redis_value_to_json).collect::<Vec<_>>(),
        }),
        redis::Value::ServerError(err) => serde_json::Value::String(format!("{err:?}")),
    }
}

/// Opens a multiplexed async Redis connection after enforcing [`OutboundPolicy`] pre-dial.
///
/// - Rejects non-Redis datasources with `runner.datasource_type_mismatch`.
/// - Enforces [`OutboundPolicy::check_url`] before opening any TCP socket.
/// - Builds [`redis::ConnectionInfo`] programmatically (never concatenating password URLs).
/// - Wraps the entire policy check + connect handshake in `timeout_ms`.
/// - Scrubs `secret` from any driver or authentication error message.
pub async fn connect_redis(
    ds: &DataSourceSpec,
    secret: Option<&str>,
    ctx: &RedisConnectContext<'_>,
) -> Result<RedisPoolHandle, BilingualError> {
    if ds.db_type != DataSourceType::Redis {
        return Err(error::datasource_type_mismatch(
            format!("Redis 连接器仅支持 Redis 数据源，当前类型为 `{:?}`", ds.db_type),
            format!(
                "Redis connector only supports Redis datasources, got `{:?}`",
                ds.db_type
            ),
        ));
    }

    if ds.database_name.trim() == SERVER_MANAGED_HOST {
        return Err(error::datasource_server_managed(&ds.key));
    }

    let timeout_ms = effective_timeout_ms(ctx.timeout_ms);
    let timeout_dur = Duration::from_millis(timeout_ms);

    let connect_fut = async {
        let policy_url = build_policy_url_for_datasource(ds)?;
        let db = parse_redis_db_index(&ds.database_name)?;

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

        let (host, port) = if let Some(first_addr) = checked_addrs.as_deref().and_then(|a| a.first()) {
            (first_addr.ip().to_string(), first_addr.port())
        } else {
            (ds.host.trim().to_owned(), ds.port.unwrap_or(6379))
        };
        let username = {
            let trimmed = ds.username.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let password = secret.filter(|s| !s.is_empty()).map(str::to_owned);

        let conn_info = redis::ConnectionInfo {
            addr: redis::ConnectionAddr::Tcp(host.clone(), port),
            redis: redis::RedisConnectionInfo {
                db,
                username,
                password,
                protocol: redis::ProtocolVersion::RESP2,
            },
        };

        let client = redis::Client::open(conn_info)
            .map_err(|err| format_scrubbed_redis_error(&err.to_string(), secret, "连接初始化失败", "connection setup failed"))?;

        let conn = client
            .get_multiplexed_async_connection()
            .await
            .map_err(|err| format_scrubbed_redis_error(&err.to_string(), secret, "建连或认证失败", "connection or authentication failed"))?;

        Ok(RedisPoolHandle {
            id: NEXT_REDIS_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
            conn,
            host,
            port,
            db,
        })
    };

    tokio::time::timeout(timeout_dur, connect_fut)
        .await
        .map_err(|_| {
            error::timeout(
                format!("Redis 连接超时（{timeout_ms} ms）"),
                format!("Redis connection timed out after {timeout_ms} ms"),
            )
        })?
}

/// Executes a Redis command and classifies errors for cache eviction and single-shot reconnect.
pub(crate) async fn execute_redis_command_with_retry_hint(
    handle: &RedisPoolHandle,
    command: &str,
    args: &[String],
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<RedisExecutionResult, (BilingualError, RedisFailureKind)> {
    if command.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err((
            error::invalid_redis_command(
                "Redis 命令名禁止包含 CR/LF/NUL 控制字符",
                "Redis command name must not contain CR/LF/NUL control characters",
            ),
            RedisFailureKind::Command,
        ));
    }

    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err((
            error::invalid_redis_command(
                "Redis 命令名不能为空",
                "Redis command name must not be empty",
            ),
            RedisFailureKind::Command,
        ));
    }
    if !trimmed.is_ascii()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err((
            error::invalid_redis_command(
                format!("Redis 命令名 `{trimmed}` 包含非法字符"),
                format!(
                    "Redis command name `{}` contains forbidden characters",
                    error::sanitize_ascii(trimmed)
                ),
            ),
            RedisFailureKind::Command,
        ));
    }

    let normalized = trimmed.to_ascii_uppercase();
    let effective_ms = effective_timeout_ms(timeout_ms);
    let timeout_dur = Duration::from_millis(effective_ms);
    let started = Instant::now();

    let mut cmd = redis::cmd(&normalized);
    for arg in args {
        cmd.arg(arg.as_str());
    }

    let mut conn = handle.conn.clone();
    let value = tokio::time::timeout(timeout_dur, cmd.query_async::<redis::Value>(&mut conn))
        .await
        .map_err(|_| {
            (
                error::timeout(
                    format!("Redis 命令 `{normalized}` 执行超时（{effective_ms} ms）"),
                    format!("Redis command `{normalized}` timed out after {effective_ms} ms"),
                ),
                RedisFailureKind::Timeout,
            )
        })?
        .map_err(|err| {
            let kind = if is_redis_connection_error(&err) {
                RedisFailureKind::ConnectionDropped
            } else {
                RedisFailureKind::Command
            };
            (
                format_scrubbed_redis_error(
                    &err.to_string(),
                    secret,
                    &format!("命令 `{normalized}` 执行失败"),
                    &format!("command `{normalized}` execution failed"),
                ),
                kind,
            )
        })?;

    Ok(RedisExecutionResult {
        command: normalized,
        value: redis_value_to_json(&value),
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Executes a Redis command with arguments under `timeout_ms` and scrubs `secret` from errors.
pub async fn execute_redis_command(
    handle: &RedisPoolHandle,
    command: &str,
    args: &[String],
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<RedisExecutionResult, BilingualError> {
    execute_redis_command_with_retry_hint(handle, command, args, timeout_ms, secret)
        .await
        .map_err(|(err, _)| err)
}

/// Sends a lightweight `PING` command and classifies errors for cache eviction and reconnect.
pub(crate) async fn ping_redis_with_retry_hint(
    handle: &RedisPoolHandle,
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<f64, (BilingualError, RedisFailureKind)> {
    let result =
        execute_redis_command_with_retry_hint(handle, "PING", &[], timeout_ms, secret).await?;
    Ok(result.duration_ms)
}

/// Sends a lightweight `PING` command to verify Redis liveness and returns latency in milliseconds.
pub async fn ping_redis(
    handle: &RedisPoolHandle,
    timeout_ms: u64,
    secret: Option<&str>,
) -> Result<f64, BilingualError> {
    ping_redis_with_retry_hint(handle, timeout_ms, secret)
        .await
        .map_err(|(err, _)| err)
}

fn format_scrubbed_redis_error(
    raw: &str,
    secret: Option<&str>,
    context_zh: &str,
    context_en: &str,
) -> BilingualError {
    let scrubbed = error::scrub_secret(raw, secret);
    let ascii = error::sanitize_ascii(&scrubbed);
    error::redis_failed(
        format!("{context_zh}：{scrubbed}"),
        format!("{context_en}: {ascii}"),
    )
}

#[cfg(test)]
pub(crate) mod test_resp_server {
    use std::collections::{BTreeMap, HashMap};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{broadcast, Mutex};

    struct ActiveClientGuard(Arc<AtomicUsize>);

    impl Drop for ActiveClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct Store {
        strings: HashMap<(i64, String), Vec<u8>>,
        hashes: HashMap<(i64, String), BTreeMap<String, Vec<u8>>>,
        lists: HashMap<(i64, String), Vec<Vec<u8>>>,
    }

    pub(crate) struct MockRespServer {
        pub(crate) addr: SocketAddr,
        store: Arc<Mutex<Store>>,
        connection_count: Arc<AtomicUsize>,
        active_clients: Arc<AtomicUsize>,
        disconnect_tx: broadcast::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockRespServer {
        fn drop(&mut self) {
            let _ = self.disconnect_tx.send(());
            self.task.abort();
        }
    }

    impl MockRespServer {
        pub(crate) async fn start(
            expected_user: Option<&str>,
            expected_password: Option<&str>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock RESP2 listener");
            let addr = listener.local_addr().expect("local addr");
            let store = Arc::new(Mutex::new(Store::default()));
            let connection_count = Arc::new(AtomicUsize::new(0));
            let active_clients = Arc::new(AtomicUsize::new(0));
            let (disconnect_tx, _) = broadcast::channel(16);
            let expected_user = expected_user.map(str::to_owned);
            let expected_password = expected_password.map(str::to_owned);

            let store_clone = Arc::clone(&store);
            let count_clone = Arc::clone(&connection_count);
            let active_clone = Arc::clone(&active_clients);
            let tx_clone = disconnect_tx.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    count_clone.fetch_add(1, Ordering::SeqCst);
                    active_clone.fetch_add(1, Ordering::SeqCst);
                    let active_guard = ActiveClientGuard(Arc::clone(&active_clone));
                    let st = Arc::clone(&store_clone);
                    let user = expected_user.clone();
                    let pass = expected_password.clone();
                    let disconnect_rx = tx_clone.subscribe();
                    tokio::spawn(async move {
                        let _guard = active_guard;
                        let _ = handle_client(stream, st, user, pass, disconnect_rx).await;
                    });
                }
            });

            Self {
                addr,
                store,
                connection_count,
                active_clients,
                disconnect_tx,
                task,
            }
        }

        pub(crate) async fn set_raw_bytes(&self, db: i64, key: &str, bytes: Vec<u8>) {
            let mut guard = self.store.lock().await;
            guard.strings.insert((db, key.to_owned()), bytes);
        }

        pub(crate) fn connection_count(&self) -> usize {
            self.connection_count.load(Ordering::SeqCst)
        }

        pub(crate) async fn drop_active_connections(&self) {
            let _ = self.disconnect_tx.send(());
            for _ in 0..250 {
                if self.active_clients.load(Ordering::SeqCst) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // Give the kernel TCP loopback stack a moment to deliver FIN/EOF to the client task.
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn read_line_crlf(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<String>> {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
    }

    async fn read_resp_command(
        reader: &mut BufReader<TcpStream>,
    ) -> std::io::Result<Option<Vec<Vec<u8>>>> {
        let Some(header) = read_line_crlf(reader).await? else {
            return Ok(None);
        };
        let Some(count_str) = header.strip_prefix('*') else {
            return Ok(None);
        };
        let count: usize = count_str.parse().unwrap_or(0);
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(len_line) = read_line_crlf(reader).await? else {
                return Ok(None);
            };
            let len: usize = len_line
                .strip_prefix('$')
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let mut buf = vec![0_u8; len];
            reader.read_exact(&mut buf).await?;
            let mut crlf = [0_u8; 2];
            reader.read_exact(&mut crlf).await?;
            parts.push(buf);
        }
        Ok(Some(parts))
    }

    async fn write_bulk(writer: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
        let header = format!("${}\r\n", bytes.len());
        writer.write_all(header.as_bytes()).await?;
        writer.write_all(bytes).await?;
        writer.write_all(b"\r\n").await
    }

    async fn handle_client(
        stream: TcpStream,
        store: Arc<Mutex<Store>>,
        expected_user: Option<String>,
        expected_password: Option<String>,
        mut disconnect_rx: broadcast::Receiver<()>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        let mut authed = expected_password.is_none();
        let mut current_db: i64 = 0;

        loop {
            let maybe_parts = tokio::select! {
                res = read_resp_command(&mut reader) => res?,
                _ = disconnect_rx.recv() => break,
            };
            let Some(parts) = maybe_parts else {
                break;
            };
            if parts.is_empty() {
                continue;
            }
            let cmd = String::from_utf8_lossy(&parts[0]).to_ascii_uppercase();
            let args = &parts[1..];
            let writer = reader.get_mut();

            if cmd == "AUTH" {
                let (given_user, given_pass) = match args.len() {
                    1 => (None, String::from_utf8_lossy(&args[0]).into_owned()),
                    2 => (
                        Some(String::from_utf8_lossy(&args[0]).into_owned()),
                        String::from_utf8_lossy(&args[1]).into_owned(),
                    ),
                    _ => {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'auth'\r\n")
                            .await?;
                        continue;
                    }
                };

                let pass_ok = expected_password.as_deref() == Some(given_pass.as_str());
                let user_ok = match (&expected_user, &given_user) {
                    (Some(exp), Some(got)) => exp == got,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if pass_ok && user_ok {
                    authed = true;
                    writer.write_all(b"+OK\r\n").await?;
                } else {
                    // Intentionally echo the received password with `-ERR` so redis::RedisError includes
                    // the raw detail string and our secret scrubbing path is genuinely exercised.
                    let err_msg = format!(
                        "-ERR invalid credentials for password={given_pass}\r\n"
                    );
                    writer.write_all(err_msg.as_bytes()).await?;
                }
                continue;
            }

            if !authed {
                writer
                    .write_all(b"-NOAUTH Authentication required.\r\n")
                    .await?;
                continue;
            }

            match cmd.as_str() {
                "PING" => {
                    if let Some(msg) = args.first() {
                        write_bulk(writer, msg).await?;
                    } else {
                        writer.write_all(b"+PONG\r\n").await?;
                    }
                }
                "ECHO" => {
                    if let Some(msg) = args.first() {
                        write_bulk(writer, msg).await?;
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'echo'\r\n")
                            .await?;
                    }
                }
                "SELECT" => {
                    if let Some(raw_db) = args.first() {
                        let s = String::from_utf8_lossy(raw_db);
                        if let Ok(idx) = s.parse::<i64>() {
                            current_db = idx;
                            writer.write_all(b"+OK\r\n").await?;
                        } else {
                            writer.write_all(b"-ERR invalid DB index\r\n").await?;
                        }
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'select'\r\n")
                            .await?;
                    }
                }
                "SET" => {
                    if args.len() >= 2 {
                        let key = String::from_utf8_lossy(&args[0]).into_owned();
                        let val = args[1].clone();
                        let mut guard = store.lock().await;
                        guard.strings.insert((current_db, key), val);
                        writer.write_all(b"+OK\r\n").await?;
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'set'\r\n")
                            .await?;
                    }
                }
                "GET" => {
                    if let Some(raw_key) = args.first() {
                        let key = String::from_utf8_lossy(raw_key).into_owned();
                        let maybe = {
                            let guard = store.lock().await;
                            guard.strings.get(&(current_db, key)).cloned()
                        };
                        match maybe {
                            Some(val) => write_bulk(writer, &val).await?,
                            None => writer.write_all(b"$-1\r\n").await?,
                        }
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'get'\r\n")
                            .await?;
                    }
                }
                "INCR" => {
                    if let Some(raw_key) = args.first() {
                        let key = String::from_utf8_lossy(raw_key).into_owned();
                        let next = {
                            let mut guard = store.lock().await;
                            let entry = guard
                                .strings
                                .entry((current_db, key))
                                .or_insert_with(|| b"0".to_vec());
                            let cur: i64 = String::from_utf8_lossy(entry).parse().unwrap_or(0);
                            let next = cur + 1;
                            *entry = next.to_string().into_bytes();
                            next
                        };
                        let resp = format!(":{next}\r\n");
                        writer.write_all(resp.as_bytes()).await?;
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'incr'\r\n")
                            .await?;
                    }
                }
                "HSET" => {
                    if args.len() >= 3 && (args.len() - 1) % 2 == 0 {
                        let key = String::from_utf8_lossy(&args[0]).into_owned();
                        let mut added: i64 = 0;
                        {
                            let mut guard = store.lock().await;
                            let hash = guard.hashes.entry((current_db, key)).or_default();
                            for pair in args[1..].chunks(2) {
                                let field = String::from_utf8_lossy(&pair[0]).into_owned();
                                if hash.insert(field, pair[1].clone()).is_none() {
                                    added += 1;
                                }
                            }
                        }
                        let resp = format!(":{added}\r\n");
                        writer.write_all(resp.as_bytes()).await?;
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'hset'\r\n")
                            .await?;
                    }
                }
                "HGETALL" => {
                    if let Some(raw_key) = args.first() {
                        let key = String::from_utf8_lossy(raw_key).into_owned();
                        let items: Vec<(String, Vec<u8>)> = {
                            let guard = store.lock().await;
                            guard
                                .hashes
                                .get(&(current_db, key))
                                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                                .unwrap_or_default()
                        };
                        let header = format!("*{}\r\n", items.len() * 2);
                        writer.write_all(header.as_bytes()).await?;
                        for (k, v) in items {
                            write_bulk(writer, k.as_bytes()).await?;
                            write_bulk(writer, &v).await?;
                        }
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'hgetall'\r\n")
                            .await?;
                    }
                }
                "RPUSH" => {
                    if args.len() >= 2 {
                        let key = String::from_utf8_lossy(&args[0]).into_owned();
                        let len = {
                            let mut guard = store.lock().await;
                            let list = guard.lists.entry((current_db, key)).or_default();
                            for item in &args[1..] {
                                list.push(item.clone());
                            }
                            list.len()
                        };
                        let resp = format!(":{len}\r\n");
                        writer.write_all(resp.as_bytes()).await?;
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'rpush'\r\n")
                            .await?;
                    }
                }
                "LRANGE" => {
                    if args.len() == 3 {
                        let key = String::from_utf8_lossy(&args[0]).into_owned();
                        let start: i64 = String::from_utf8_lossy(&args[1]).parse().unwrap_or(0);
                        let stop: i64 = String::from_utf8_lossy(&args[2]).parse().unwrap_or(-1);
                        let slice: Vec<Vec<u8>> = {
                            let guard = store.lock().await;
                            if let Some(list) = guard.lists.get(&(current_db, key)) {
                                let len = list.len() as i64;
                                if len == 0 {
                                    Vec::new()
                                } else {
                                    let s = if start < 0 {
                                        (len + start).max(0)
                                    } else {
                                        start
                                    };
                                    let e = if stop < 0 {
                                        len + stop
                                    } else {
                                        stop.min(len - 1)
                                    };
                                    if s > e || s >= len {
                                        Vec::new()
                                    } else {
                                        list[s as usize..=e as usize].to_vec()
                                    }
                                }
                            } else {
                                Vec::new()
                            }
                        };
                        let header = format!("*{}\r\n", slice.len());
                        writer.write_all(header.as_bytes()).await?;
                        for item in slice {
                            write_bulk(writer, &item).await?;
                        }
                    } else {
                        writer
                            .write_all(b"-ERR wrong number of arguments for 'lrange'\r\n")
                            .await?;
                    }
                }
                "ERR_ECHO" => {
                    let detail = args
                        .first()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default();
                    let resp = format!("-ERR command failed detail={detail}\r\n");
                    writer.write_all(resp.as_bytes()).await?;
                }
                "SLEEP" => {
                    let ms: u64 = args
                        .first()
                        .and_then(|b| String::from_utf8_lossy(b).parse().ok())
                        .unwrap_or(50);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    writer.write_all(b"+OK\r\n").await?;
                }
                _ => {
                    let resp = format!("-ERR unknown command '{cmd}'\r\n");
                    writer.write_all(resp.as_bytes()).await?;
                }
            }
        }
        Ok(())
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
        ServerStrictPolicy,
    };

    use super::test_resp_server::MockRespServer;
    use super::*;

    fn make_redis_ds(
        host: &str,
        port: Option<u16>,
        db_index: &str,
        username: &str,
    ) -> DataSourceSpec {
        DataSourceSpec {
            key: "ds_redis".to_owned(),
            name: "Test Redis".to_owned(),
            scope: EnvironmentScope::Local,
            managed_by_server: false,
            db_type: DataSourceType::Redis,
            host: host.to_owned(),
            port,
            database_name: db_index.to_owned(),
            username: username.to_owned(),
            secret_ref: None,
            is_enabled: true,
        }
    }

    struct SlowAllowPolicy {
        delay_ms: u64,
    }

    #[async_trait::async_trait]
    impl OutboundPolicy for SlowAllowPolicy {
        async fn check_url(
            &self,
            _url: &url::Url,
            _ctx: &OutboundContext,
        ) -> Result<(), OutboundBlockedError> {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            Ok(())
        }
    }

    #[test]
    fn parse_redis_db_index_handles_empty_valid_and_invalid() {
        assert_eq!(parse_redis_db_index("").expect("empty -> 0"), 0);
        assert_eq!(parse_redis_db_index("   ").expect("whitespace -> 0"), 0);
        assert_eq!(parse_redis_db_index("0").expect("0"), 0);
        assert_eq!(parse_redis_db_index(" 7 ").expect("7"), 7);
        assert_eq!(parse_redis_db_index("65535").expect("max"), 65_535);

        for bad in ["-1", "65536", "abc", "1.5", "0x10"] {
            let err = parse_redis_db_index(bad)
                .expect_err(&format!("expected error for db index `{bad}`"));
            assert_eq!(err.code, "runner.invalid_datasource");
            assert!(err.en.is_ascii());
            assert!(!err.zh.is_ascii());
        }
    }

    #[test]
    fn redis_value_to_json_converts_all_variants_losslessly() {
        assert_eq!(redis_value_to_json(&redis::Value::Nil), json!(null));
        assert_eq!(redis_value_to_json(&redis::Value::Int(-42)), json!(-42));
        assert_eq!(
            redis_value_to_json(&redis::Value::BulkString(b"hello".to_vec())),
            json!("hello")
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::BulkString(vec![0xFF, 0x00, 0xFE])),
            json!("base64:/wD+")
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::SimpleString("PONG".to_owned())),
            json!("PONG")
        );
        assert_eq!(redis_value_to_json(&redis::Value::Okay), json!("OK"));
        assert_eq!(
            redis_value_to_json(&redis::Value::Array(vec![
                redis::Value::Int(1),
                redis::Value::BulkString(b"two".to_vec()),
                redis::Value::Nil,
            ])),
            json!([1, "two", null])
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::Set(vec![redis::Value::SimpleString(
                "a".to_owned()
            )])),
            json!(["a"])
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::Map(vec![
                (
                    redis::Value::BulkString(b"status".to_vec()),
                    redis::Value::BulkString(b"paid".to_vec()),
                ),
                (redis::Value::Int(2), redis::Value::Boolean(true)),
            ])),
            json!({ "status": "paid", "2": true })
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::Attribute {
                data: Box::new(redis::Value::SimpleString("inner".to_owned())),
                attributes: vec![],
            }),
            json!("inner")
        );
        assert_eq!(redis_value_to_json(&redis::Value::Boolean(false)), json!(false));
        assert_eq!(redis_value_to_json(&redis::Value::Double(3.5)), json!(3.5));
        assert_eq!(
            redis_value_to_json(&redis::Value::Double(f64::NAN)),
            json!(null)
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::Double(f64::INFINITY)),
            json!(null)
        );
        assert_eq!(
            redis_value_to_json(&redis::Value::VerbatimString {
                format: redis::VerbatimFormat::Text,
                text: "plain text".to_owned(),
            }),
            json!("plain text")
        );
    }

    #[tokio::test]
    async fn redis_end_to_end_auth_select_ping_crud_and_binary() {
        let server = MockRespServer::start(Some("alice"), Some("S3cr3t!Pass@2026")).await;
        server
            .set_raw_bytes(3, "bin_key", vec![0xFF, 0x00, 0xFE])
            .await;

        let ds = make_redis_ds("127.0.0.1", Some(server.addr.port()), "3", "alice");
        let policy = DesktopLocalPolicy::new();
        let ctx = RedisConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 5_000,
        };

        let handle = connect_redis(&ds, Some("S3cr3t!Pass@2026"), &ctx)
            .await
            .expect("connect redis");

        // Debug output must never leak credentials.
        let debug_repr = format!("{handle:?}");
        assert!(!debug_repr.contains("S3cr3t!Pass@2026"));
        assert_eq!(handle.host(), "127.0.0.1");
        assert_eq!(handle.port(), server.addr.port());
        assert_eq!(handle.db(), 3);

        // PING
        let latency = ping_redis(&handle, 5_000, Some("S3cr3t!Pass@2026"))
            .await
            .expect("ping redis");
        assert!(latency >= 0.0);

        // SET & GET
        let set_res = execute_redis_command(
            &handle,
            "set",
            &["order:100".to_owned(), "paid".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("SET");
        assert_eq!(set_res.command, "SET");
        assert_eq!(set_res.value, json!("OK"));

        let get_res = execute_redis_command(
            &handle,
            "GET",
            &["order:100".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("GET");
        assert_eq!(get_res.value, json!("paid"));

        // Missing key -> Nil -> null
        let nil_res = execute_redis_command(
            &handle,
            "GET",
            &["nonexistent".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("GET missing");
        assert_eq!(nil_res.value, json!(null));

        // INCR -> Int
        let incr_res = execute_redis_command(
            &handle,
            "INCR",
            &["counter:1".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("INCR");
        assert_eq!(incr_res.value, json!(1));

        // HSET & HGETALL
        let hset_res = execute_redis_command(
            &handle,
            "HSET",
            &[
                "user:1".to_owned(),
                "name".to_owned(),
                "Ada".to_owned(),
                "role".to_owned(),
                "admin".to_owned(),
            ],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("HSET");
        assert_eq!(hset_res.value, json!(2));

        let hgetall_res = execute_redis_command(
            &handle,
            "HGETALL",
            &["user:1".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("HGETALL");
        assert_eq!(hgetall_res.value, json!(["name", "Ada", "role", "admin"]));

        // RPUSH & LRANGE
        execute_redis_command(
            &handle,
            "RPUSH",
            &["jobs".to_owned(), "j1".to_owned(), "j2".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("RPUSH");
        let lrange_res = execute_redis_command(
            &handle,
            "LRANGE",
            &["jobs".to_owned(), "0".to_owned(), "-1".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("LRANGE");
        assert_eq!(lrange_res.value, json!(["j1", "j2"]));

        // Non-UTF-8 binary bulk string in DB 3 -> base64:...
        let bin_res = execute_redis_command(
            &handle,
            "GET",
            &["bin_key".to_owned()],
            5_000,
            Some("S3cr3t!Pass@2026"),
        )
        .await
        .expect("GET binary");
        assert_eq!(bin_res.value, json!("base64:/wD+"));
    }

    #[tokio::test]
    async fn server_strict_policy_blocks_loopback_before_tcp_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sentinel listener");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let guard_task = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let ds = make_redis_ds("127.0.0.1", Some(port), "0", "");
        let policy = ServerStrictPolicy::new();
        let ctx = RedisConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 5_000,
        };

        let err = connect_redis(&ds, None, &ctx)
            .await
            .expect_err("ServerStrictPolicy must block 127.0.0.1");
        assert_eq!(err.code, "outbound.ssrf_blocked");
        assert!(err.en.is_ascii());

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "Redis connector must not dial TCP when OutboundPolicy blocks target"
        );
        guard_task.abort();
    }

    #[tokio::test]
    async fn slow_policy_and_slow_command_return_runner_timeout() {
        let ds = make_redis_ds("127.0.0.1", Some(6379), "0", "");
        let slow_policy = SlowAllowPolicy { delay_ms: 250 };
        let ctx = RedisConnectContext {
            outbound_policy: &slow_policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 40,
        };

        let err = connect_redis(&ds, None, &ctx)
            .await
            .expect_err("slow policy must time out");
        assert_eq!(err.code, "runner.timeout");
        assert!(err.en.is_ascii());

        // Also test slow Redis command timeout
        let server = MockRespServer::start(None, None).await;
        let live_ds = make_redis_ds("127.0.0.1", Some(server.addr.port()), "0", "");
        let fast_policy = DesktopLocalPolicy::new();
        let live_ctx = RedisConnectContext {
            outbound_policy: &fast_policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 5_000,
        };
        let handle = connect_redis(&live_ds, None, &live_ctx)
            .await
            .expect("connect");
        let cmd_err = execute_redis_command(&handle, "SLEEP", &["250".to_owned()], 40, None)
            .await
            .expect_err("slow command must time out");
        assert_eq!(cmd_err.code, "runner.timeout");
        assert!(cmd_err.en.is_ascii());
    }

    #[tokio::test]
    async fn auth_and_command_errors_scrub_secret_password() {
        let server = MockRespServer::start(None, Some("expected-pass")).await;
        let ds = make_redis_ds("127.0.0.1", Some(server.addr.port()), "0", "");
        let policy = DesktopLocalPolicy::new();
        let ctx = RedisConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 5_000,
        };

        let wrong_secret = "MyTopSecret#99";
        let err = connect_redis(&ds, Some(wrong_secret), &ctx)
            .await
            .expect_err("wrong password must fail");
        assert_eq!(err.code, "runner.redis_failed");
        assert!(!err.zh.contains(wrong_secret));
        assert!(!err.en.contains(wrong_secret));
        assert!(err.en.is_ascii());

        // Direct scrubbing helper verification (plain + URL-encoded secret)
        let scrubbed_err = format_scrubbed_redis_error(
            &format!("handshake failed with secret={wrong_secret}"),
            Some(wrong_secret),
            "建连失败",
            "connection failed",
        );
        assert_eq!(scrubbed_err.code, "runner.redis_failed");
        assert!(!scrubbed_err.zh.contains(wrong_secret));
        assert!(!scrubbed_err.en.contains(wrong_secret));
        assert!(scrubbed_err.zh.contains("[REDACTED]"));
        assert!(scrubbed_err.en.contains("[REDACTED]"));
        assert!(scrubbed_err.en.is_ascii());

        // Command-level error scrubbing
        let ok_secret = "expected-pass";
        let handle = connect_redis(&ds, Some(ok_secret), &ctx)
            .await
            .expect("connect with right password");
        let cmd_err = execute_redis_command(
            &handle,
            "ERR_ECHO",
            &[format!("leak={ok_secret}")],
            5_000,
            Some(ok_secret),
        )
        .await
        .expect_err("server error expected");
        assert_eq!(cmd_err.code, "runner.redis_failed");
        assert!(!cmd_err.zh.contains(ok_secret));
        assert!(!cmd_err.en.contains(ok_secret));
        assert!(cmd_err.zh.contains("[REDACTED]"));
        assert!(cmd_err.en.contains("[REDACTED]"));
        assert!(cmd_err.en.is_ascii());
    }

    #[tokio::test]
    async fn connect_redis_rejects_non_redis_datasource_type() {
        let mut ds = make_redis_ds("127.0.0.1", Some(6379), "0", "");
        ds.db_type = DataSourceType::Mysql;
        let policy = DesktopLocalPolicy::new();
        let ctx = RedisConnectContext {
            outbound_policy: &policy,
            caller: OutboundCaller::RunnerStep,
            local_mock_port: None,
            timeout_ms: 5_000,
        };
        let err = connect_redis(&ds, None, &ctx)
            .await
            .expect_err("non-redis must be rejected");
        assert_eq!(err.code, "runner.datasource_type_mismatch");
        assert!(err.en.is_ascii());
    }
}
