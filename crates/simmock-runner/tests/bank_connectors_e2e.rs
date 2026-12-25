//! End-to-end integration suite for `simmock-runner` Data Bank SQL and Redis connectors.
//!
//! Covers real SQLite (`:memory:` + disk file under `sqlite_root`, CRUD, pool reuse & isolation,
//! SQL injection immunity, lexical read-only gates, streaming `max_rows` truncation, symlink &
//! path-traversal rejection, `test_connection`, `close_all`), real TCP RESP2 Redis (AUTH, SELECT,
//! PING, read-only lexical gates before dialing, templated writes & JSONPath capture, `LRANGE`,
//! non-UTF-8 `base64:` binary decoding, secret scrubbing on errors, automatic drop recovery, plus
//! optional ephemeral live `redis-server` smoke test when `redis-server` is installed on PATH),
//! and MySQL / PostgreSQL / Redis `ServerStrictPolicy` zero-dial SSRF proofs, timeout & `u64::MAX`
//! clamping, datasource lifecycle guards, missing secrets, and pool connection clamping (`1..=32`).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use simmock_protocol::{
    BankOperationSpec, BankOperationType, CaptureRuleSpec, DataSourceSpec, DataSourceType,
    EnvironmentScope,
};
use simmock_runner::error::BilingualError;
use simmock_runner::{
    clamp_bank_timeout_ms, clamp_pool_max_connections, BankConnectorConfig, BankConnectorManager,
    SecretProvider, DEFAULT_BANK_POOL_CONNECTIONS, MAX_BANK_POOL_CONNECTIONS, MAX_BANK_TIMEOUT_MS,
};
use simmock_template::{
    DesktopLocalPolicy, OutboundBlockedError, OutboundContext, OutboundPolicy, ServerStrictPolicy,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Shared test helpers & harnesses
// ---------------------------------------------------------------------------

struct MapSecretProvider {
    secrets: HashMap<String, String>,
    lookups: AtomicUsize,
}

impl MapSecretProvider {
    fn empty() -> Self {
        Self::from_entries(&[])
    }

    fn from_entries(entries: &[(&str, &str)]) -> Self {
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
impl SecretProvider for MapSecretProvider {
    async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self.secrets.get(secret_ref).cloned())
    }
}

struct SlowOutboundPolicy {
    delay: Duration,
}

#[async_trait::async_trait]
impl OutboundPolicy for SlowOutboundPolicy {
    async fn check_url(
        &self,
        _url: &url::Url,
        _ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        tokio::time::sleep(self.delay).await;
        Ok(())
    }
}

struct SentinelListener {
    addr: SocketAddr,
    accept_count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl SentinelListener {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sentinel TCP listener");
        let addr = listener.local_addr().expect("sentinel local_addr");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accept_count);
        let task = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        Self {
            addr,
            accept_count,
            task,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn accept_count(&self) -> usize {
        self.accept_count.load(Ordering::SeqCst)
    }
}

impl Drop for SentinelListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("simmock_e2e_{prefix}_{pid}_{seq}"));
        std::fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn assert_bilingual_error(err: &BilingualError, expected_code: &str) {
    assert_eq!(
        err.code, expected_code,
        "unexpected error code: got `{}` (zh=`{}`, en=`{}`)",
        err.code, err.zh, err.en
    );
    assert!(!err.zh.trim().is_empty(), "Chinese error text must be non-empty");
    assert!(!err.en.trim().is_empty(), "English error text must be non-empty");
    assert!(
        err.en.is_ascii(),
        "English error text must be pure ASCII, got: `{}`",
        err.en
    );
}

fn sqlite_ds(key: &str, database_name: &str) -> DataSourceSpec {
    DataSourceSpec {
        key: key.to_owned(),
        name: format!("SQLite {key}"),
        scope: EnvironmentScope::Local,
        managed_by_server: false,
        db_type: DataSourceType::Sqlite,
        host: String::new(),
        port: None,
        database_name: database_name.to_owned(),
        username: String::new(),
        secret_ref: None,
        is_enabled: true,
    }
}

fn network_ds(
    key: &str,
    db_type: DataSourceType,
    host: &str,
    port: u16,
    database_name: &str,
    username: &str,
    secret_ref: Option<&str>,
) -> DataSourceSpec {
    DataSourceSpec {
        key: key.to_owned(),
        name: format!("{db_type:?} {key}"),
        scope: EnvironmentScope::Local,
        managed_by_server: false,
        db_type,
        host: host.to_owned(),
        port: Some(port),
        database_name: database_name.to_owned(),
        username: username.to_owned(),
        secret_ref: secret_ref.map(str::to_owned),
        is_enabled: true,
    }
}

fn sql_op(
    key: &str,
    datasource_key: &str,
    sql_text: &str,
    is_write: bool,
    max_rows: Option<u32>,
    capture_rules: Vec<CaptureRuleSpec>,
) -> BankOperationSpec {
    BankOperationSpec {
        key: key.to_owned(),
        name: format!("SQL {key}"),
        op_type: BankOperationType::DbQuery,
        datasource_key: datasource_key.to_owned(),
        sql_text: Some(sql_text.to_owned()),
        redis_command: None,
        redis_args: None,
        http_config: None,
        timeout_ms: 5_000,
        max_rows,
        is_write,
        capture_rules,
    }
}

fn redis_op(
    key: &str,
    datasource_key: &str,
    command: &str,
    args: &[&str],
    is_write: bool,
    capture_rules: Vec<CaptureRuleSpec>,
) -> BankOperationSpec {
    BankOperationSpec {
        key: key.to_owned(),
        name: format!("Redis {key}"),
        op_type: BankOperationType::RedisCmd,
        datasource_key: datasource_key.to_owned(),
        sql_text: None,
        redis_command: Some(command.to_owned()),
        redis_args: Some(args.iter().map(|s| (*s).to_owned()).collect()),
        http_config: None,
        timeout_ms: 5_000,
        max_rows: None,
        is_write,
        capture_rules,
    }
}

// ---------------------------------------------------------------------------
// Self-contained in-process TCP RESP2 server for deterministic Redis E2E
// ---------------------------------------------------------------------------

struct ActiveClientGuard(Arc<AtomicUsize>);

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct RespStore {
    strings: HashMap<(i64, String), Vec<u8>>,
    lists: HashMap<(i64, String), Vec<Vec<u8>>>,
    hashes: HashMap<(i64, String), BTreeMap<String, Vec<u8>>>,
}

struct InProcessResp2Server {
    addr: SocketAddr,
    store: Arc<Mutex<RespStore>>,
    connection_count: Arc<AtomicUsize>,
    active_clients: Arc<AtomicUsize>,
    disconnect_tx: broadcast::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for InProcessResp2Server {
    fn drop(&mut self) {
        let _ = self.disconnect_tx.send(());
        self.task.abort();
    }
}

impl InProcessResp2Server {
    async fn start(expected_user: Option<&str>, expected_password: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind in-process RESP2 server");
        let addr = listener.local_addr().expect("RESP2 server local_addr");
        let store = Arc::new(Mutex::new(RespStore::default()));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let active_clients = Arc::new(AtomicUsize::new(0));
        let (disconnect_tx, _) = broadcast::channel(16);
        let expected_user = expected_user.map(str::to_owned);
        let expected_password = expected_password.map(str::to_owned);

        let store_clone = Arc::clone(&store);
        let conn_clone = Arc::clone(&connection_count);
        let active_clone = Arc::clone(&active_clients);
        let tx_clone = disconnect_tx.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                conn_clone.fetch_add(1, Ordering::SeqCst);
                active_clone.fetch_add(1, Ordering::SeqCst);
                let active_guard = ActiveClientGuard(Arc::clone(&active_clone));
                let st = Arc::clone(&store_clone);
                let user = expected_user.clone();
                let pass = expected_password.clone();
                let rx = tx_clone.subscribe();
                tokio::spawn(async move {
                    let _guard = active_guard;
                    let _ = handle_resp_client(stream, st, user, pass, rx).await;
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

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    async fn seed_raw_bytes(&self, db: i64, key: &str, bytes: Vec<u8>) {
        let mut guard = self.store.lock().await;
        guard.strings.insert((db, key.to_owned()), bytes);
    }

    async fn drop_active_connections(&self) {
        let _ = self.disconnect_tx.send(());
        for _ in 0..250 {
            if self.active_clients.load(Ordering::SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Allow loopback TCP FIN/EOF propagation to client multiplexer tasks.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_crlf_line(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
}

async fn read_resp_frame(
    reader: &mut BufReader<TcpStream>,
) -> std::io::Result<Option<Vec<Vec<u8>>>> {
    let Some(header) = read_crlf_line(reader).await? else {
        return Ok(None);
    };
    let Some(count_str) = header.strip_prefix('*') else {
        return Ok(None);
    };
    let count: usize = count_str.parse().unwrap_or(0);
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(len_line) = read_crlf_line(reader).await? else {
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

async fn write_bulk_string(writer: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    let header = format!("${}\r\n", bytes.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.write_all(b"\r\n").await
}

async fn handle_resp_client(
    stream: TcpStream,
    store: Arc<Mutex<RespStore>>,
    expected_user: Option<String>,
    expected_password: Option<String>,
    mut disconnect_rx: broadcast::Receiver<()>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut authed = expected_password.is_none();
    let mut current_db: i64 = 0;

    loop {
        let maybe_parts = tokio::select! {
            res = read_resp_frame(&mut reader) => res?,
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
                // Intentionally echo the received password so connector secret scrubbing is exercised.
                let err_msg = format!("-ERR invalid auth password={given_pass}\r\n");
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
                    write_bulk_string(writer, msg).await?;
                } else {
                    writer.write_all(b"+PONG\r\n").await?;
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
                    if key == "__echo_secret__" {
                        let echoed = expected_password.as_deref().unwrap_or("none");
                        let err_msg = format!("-ERR backend failure secret={echoed}\r\n");
                        writer.write_all(err_msg.as_bytes()).await?;
                    } else {
                        let guard = store.lock().await;
                        if let Some(val) = guard.strings.get(&(current_db, key)) {
                            write_bulk_string(writer, val).await?;
                        } else {
                            writer.write_all(b"$-1\r\n").await?;
                        }
                    }
                } else {
                    writer
                        .write_all(b"-ERR wrong number of arguments for 'get'\r\n")
                        .await?;
                }
            }
            "RPUSH" => {
                if args.len() >= 2 {
                    let key = String::from_utf8_lossy(&args[0]).into_owned();
                    let mut guard = store.lock().await;
                    let entry = guard.lists.entry((current_db, key)).or_default();
                    for item in &args[1..] {
                        entry.push(item.clone());
                    }
                    let reply = format!(":{}\r\n", entry.len());
                    writer.write_all(reply.as_bytes()).await?;
                } else {
                    writer
                        .write_all(b"-ERR wrong number of arguments for 'rpush'\r\n")
                        .await?;
                }
            }
            "LRANGE" => {
                if args.len() == 3 {
                    let key = String::from_utf8_lossy(&args[0]).into_owned();
                    let start: isize = String::from_utf8_lossy(&args[1]).parse().unwrap_or(0);
                    let stop: isize = String::from_utf8_lossy(&args[2]).parse().unwrap_or(-1);
                    let guard = store.lock().await;
                    let slice = guard
                        .lists
                        .get(&(current_db, key))
                        .map(|list| {
                            let len = list.len() as isize;
                            if len == 0 {
                                return Vec::new();
                            }
                            let norm_start = if start < 0 {
                                (len + start).max(0)
                            } else {
                                start.min(len)
                            };
                            let norm_stop = if stop < 0 {
                                len + stop
                            } else {
                                stop.min(len - 1)
                            };
                            if norm_start > norm_stop || norm_start >= len {
                                Vec::new()
                            } else {
                                list[(norm_start as usize)..=(norm_stop as usize)].to_vec()
                            }
                        })
                        .unwrap_or_default();
                    let header = format!("*{}\r\n", slice.len());
                    writer.write_all(header.as_bytes()).await?;
                    for item in &slice {
                        write_bulk_string(writer, item).await?;
                    }
                } else {
                    writer
                        .write_all(b"-ERR wrong number of arguments for 'lrange'\r\n")
                        .await?;
                }
            }
            "HSET" => {
                if args.len() >= 3 && (args.len() - 1) % 2 == 0 {
                    let key = String::from_utf8_lossy(&args[0]).into_owned();
                    let mut guard = store.lock().await;
                    let entry = guard.hashes.entry((current_db, key)).or_default();
                    let mut inserted = 0usize;
                    let (chunks, _) = args[1..].as_chunks::<2>();
                    for [raw_field, raw_val] in chunks {
                        let field = String::from_utf8_lossy(raw_field).into_owned();
                        if entry.insert(field, raw_val.clone()).is_none() {
                            inserted += 1;
                        }
                    }
                    let reply = format!(":{inserted}\r\n");
                    writer.write_all(reply.as_bytes()).await?;
                } else {
                    writer
                        .write_all(b"-ERR wrong number of arguments for 'hset'\r\n")
                        .await?;
                }
            }
            "HGETALL" => {
                if let Some(raw_key) = args.first() {
                    let key = String::from_utf8_lossy(raw_key).into_owned();
                    let guard = store.lock().await;
                    let pairs: Vec<(String, Vec<u8>)> = guard
                        .hashes
                        .get(&(current_db, key))
                        .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                        .unwrap_or_default();
                    let header = format!("*{}\r\n", pairs.len() * 2);
                    writer.write_all(header.as_bytes()).await?;
                    for (field, val) in &pairs {
                        write_bulk_string(writer, field.as_bytes()).await?;
                        write_bulk_string(writer, val).await?;
                    }
                } else {
                    writer
                        .write_all(b"-ERR wrong number of arguments for 'hgetall'\r\n")
                        .await?;
                }
            }
            _ => {
                let err_msg = format!("-ERR unknown command '{cmd}'\r\n");
                writer.write_all(err_msg.as_bytes()).await?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Optional ephemeral real `redis-server` subprocess guard (skips if absent)
// ---------------------------------------------------------------------------

struct EphemeralRedisServer {
    port: u16,
    child: Child,
}

impl EphemeralRedisServer {
    async fn try_spawn(password: &str) -> Option<Self> {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let port = probe.local_addr().ok()?.port();
        drop(probe);

        let spawn_res = Command::new("redis-server")
            .args([
                "--bind",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--save",
                "",
                "--appendonly",
                "no",
                "--requirepass",
                password,
                "--loglevel",
                "warning",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        let child = match spawn_res {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "[bank_connectors_e2e] skipping optional live redis-server smoke check: {err}"
                );
                return None;
            }
        };
        let mut server = Self { port, child };

        let addr = format!("127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_status)) = server.child.try_wait() {
                eprintln!(
                    "[bank_connectors_e2e] skipping optional live redis-server smoke check: process exited early"
                );
                return None;
            }
            if TcpStream::connect(&addr).await.is_ok()
                && matches!(server.child.try_wait(), Ok(None))
            {
                return Some(server);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        eprintln!(
            "[bank_connectors_e2e] skipping optional live redis-server smoke check: timed out waiting for port {port}"
        );
        None
    }
}

impl Drop for EphemeralRedisServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// 1. SQLite End-to-End Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sqlite_memory_crud_pool_reuse_isolation_capture_health_and_close() {
    let config = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    );
    let manager = BankConnectorManager::new(config);

    let ds_alpha = sqlite_ds("sqlite_mem_alpha", ":memory:");
    let ds_beta = sqlite_ds("sqlite_mem_beta", ":memory:");

    // Create table with is_write = true
    let create_op = sql_op(
        "create_orders",
        &ds_alpha.key,
        "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, customer TEXT NOT NULL, status TEXT NOT NULL, amount REAL NOT NULL)",
        true,
        None,
        vec![],
    );
    let create_res = manager
        .execute_operation(&ds_alpha, &create_op, &json!({}), &[])
        .await
        .expect("CREATE TABLE should succeed");
    assert_eq!(create_res.operation_key, "create_orders");
    assert_eq!(create_res.datasource_key, "sqlite_mem_alpha");
    assert_eq!(create_res.op_type, BankOperationType::DbQuery);
    assert!(create_res.sql.is_some());

    // Parameterized INSERT via ${vars.*} + CaptureRuleSpec on $.affected_rows
    let insert_op = sql_op(
        "insert_order",
        &ds_alpha.key,
        "INSERT INTO orders (customer, status, amount) VALUES (${vars.customer}, ${vars.status}, ${vars.amount})",
        true,
        None,
        vec![
            CaptureRuleSpec {
                var: "rows_written".to_owned(),
                path: "$.affected_rows".to_owned(),
                regex: None,
                target_set_slug: None,
            },
            CaptureRuleSpec {
                var: "inserted_id".to_owned(),
                path: "$.last_insert_id".to_owned(),
                regex: None,
                target_set_slug: None,
            },
        ],
    );
    let first_insert = manager
        .execute_operation(
            &ds_alpha,
            &insert_op,
            &json!({ "vars": { "customer": "alice", "status": "paid", "amount": 199.5 } }),
            &[],
        )
        .await
        .expect("first parameterized INSERT should succeed");
    let first_sql = first_insert.sql.as_ref().expect("SQL result present");
    assert_eq!(first_sql.affected_rows, 1);
    assert_eq!(first_sql.last_insert_id, Some(1));
    assert_eq!(first_insert.captured_vars.get("rows_written"), Some(&json!(1)));
    assert_eq!(first_insert.captured_vars.get("inserted_id"), Some(&json!(1)));

    // Second INSERT proves pool reuse across calls on the same :memory: datasource
    let second_insert = manager
        .execute_operation(
            &ds_alpha,
            &insert_op,
            &json!({ "vars": { "customer": "bob", "status": "pending", "amount": 42.0 } }),
            &[],
        )
        .await
        .expect("second parameterized INSERT on reused :memory: pool should succeed");
    assert_eq!(
        second_insert.sql.as_ref().expect("SQL result").last_insert_id,
        Some(2)
    );

    // SELECT with is_write = false and CaptureRuleSpec extracting $.rows[0].status
    let select_op = sql_op(
        "query_alice_order",
        &ds_alpha.key,
        "SELECT id, customer, status, amount FROM orders WHERE customer = ${vars.customer}",
        false,
        None,
        vec![
            CaptureRuleSpec {
                var: "order_status".to_owned(),
                path: "$.rows[0].status".to_owned(),
                regex: None,
                target_set_slug: None,
            },
            CaptureRuleSpec {
                var: "order_amount".to_owned(),
                path: "$.rows[0].amount".to_owned(),
                regex: None,
                target_set_slug: None,
            },
        ],
    );
    let select_res = manager
        .execute_operation(
            &ds_alpha,
            &select_op,
            &json!({ "vars": { "customer": "alice" } }),
            &[],
        )
        .await
        .expect("SELECT should succeed");
    let select_sql = select_res.sql.as_ref().expect("SQL result");
    assert_eq!(select_sql.row_count, 1);
    assert!(!select_sql.truncated);
    assert_eq!(select_res.captured_vars.get("order_status"), Some(&json!("paid")));
    assert_eq!(select_res.captured_vars.get("order_amount"), Some(&json!(199.5)));

    // Authorized UPDATE (is_write = true) + re-query verifying mutated status
    let update_op = sql_op(
        "update_alice_order",
        &ds_alpha.key,
        "UPDATE orders SET status = ${vars.status} WHERE customer = ${vars.customer}",
        true,
        None,
        vec![CaptureRuleSpec {
            var: "updated_rows".to_owned(),
            path: "$.affected_rows".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let update_res = manager
        .execute_operation(
            &ds_alpha,
            &update_op,
            &json!({ "vars": { "customer": "alice", "status": "shipped" } }),
            &[],
        )
        .await
        .expect("authorized UPDATE should succeed");
    assert_eq!(update_res.sql.as_ref().expect("SQL result").affected_rows, 1);
    assert_eq!(update_res.captured_vars.get("updated_rows"), Some(&json!(1)));

    let requery_res = manager
        .execute_operation(
            &ds_alpha,
            &select_op,
            &json!({ "vars": { "customer": "alice" } }),
            &[],
        )
        .await
        .expect("re-query after UPDATE should succeed");
    assert_eq!(
        requery_res.captured_vars.get("order_status"),
        Some(&json!("shipped"))
    );

    // Authorized DELETE (is_write = true) + verify remaining row count drops cleanly from 2 to 1
    let delete_op = sql_op(
        "delete_bob_order",
        &ds_alpha.key,
        "DELETE FROM orders WHERE customer = ${vars.customer}",
        true,
        None,
        vec![CaptureRuleSpec {
            var: "deleted_rows".to_owned(),
            path: "$.affected_rows".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let delete_res = manager
        .execute_operation(
            &ds_alpha,
            &delete_op,
            &json!({ "vars": { "customer": "bob" } }),
            &[],
        )
        .await
        .expect("authorized DELETE should succeed");
    assert_eq!(delete_res.sql.as_ref().expect("SQL result").affected_rows, 1);
    assert_eq!(delete_res.captured_vars.get("deleted_rows"), Some(&json!(1)));

    let count_op = sql_op(
        "count_remaining_orders",
        &ds_alpha.key,
        "SELECT COUNT(*) AS cnt FROM orders",
        false,
        None,
        vec![CaptureRuleSpec {
            var: "remaining_rows".to_owned(),
            path: "$.rows[0].cnt".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let count_res = manager
        .execute_operation(&ds_alpha, &count_op, &json!({}), &[])
        .await
        .expect("COUNT query after DELETE should succeed");
    assert_eq!(count_res.captured_vars.get("remaining_rows"), Some(&json!(1)));

    // Second :memory: datasource MUST be strictly isolated (no `orders` table)
    let beta_query = sql_op(
        "probe_beta_isolation",
        &ds_beta.key,
        "SELECT id FROM orders",
        false,
        None,
        vec![],
    );
    let beta_err = manager
        .execute_operation(&ds_beta, &beta_query, &json!({}), &[])
        .await
        .expect_err("second :memory: datasource must not see first datasource's tables");
    assert_bilingual_error(&beta_err, "runner.db_query_failed");

    // Health probe via test_connection
    let health = manager
        .test_connection(&ds_alpha)
        .await
        .expect("SQLite test_connection should succeed");
    assert_eq!(health.datasource_key, ds_alpha.key);
    assert_eq!(health.db_type, DataSourceType::Sqlite);
    assert!(health.ok);
    assert!(health.latency_ms >= 0.0);

    // close_all drains pools cleanly and allows fresh reconnection afterwards
    manager.close_all().await;
    let health_after_close = manager
        .test_connection(&ds_alpha)
        .await
        .expect("SQLite test_connection after close_all should reconnect cleanly");
    assert!(health_after_close.ok);
    assert!(health_after_close.latency_ms >= 0.0);

    // Confirm old :memory: state was dropped when pool was closed
    let post_close_err = manager
        .execute_operation(&ds_alpha, &select_op, &json!({ "vars": { "customer": "alice" } }), &[])
        .await
        .expect_err("closed :memory: pool must not retain prior ephemeral table");
    assert_bilingual_error(&post_close_err, "runner.db_query_failed");

    manager.close_all().await;
}

#[tokio::test]
async fn sqlite_sql_injection_immunity_and_readonly_lexical_gates() {
    let secrets = Arc::new(MapSecretProvider::empty());
    let config = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::clone(&secrets) as Arc<dyn SecretProvider>,
    );
    let manager = BankConnectorManager::new(config);

    let ds = sqlite_ds("sqlite_guard_db", ":memory:");

    // Seed table with 2 rows
    for (key, sql) in [
        (
            "ddl",
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT NOT NULL, status TEXT NOT NULL)",
        ),
        ("seed_a", "INSERT INTO orders (id, customer, status) VALUES (1, 'alice', 'paid')"),
        ("seed_b", "INSERT INTO orders (id, customer, status) VALUES (2, 'bob', 'shipped')"),
    ] {
        manager
            .execute_operation(&ds, &sql_op(key, &ds.key, sql, true, None, vec![]), &json!({}), &[])
            .await
            .expect("seed operation should succeed");
    }

    // 1. SQL injection immunity: malicious ${vars.user} binds strictly as parameter
    let lookup_op = sql_op(
        "lookup_user",
        &ds.key,
        "SELECT id, customer, status FROM orders WHERE customer = ${vars.user}",
        false,
        None,
        vec![],
    );
    let injection_res = manager
        .execute_operation(
            &ds,
            &lookup_op,
            &json!({ "vars": { "user": "admin' OR '1'='1; DROP TABLE orders --" } }),
            &[],
        )
        .await
        .expect("parameterized query with SQLi payload should execute safely");
    let injection_sql = injection_res.sql.as_ref().expect("SQL result");
    assert_eq!(injection_sql.row_count, 0);
    assert!(injection_sql.rows.is_empty());

    // 2. Read-only lexical gate rejects DELETE, writable CTE, multi-statement, and conditional comments
    // Use a datasource with a missing secret_ref to also prove rejection happens BEFORE secret lookup / DB access!
    let mut gated_ds = ds.clone();
    gated_ds.secret_ref = Some("keychain://should-never-be-looked-up".to_owned());
    let lookups_before = secrets.lookup_count();

    let blocked_cases: &[(&str, &str, &str)] = &[
        (
            "reject_delete",
            "DELETE FROM orders WHERE id = 1",
            "runner.write_not_allowed",
        ),
        (
            "reject_writable_cte",
            "WITH d AS (DELETE FROM orders WHERE id = 1 RETURNING id) SELECT * FROM d",
            "runner.write_not_allowed",
        ),
        (
            "reject_multi_statement",
            "SELECT 1; DROP TABLE orders",
            "runner.sql_multi_statement_forbidden",
        ),
        (
            "reject_mariadb_conditional_comment",
            "SELECT 1 /*M!50000 ; DROP TABLE orders */",
            "runner.sql_compile_failed",
        ),
        (
            "reject_mysql_conditional_comment",
            "SELECT 1 /*!50000 INTO OUTFILE '/tmp/pwn' */",
            "runner.sql_compile_failed",
        ),
    ];

    for (op_key, sql, expected_code) in blocked_cases {
        let op = sql_op(op_key, &gated_ds.key, sql, false, None, vec![]);
        let err = manager
            .execute_operation(&gated_ds, &op, &json!({}), &[])
            .await
            .expect_err(&format!("case `{op_key}` must be rejected"));
        assert_bilingual_error(&err, expected_code);
    }
    assert_eq!(
        secrets.lookup_count(),
        lookups_before,
        "lexical gate must reject BEFORE resolving secrets or touching the DB"
    );

    // 3. Verify orders table is still completely intact with both rows
    let count_op = sql_op(
        "count_orders",
        &ds.key,
        "SELECT COUNT(*) AS cnt FROM orders",
        false,
        None,
        vec![CaptureRuleSpec {
            var: "total_orders".to_owned(),
            path: "$.rows[0].cnt".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let count_res = manager
        .execute_operation(&ds, &count_op, &json!({}), &[])
        .await
        .expect("orders table must remain intact");
    assert_eq!(count_res.captured_vars.get("total_orders"), Some(&json!(2)));

    manager.close_all().await;
}

#[tokio::test]
async fn sqlite_max_rows_streaming_truncation() {
    let config = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    );
    let manager = BankConnectorManager::new(config);
    let ds = sqlite_ds("sqlite_trunc", ":memory:");

    manager
        .execute_operation(
            &ds,
            &sql_op(
                "create_items",
                &ds.key,
                "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",
                true,
                None,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("CREATE TABLE items");

    let insert_op = sql_op(
        "insert_item",
        &ds.key,
        "INSERT INTO items (id, label) VALUES (${vars.id}, ${vars.label})",
        true,
        None,
        vec![],
    );
    for idx in 1..=6 {
        manager
            .execute_operation(
                &ds,
                &insert_op,
                &json!({ "vars": { "id": idx, "label": format!("item-{idx}") } }),
                &[],
            )
            .await
            .expect("INSERT item");
    }

    // Query with max_rows = Some(2) -> row_count == 2, truncated == true
    let truncated_op = sql_op(
        "query_truncated",
        &ds.key,
        "SELECT id, label FROM items ORDER BY id ASC",
        false,
        Some(2),
        vec![],
    );
    let truncated_res = manager
        .execute_operation(&ds, &truncated_op, &json!({}), &[])
        .await
        .expect("truncated SELECT should succeed");
    let truncated_sql = truncated_res.sql.as_ref().expect("SQL result");
    assert_eq!(truncated_sql.row_count, 2);
    assert_eq!(truncated_sql.rows.len(), 2);
    assert!(truncated_sql.truncated);
    assert_eq!(truncated_sql.rows[0].get("id"), Some(&json!(1)));
    assert_eq!(truncated_sql.rows[1].get("id"), Some(&json!(2)));

    // Query with max_rows = Some(10) -> all 6 rows, truncated == false
    let full_op = sql_op(
        "query_full",
        &ds.key,
        "SELECT id, label FROM items ORDER BY id ASC",
        false,
        Some(10),
        vec![],
    );
    let full_res = manager
        .execute_operation(&ds, &full_op, &json!({}), &[])
        .await
        .expect("full SELECT should succeed");
    let full_sql = full_res.sql.as_ref().expect("SQL result");
    assert_eq!(full_sql.row_count, 6);
    assert!(!full_sql.truncated);

    manager.close_all().await;
}

#[tokio::test]
async fn sqlite_disk_file_and_sqlite_root_containment_security() {
    let temp = TempDirGuard::create("sqlite_root");
    let sqlite_root = temp.path().join("workspace_root");
    let nested_dir = sqlite_root.join("data");
    let outside_dir = temp.path().join("outside");
    std::fs::create_dir_all(&nested_dir).expect("create nested sqlite dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let build_manager = || {
        let config = BankConnectorConfig::new(
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(MapSecretProvider::empty()),
        )
        .with_sqlite_root(Some(sqlite_root.clone()));
        BankConnectorManager::new(config)
    };

    let manager = build_manager();

    // 1. Valid relative file path under sqlite_root succeeds & persists to disk
    let valid_ds = sqlite_ds("sqlite_disk_valid", "data/orders.sqlite");
    manager
        .execute_operation(
            &valid_ds,
            &sql_op(
                "create_notes",
                &valid_ds.key,
                "CREATE TABLE notes (k TEXT PRIMARY KEY, body TEXT NOT NULL)",
                true,
                None,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("valid relative SQLite file creation should succeed");
    manager
        .execute_operation(
            &valid_ds,
            &sql_op(
                "insert_note",
                &valid_ds.key,
                "INSERT INTO notes (k, body) VALUES (${vars.k}, ${vars.body})",
                true,
                None,
                vec![],
            ),
            &json!({ "vars": { "k": "greeting", "body": "persisted-on-disk" } }),
            &[],
        )
        .await
        .expect("disk INSERT should succeed");
    manager.close_all().await;

    assert!(
        nested_dir.join("orders.sqlite").exists(),
        "SQLite database file must be created inside sqlite_root"
    );

    // Reopen with a brand-new manager to verify disk persistence
    let reopened = build_manager();
    let persisted = reopened
        .execute_operation(
            &valid_ds,
            &sql_op(
                "read_note",
                &valid_ds.key,
                "SELECT body FROM notes WHERE k = ${vars.k}",
                false,
                None,
                vec![CaptureRuleSpec {
                    var: "saved_body".to_owned(),
                    path: "$.rows[0].body".to_owned(),
                    regex: None,
                    target_set_slug: None,
                }],
            ),
            &json!({ "vars": { "k": "greeting" } }),
            &[],
        )
        .await
        .expect("disk SELECT on reopened manager should succeed");
    assert_eq!(
        persisted.captured_vars.get("saved_body"),
        Some(&json!("persisted-on-disk"))
    );

    // 2. Traversal ../outside.db rejected with runner.invalid_datasource
    let traversal_ds = sqlite_ds("sqlite_traversal", "../outside/escape.db");
    let traversal_err = reopened
        .execute_operation(
            &traversal_ds,
            &sql_op("probe_traversal", &traversal_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("path traversal ../outside/escape.db must fail");
    assert_bilingual_error(&traversal_err, "runner.invalid_datasource");

    // 3. Absolute path rejected with runner.invalid_datasource
    let abs_target = outside_dir.join("absolute.db");
    let abs_ds = sqlite_ds("sqlite_abs", abs_target.to_str().expect("utf8 path"));
    let abs_err = reopened
        .execute_operation(
            &abs_ds,
            &sql_op("probe_abs", &abs_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("absolute path under sqlite_root must fail");
    assert_bilingual_error(&abs_err, "runner.invalid_datasource");

    // 4. Symlink pointing outside sqlite_root rejected with runner.invalid_datasource
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_file = outside_dir.join("real_outside.db");
        std::fs::write(&outside_file, b"").expect("touch outside file");
        let file_symlink = sqlite_root.join("escape_file_link.db");
        symlink(&outside_file, &file_symlink).expect("create file symlink");

        let file_sym_ds = sqlite_ds("sqlite_file_symlink", "escape_file_link.db");
        let file_sym_err = reopened
            .execute_operation(
                &file_sym_ds,
                &sql_op("probe_file_sym", &file_sym_ds.key, "SELECT 1", false, None, vec![]),
                &json!({}),
                &[],
            )
            .await
            .expect_err("file symlink escaping sqlite_root must fail");
        assert_bilingual_error(&file_sym_err, "runner.invalid_datasource");

        let dir_symlink = sqlite_root.join("escape_dir_link");
        symlink(&outside_dir, &dir_symlink).expect("create directory symlink");
        let dir_sym_ds = sqlite_ds("sqlite_dir_symlink", "escape_dir_link/new_outside.db");
        let dir_sym_err = reopened
            .execute_operation(
                &dir_sym_ds,
                &sql_op("probe_dir_sym", &dir_sym_ds.key, "SELECT 1", false, None, vec![]),
                &json!({}),
                &[],
            )
            .await
            .expect_err("directory symlink escaping sqlite_root must fail");
        assert_bilingual_error(&dir_sym_err, "runner.invalid_datasource");
    }

    reopened.close_all().await;
}

// ---------------------------------------------------------------------------
// 2. Redis End-to-End Tests (In-Process TCP RESP2 + Optional Live redis-server)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn redis_inprocess_resp2_full_lifecycle_guards_binary_scrubbing_and_recovery() {
    let secret = "r3d1s#Sup3rS3cr3t!99";
    let wrong_secret = "Wr0ng#Pass%20Word!";
    let server = InProcessResp2Server::start(None, Some(secret)).await;

    let secrets = Arc::new(MapSecretProvider::from_entries(&[
        ("keychain://redis-main", secret),
        ("keychain://redis-wrong", wrong_secret),
    ]));
    let manager = BankConnectorManager::new(BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        secrets,
    ));

    let ds = network_ds(
        "redis_local",
        DataSourceType::Redis,
        "127.0.0.1",
        server.port(),
        "3",
        "",
        Some("keychain://redis-main"),
    );

    // 1. test_connection exercises AUTH + SELECT 3 + PING
    let health = manager
        .test_connection(&ds)
        .await
        .expect("Redis test_connection should succeed");
    assert_eq!(health.datasource_key, "redis_local");
    assert_eq!(health.db_type, DataSourceType::Redis);
    assert!(health.ok);
    assert!(health.latency_ms >= 0.0);
    assert_eq!(server.connection_count(), 1);

    // 2. Read-only gate (is_write = false) blocks write/admin commands BEFORE dialing
    let sentinel = SentinelListener::start().await;
    let sentinel_ds = network_ds(
        "redis_sentinel_guard",
        DataSourceType::Redis,
        "127.0.0.1",
        sentinel.port(),
        "0",
        "",
        None,
    );
    let sentinel_manager = BankConnectorManager::new(BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    ));
    let blocked_cmds: &[(&str, &str, &[&str])] = &[
        ("block_set", "SET", &["k", "val"]),
        ("block_flushdb", "FLUSHDB", &[]),
        ("block_object_help", "OBJECT", &["HELP"]),
        ("block_memory_purge", "MEMORY", &["PURGE"]),
    ];
    for (op_key, cmd, args) in blocked_cmds {
        let op = redis_op(op_key, &sentinel_ds.key, cmd, args, false, vec![]);
        let err = sentinel_manager
            .execute_operation(&sentinel_ds, &op, &json!({}), &[])
            .await
            .expect_err(&format!("read-only mode must block Redis `{cmd}`"));
        assert_bilingual_error(&err, "runner.write_not_allowed");
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        sentinel.accept_count(),
        0,
        "blocked Redis commands must never open a TCP connection"
    );

    // 3. Templated SET (is_write = true) + GET + CaptureRuleSpec $.value + SELECT DB isolation
    let set_op = redis_op(
        "set_order",
        &ds.key,
        "SET",
        &["order:${vars.order_id}", "confirmed-${vars.tier}"],
        true,
        vec![],
    );
    let set_res = manager
        .execute_operation(
            &ds,
            &set_op,
            &json!({ "vars": { "order_id": "ORD-7788", "tier": "vip" } }),
            &[],
        )
        .await
        .expect("authorized Redis SET should succeed");
    assert_eq!(set_res.redis.as_ref().expect("redis result").value, json!("OK"));
    assert_eq!(
        server.connection_count(),
        1,
        "cached Redis multiplexed handle must be reused"
    );

    let get_op = redis_op(
        "get_order",
        &ds.key,
        "GET",
        &["order:${vars.order_id}"],
        false,
        vec![CaptureRuleSpec {
            var: "order_state".to_owned(),
            path: "$.value".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let get_res = manager
        .execute_operation(
            &ds,
            &get_op,
            &json!({ "vars": { "order_id": "ORD-7788" } }),
            &[],
        )
        .await
        .expect("Redis GET should succeed");
    assert_eq!(
        get_res.redis.as_ref().expect("redis result").value,
        json!("confirmed-vip")
    );
    assert_eq!(
        get_res.captured_vars.get("order_state"),
        Some(&json!("confirmed-vip"))
    );

    // Prove SELECT 3 took effect: a key seeded in DB 0 must not be visible in DB 3
    server.seed_raw_bytes(0, "only_in_db_zero", b"zero".to_vec()).await;
    let db_isolation_res = manager
        .execute_operation(
            &ds,
            &redis_op("check_db0_key", &ds.key, "GET", &["only_in_db_zero"], false, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect("GET missing key in DB 3 should return null");
    assert_eq!(
        db_isolation_res.redis.as_ref().expect("redis result").value,
        Value::Null
    );

    // 4. LRANGE + non-UTF-8 binary base64: decoding + capture rule
    manager
        .execute_operation(
            &ds,
            &redis_op(
                "rpush_events",
                &ds.key,
                "RPUSH",
                &["events", "alpha", "beta", "gamma"],
                true,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("RPUSH should succeed");
    let lrange_res = manager
        .execute_operation(
            &ds,
            &redis_op(
                "lrange_events",
                &ds.key,
                "LRANGE",
                &["events", "0", "-1"],
                false,
                vec![CaptureRuleSpec {
                    var: "second_event".to_owned(),
                    path: "$.value[1]".to_owned(),
                    regex: None,
                    target_set_slug: None,
                }],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("LRANGE should succeed");
    assert_eq!(
        lrange_res.redis.as_ref().expect("redis result").value,
        json!(["alpha", "beta", "gamma"])
    );
    assert_eq!(lrange_res.captured_vars.get("second_event"), Some(&json!("beta")));

    let raw_bin = vec![0xFF_u8, 0x00, 0xFE, 0x42];
    server.seed_raw_bytes(3, "bin:blob", raw_bin.clone()).await;
    let expected_b64 = format!("base64:{}", BASE64_STANDARD.encode(&raw_bin));
    let bin_res = manager
        .execute_operation(
            &ds,
            &redis_op(
                "get_binary",
                &ds.key,
                "GET",
                &["bin:blob"],
                false,
                vec![CaptureRuleSpec {
                    var: "encoded_blob".to_owned(),
                    path: "$.value".to_owned(),
                    regex: None,
                    target_set_slug: None,
                }],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("binary GET should succeed");
    assert_eq!(
        bin_res.redis.as_ref().expect("redis result").value,
        json!(expected_b64)
    );
    assert_eq!(
        bin_res.captured_vars.get("encoded_blob"),
        Some(&json!(expected_b64))
    );

    // 5. Secret scrubbing on server errors echoing password (both AUTH error and command error)
    let bad_auth_ds = network_ds(
        "redis_bad_auth",
        DataSourceType::Redis,
        "127.0.0.1",
        server.port(),
        "3",
        "",
        Some("keychain://redis-wrong"),
    );
    let auth_err = manager
        .execute_operation(
            &bad_auth_ds,
            &redis_op("probe_bad_auth", &bad_auth_ds.key, "PING", &[], false, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("wrong Redis password must fail");
    assert_bilingual_error(&auth_err, "runner.redis_failed");
    assert!(
        !auth_err.zh.contains(wrong_secret) && !auth_err.en.contains(wrong_secret),
        "AUTH error must never leak raw password: zh=`{}`, en=`{}`",
        auth_err.zh,
        auth_err.en
    );

    let cmd_err = manager
        .execute_operation(
            &ds,
            &redis_op("trigger_cmd_echo", &ds.key, "GET", &["__echo_secret__"], false, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("server error echoing password must fail");
    assert_bilingual_error(&cmd_err, "runner.redis_failed");
    assert!(
        !cmd_err.zh.contains(secret) && !cmd_err.en.contains(secret),
        "command error must scrub raw password: zh=`{}`, en=`{}`",
        cmd_err.zh,
        cmd_err.en
    );
    assert!(
        cmd_err.zh.contains("[REDACTED]") && cmd_err.en.contains("[REDACTED]"),
        "command error echoing password must contain [REDACTED]: zh=`{}`, en=`{}`",
        cmd_err.zh,
        cmd_err.en
    );

    // 6. Automatic eviction & transparent recovery when server drops an active cached connection
    let conns_before_drop = server.connection_count();
    server.drop_active_connections().await;
    let recovered = manager
        .execute_operation(
            &ds,
            &get_op,
            &json!({ "vars": { "order_id": "ORD-7788" } }),
            &[],
        )
        .await
        .expect("manager must automatically evict dead Redis connection and recover");
    assert_eq!(
        recovered.captured_vars.get("order_state"),
        Some(&json!("confirmed-vip"))
    );
    assert!(
        server.connection_count() > conns_before_drop,
        "recovery must establish a fresh TCP connection"
    );

    // Also verify test_connection recovers after a drop
    let conns_before_ping_drop = server.connection_count();
    server.drop_active_connections().await;
    let ping_recovered = manager
        .test_connection(&ds)
        .await
        .expect("test_connection must recover after connection drop");
    assert!(ping_recovered.ok);
    assert!(server.connection_count() > conns_before_ping_drop);

    manager.close_all().await;
}

#[tokio::test]
async fn redis_optional_live_server_smoke_if_installed() {
    let secret = "SimMockLiveRedis#2026!";
    let Some(live_redis) = EphemeralRedisServer::try_spawn(secret).await else {
        return;
    };

    let secrets = Arc::new(MapSecretProvider::from_entries(&[(
        "keychain://live-redis",
        secret,
    )]));
    let manager = BankConnectorManager::new(BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        secrets,
    ));
    let ds = network_ds(
        "redis_live_ephemeral",
        DataSourceType::Redis,
        "127.0.0.1",
        live_redis.port,
        "2",
        "",
        Some("keychain://live-redis"),
    );

    // Real PING via test_connection
    let health = manager
        .test_connection(&ds)
        .await
        .expect("live redis-server PING should succeed");
    assert!(health.ok);
    assert!(health.latency_ms >= 0.0);

    // SET blocked when is_write = false
    let blocked_set = redis_op(
        "live_blocked_set",
        &ds.key,
        "SET",
        &["simmock:blocked", "nope"],
        false,
        vec![],
    );
    let err = manager
        .execute_operation(&ds, &blocked_set, &json!({}), &[])
        .await
        .expect_err("SET must be blocked in read-only mode");
    assert_bilingual_error(&err, "runner.write_not_allowed");

    // SET allowed when is_write = true + GET with CaptureRuleSpec
    let allowed_set = redis_op(
        "live_set",
        &ds.key,
        "SET",
        &["simmock:live:${vars.item}", "ready"],
        true,
        vec![],
    );
    let set_res = manager
        .execute_operation(&ds, &allowed_set, &json!({ "vars": { "item": "smoke" } }), &[])
        .await
        .expect("live SET should succeed");
    assert_eq!(set_res.redis.as_ref().expect("redis result").value, json!("OK"));

    let get_res = manager
        .execute_operation(
            &ds,
            &redis_op(
                "live_get",
                &ds.key,
                "GET",
                &["simmock:live:${vars.item}"],
                false,
                vec![CaptureRuleSpec {
                    var: "live_val".to_owned(),
                    path: "$.value".to_owned(),
                    regex: None,
                    target_set_slug: None,
                }],
            ),
            &json!({ "vars": { "item": "smoke" } }),
            &[],
        )
        .await
        .expect("live GET should succeed");
    assert_eq!(get_res.captured_vars.get("live_val"), Some(&json!("ready")));

    // HSET + HGETALL against real redis-server
    let hset_res = manager
        .execute_operation(
            &ds,
            &redis_op(
                "live_hset",
                &ds.key,
                "HSET",
                &["simmock:hash", "region", "ap-east", "tier", "pro"],
                true,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("live HSET should succeed");
    assert_eq!(hset_res.redis.as_ref().expect("redis result").value, json!(2));

    let hgetall_res = manager
        .execute_operation(
            &ds,
            &redis_op(
                "live_hgetall",
                &ds.key,
                "HGETALL",
                &["simmock:hash"],
                false,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("live HGETALL should succeed");
    let raw_items = hgetall_res
        .redis
        .as_ref()
        .expect("redis result")
        .value
        .as_array()
        .expect("RESP2 HGETALL returns array of field/value pairs");
    assert_eq!(raw_items.len(), 4);
    let mut pairs = BTreeMap::new();
    let (item_chunks, _) = raw_items.as_chunks::<2>();
    for [raw_k, raw_v] in item_chunks {
        let k = raw_k.as_str().expect("field string").to_owned();
        let val = raw_v.as_str().expect("value string").to_owned();
        pairs.insert(k, val);
    }
    assert_eq!(pairs.get("region").map(String::as_str), Some("ap-east"));
    assert_eq!(pairs.get("tier").map(String::as_str), Some("pro"));

    manager.close_all().await;
}

// ---------------------------------------------------------------------------
// 3. MySQL / PostgreSQL / Redis Security, SSRF Sentinel, Secret & Timeout E2E
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssrf_server_strict_policy_blocks_mysql_postgres_redis_before_tcp_dial() {
    let mysql_sentinel = SentinelListener::start().await;
    let pg_sentinel = SentinelListener::start().await;
    let redis_sentinel = SentinelListener::start().await;

    let manager = BankConnectorManager::new(BankConnectorConfig::new(
        Arc::new(ServerStrictPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    ));

    let mysql_ds = network_ds(
        "ssrf_mysql",
        DataSourceType::Mysql,
        "127.0.0.1",
        mysql_sentinel.port(),
        "app_db",
        "root",
        None,
    );
    let pg_ds = network_ds(
        "ssrf_pg",
        DataSourceType::Postgres,
        "127.0.0.1",
        pg_sentinel.port(),
        "app_db",
        "postgres",
        None,
    );
    let redis_ds = network_ds(
        "ssrf_redis",
        DataSourceType::Redis,
        "127.0.0.1",
        redis_sentinel.port(),
        "0",
        "",
        None,
    );

    // execute_operation blocked pre-dial for all 3 engines
    let mysql_err = manager
        .execute_operation(
            &mysql_ds,
            &sql_op("q_mysql", &mysql_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("ServerStrictPolicy must block MySQL to 127.0.0.1");
    assert_bilingual_error(&mysql_err, "outbound.ssrf_blocked");

    let pg_err = manager
        .execute_operation(
            &pg_ds,
            &sql_op("q_pg", &pg_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("ServerStrictPolicy must block PostgreSQL to 127.0.0.1");
    assert_bilingual_error(&pg_err, "outbound.ssrf_blocked");

    let redis_err = manager
        .execute_operation(
            &redis_ds,
            &redis_op("q_redis", &redis_ds.key, "PING", &[], false, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("ServerStrictPolicy must block Redis to 127.0.0.1");
    assert_bilingual_error(&redis_err, "outbound.ssrf_blocked");

    // test_connection blocked pre-dial for all 3 engines
    for ds in [&mysql_ds, &pg_ds, &redis_ds] {
        let probe_err = manager
            .test_connection(ds)
            .await
            .expect_err("test_connection must also enforce ServerStrictPolicy");
        assert_bilingual_error(&probe_err, "outbound.ssrf_blocked");
    }

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(mysql_sentinel.accept_count(), 0, "MySQL sentinel must see 0 TCP dials");
    assert_eq!(pg_sentinel.accept_count(), 0, "PostgreSQL sentinel must see 0 TCP dials");
    assert_eq!(redis_sentinel.accept_count(), 0, "Redis sentinel must see 0 TCP dials");
}

#[tokio::test]
async fn slow_outbound_policy_triggers_timeout_and_u64_max_clamps_safely() {
    let slow_policy = Arc::new(SlowOutboundPolicy {
        delay: Duration::from_millis(300),
    });
    let manager = BankConnectorManager::new(
        BankConnectorConfig::new(slow_policy, Arc::new(MapSecretProvider::empty()))
            .with_default_timeout_ms(60),
    );

    let mysql_ds = network_ds(
        "slow_mysql",
        DataSourceType::Mysql,
        "127.0.0.1",
        3306,
        "app",
        "root",
        None,
    );
    let pg_ds = network_ds(
        "slow_pg",
        DataSourceType::Postgres,
        "127.0.0.1",
        5432,
        "app",
        "postgres",
        None,
    );
    let redis_ds = network_ds(
        "slow_redis",
        DataSourceType::Redis,
        "127.0.0.1",
        6379,
        "0",
        "",
        None,
    );

    // execute_operation timeout for MySQL, PostgreSQL, and Redis
    let mut mysql_op = sql_op("slow_q_mysql", &mysql_ds.key, "SELECT 1", false, None, vec![]);
    mysql_op.timeout_ms = 50;
    let err_mysql = manager
        .execute_operation(&mysql_ds, &mysql_op, &json!({}), &[])
        .await
        .expect_err("MySQL slow policy must time out");
    assert_bilingual_error(&err_mysql, "runner.timeout");

    let mut pg_op = sql_op("slow_q_pg", &pg_ds.key, "SELECT 1", false, None, vec![]);
    pg_op.timeout_ms = 50;
    let err_pg = manager
        .execute_operation(&pg_ds, &pg_op, &json!({}), &[])
        .await
        .expect_err("PostgreSQL slow policy must time out");
    assert_bilingual_error(&err_pg, "runner.timeout");

    let mut redis_timeout_op = redis_op("slow_q_redis", &redis_ds.key, "PING", &[], false, vec![]);
    redis_timeout_op.timeout_ms = 50;
    let err_redis = manager
        .execute_operation(&redis_ds, &redis_timeout_op, &json!({}), &[])
        .await
        .expect_err("Redis slow policy must time out");
    assert_bilingual_error(&err_redis, "runner.timeout");

    // test_connection timeout for MySQL, PostgreSQL, and Redis
    for ds in [&mysql_ds, &pg_ds, &redis_ds] {
        let probe_err = manager
            .test_connection(ds)
            .await
            .expect_err("test_connection with slow policy must time out");
        assert_bilingual_error(&probe_err, "runner.timeout");
    }

    // timeout_ms = u64::MAX clamps safely without Instant overflow or panic
    assert_eq!(clamp_bank_timeout_ms(u64::MAX, 10_000), MAX_BANK_TIMEOUT_MS);
    let max_cfg = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    )
    .with_default_timeout_ms(u64::MAX);
    assert_eq!(max_cfg.default_timeout_ms(), MAX_BANK_TIMEOUT_MS);

    let max_mgr = BankConnectorManager::new(max_cfg);
    let mem_ds = sqlite_ds("sqlite_max_timeout", ":memory:");
    let mut max_op = sql_op("select_one", &mem_ds.key, "SELECT 1 AS ok", false, None, vec![]);
    max_op.timeout_ms = u64::MAX;
    let ok_res = max_mgr
        .execute_operation(&mem_ds, &max_op, &json!({}), &[])
        .await
        .expect("u64::MAX timeout_ms must clamp cleanly without panic");
    assert_eq!(ok_res.sql.as_ref().expect("SQL result").row_count, 1);
    max_mgr.close_all().await;
}

#[tokio::test]
async fn datasource_guards_type_mismatch_missing_secret_and_pool_cap() {
    let manager = BankConnectorManager::new(BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    ));

    // 1. ds.is_enabled == false -> runner.datasource_disabled
    let mut disabled_ds = sqlite_ds("ds_disabled", ":memory:");
    disabled_ds.is_enabled = false;
    let disabled_exec_err = manager
        .execute_operation(
            &disabled_ds,
            &sql_op("q_disabled", &disabled_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("disabled datasource must fail execute_operation");
    assert_bilingual_error(&disabled_exec_err, "runner.datasource_disabled");
    let disabled_probe_err = manager
        .test_connection(&disabled_ds)
        .await
        .expect_err("disabled datasource must fail test_connection");
    assert_bilingual_error(&disabled_probe_err, "runner.datasource_disabled");

    // 2. managed_by_server == true with <server-managed> -> runner.datasource_server_managed
    let server_managed_ds = DataSourceSpec {
        key: "ds_server_preset".to_owned(),
        name: "Server Managed PG".to_owned(),
        scope: EnvironmentScope::Server,
        managed_by_server: true,
        db_type: DataSourceType::Postgres,
        host: "<server-managed>".to_owned(),
        port: Some(5432),
        database_name: "<server-managed>".to_owned(),
        username: "preset".to_owned(),
        secret_ref: Some("server-preset://pg-main".to_owned()),
        is_enabled: true,
    };
    let managed_exec_err = manager
        .execute_operation(
            &server_managed_ds,
            &sql_op("q_managed", &server_managed_ds.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("server-managed placeholder must fail execute_operation");
    assert_bilingual_error(&managed_exec_err, "runner.datasource_server_managed");
    let managed_probe_err = manager
        .test_connection(&server_managed_ds)
        .await
        .expect_err("server-managed placeholder must fail test_connection");
    assert_bilingual_error(&managed_probe_err, "runner.datasource_server_managed");

    // 3. op_type vs db_type mismatch -> runner.datasource_type_mismatch
    let redis_target = network_ds(
        "redis_mismatch",
        DataSourceType::Redis,
        "127.0.0.1",
        6379,
        "0",
        "",
        None,
    );
    let sql_on_redis = manager
        .execute_operation(
            &redis_target,
            &sql_op("sql_on_redis", &redis_target.key, "SELECT 1", false, None, vec![]),
            &json!({}),
            &[],
        )
        .await
        .expect_err("DbQuery on Redis datasource must fail");
    assert_bilingual_error(&sql_on_redis, "runner.datasource_type_mismatch");

    for sql_ds in [
        sqlite_ds("sqlite_mismatch", ":memory:"),
        network_ds("mysql_mismatch", DataSourceType::Mysql, "127.0.0.1", 3306, "db", "u", None),
        network_ds("pg_mismatch", DataSourceType::Postgres, "127.0.0.1", 5432, "db", "u", None),
    ] {
        let redis_on_sql = manager
            .execute_operation(
                &sql_ds,
                &redis_op("redis_on_sql", &sql_ds.key, "PING", &[], false, vec![]),
                &json!({}),
                &[],
            )
            .await
            .expect_err("RedisCmd on SQL datasource must fail");
        assert_bilingual_error(&redis_on_sql, "runner.datasource_type_mismatch");
    }

    // 4. Missing secret_ref -> runner.secret_not_found
    for ds_with_missing_secret in [
        {
            let mut d = sqlite_ds("missing_sec_sqlite", ":memory:");
            d.secret_ref = Some("keychain://missing-sqlite".to_owned());
            d
        },
        network_ds(
            "missing_sec_mysql",
            DataSourceType::Mysql,
            "127.0.0.1",
            3306,
            "db",
            "user",
            Some("keychain://missing-mysql"),
        ),
        network_ds(
            "missing_sec_pg",
            DataSourceType::Postgres,
            "127.0.0.1",
            5432,
            "db",
            "user",
            Some("keychain://missing-pg"),
        ),
        network_ds(
            "missing_sec_redis",
            DataSourceType::Redis,
            "127.0.0.1",
            6379,
            "0",
            "",
            Some("keychain://missing-redis"),
        ),
    ] {
        let op = if ds_with_missing_secret.db_type == DataSourceType::Redis {
            redis_op("op_missing", &ds_with_missing_secret.key, "PING", &[], false, vec![])
        } else {
            sql_op("op_missing", &ds_with_missing_secret.key, "SELECT 1", false, None, vec![])
        };
        let err = manager
            .execute_operation(&ds_with_missing_secret, &op, &json!({}), &[])
            .await
            .expect_err("missing secret_ref must fail with runner.secret_not_found");
        assert_bilingual_error(&err, "runner.secret_not_found");

        let probe_err = manager
            .test_connection(&ds_with_missing_secret)
            .await
            .expect_err("test_connection with missing secret_ref must fail");
        assert_bilingual_error(&probe_err, "runner.secret_not_found");
    }

    // 5. clamp_pool_max_connections enforces 1..=32 (MAX_BANK_POOL_CONNECTIONS)
    assert_eq!(MAX_BANK_POOL_CONNECTIONS, 32);
    assert_eq!(clamp_pool_max_connections(0), DEFAULT_BANK_POOL_CONNECTIONS);
    assert!((1..=MAX_BANK_POOL_CONNECTIONS).contains(&clamp_pool_max_connections(0)));
    assert_eq!(clamp_pool_max_connections(1), 1);
    assert_eq!(clamp_pool_max_connections(16), 16);
    assert_eq!(clamp_pool_max_connections(32), MAX_BANK_POOL_CONNECTIONS);
    assert_eq!(clamp_pool_max_connections(33), MAX_BANK_POOL_CONNECTIONS);
    assert_eq!(clamp_pool_max_connections(u32::MAX), MAX_BANK_POOL_CONNECTIONS);

    let clamped_high = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    )
    .with_max_connections_per_pool(256);
    assert_eq!(clamped_high.max_connections_per_pool(), MAX_BANK_POOL_CONNECTIONS);

    let clamped_zero = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    )
    .with_max_connections_per_pool(0);
    assert_eq!(
        clamped_zero.max_connections_per_pool(),
        DEFAULT_BANK_POOL_CONNECTIONS
    );
}

#[tokio::test]
async fn e2e_blocks_pg_dollar_ident_bypasses_and_returns_rows_for_write_queries() {
    let config = BankConnectorConfig::new(
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(MapSecretProvider::empty()),
    );
    let manager = BankConnectorManager::new(config);
    let pg_ds = network_ds(
        "pg_guard_check",
        DataSourceType::Postgres,
        "127.0.0.1",
        5432,
        "app",
        "tester",
        None,
    );

    // All PG dollar-in-identifier & escape-string bypass vectors must fail at the safety gate
    // BEFORE any TCP connection is attempted.
    let write_bypass_cases = [
        "WITH c AS (SELECT 1 AS a$b$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $b$",
        "WITH c AS (SELECT 1 AS a$$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $$",
        "SELECT * FROM users AS a$b$ FOR UPDATE -- $b$",
        "WITH c AS (SELECT 1 AS col$e'\\'), d AS (DELETE FROM users RETURNING id) SELECT * FROM d --'",
        "WITH c AS (SELECT 1 AS 测$b$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $b$",
    ];
    for (idx, sql) in write_bypass_cases.iter().enumerate() {
        let op = sql_op(
            &format!("pg_ro_bypass_{idx}"),
            &pg_ds.key,
            sql,
            false,
            None,
            vec![],
        );
        let err = manager
            .execute_operation(&pg_ds, &op, &json!({}), &[])
            .await
            .expect_err(&format!("PG read-only gate must block `{sql}`"));
        assert_bilingual_error(&err, "runner.write_not_allowed");
    }

    let multi_stmt_cases = [
        "SELECT 1 AS a$b$; DROP TABLE users -- $b$",
        "SELECT 1 AS col$e'\\'; DROP TABLE users --'",
        "SELECT 1 AS 测$b$; DROP TABLE users -- $b$",
    ];
    for (idx, sql) in multi_stmt_cases.iter().enumerate() {
        for is_write in [false, true] {
            let op = sql_op(
                &format!("pg_multi_bypass_{idx}_{is_write}"),
                &pg_ds.key,
                sql,
                is_write,
                None,
                vec![],
            );
            let err = manager
                .execute_operation(&pg_ds, &op, &json!({}), &[])
                .await
                .expect_err(&format!(
                    "PG multi-statement gate must block `{sql}` (is_write={is_write})"
                ));
            assert_bilingual_error(&err, "runner.sql_multi_statement_forbidden");
        }
    }

    // End-to-end SQLite row-returning writes (EXPLAIN QUERY PLAN INSERT, PRAGMA table_info, INSERT RETURNING)
    let sqlite = sqlite_ds("sqlite_row_writes", ":memory:");
    let create_op = sql_op(
        "create_t",
        &sqlite.key,
        "CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)",
        true,
        None,
        vec![],
    );
    manager
        .execute_operation(&sqlite, &create_op, &json!({}), &[])
        .await
        .expect("create notes table");

    let explain_res = manager
        .execute_operation(
            &sqlite,
            &sql_op(
                "explain_insert",
                &sqlite.key,
                "EXPLAIN QUERY PLAN INSERT INTO notes (body) SELECT body FROM notes",
                true,
                None,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("EXPLAIN QUERY PLAN INSERT ... SELECT must succeed");
    let explain_sql = explain_res.sql.expect("sql result");
    assert!(explain_sql.row_count >= 1);
    assert_eq!(explain_sql.affected_rows, 0);

    let pragma_res = manager
        .execute_operation(
            &sqlite,
            &sql_op(
                "pragma_info",
                &sqlite.key,
                "PRAGMA table_info(notes)",
                true,
                None,
                vec![],
            ),
            &json!({}),
            &[],
        )
        .await
        .expect("PRAGMA table_info must return column rows");
    let pragma_sql = pragma_res.sql.expect("sql result");
    assert_eq!(pragma_sql.row_count, 2);
    assert_eq!(pragma_sql.affected_rows, 0);

    let returning_res = manager
        .execute_operation(
            &sqlite,
            &sql_op(
                "insert_ret",
                &sqlite.key,
                "INSERT INTO notes (body) VALUES (${vars.body}) RETURNING id, body",
                true,
                None,
                vec![],
            ),
            &json!({ "vars": { "body": "saved" } }),
            &[],
        )
        .await
        .expect("INSERT ... RETURNING must return row");
    let returning_sql = returning_res.sql.expect("sql result");
    assert_eq!(returning_sql.row_count, 1);
    assert_eq!(returning_sql.affected_rows, 1);
    assert_eq!(returning_sql.rows[0].get("id"), Some(&json!(1)));
    assert_eq!(returning_sql.rows[0].get("body"), Some(&json!("saved")));

    manager.close_all().await;
}
