//! End-to-end integration suite for three-phase scenarios, load-test profiles,
//! CSV dataset worker partitioning, lossless cross-worker HDR histogram merge,
//! SLA abort guardrails, DB/Redis main-loop pool capping, and single-machine
//! `>= 10,000 RPS` loopback throughput verification.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use simmock_matcher::{MatchMode, MatchOperator, MatchType};
use simmock_protocol::{
    ApiSpec, AssertionSpec, BankOperationSpec, BankOperationType, BankSpec, BankVariableSetSpec,
    CaptureRuleSpec,
    DataSourceSpec, DataSourceType, DatasetBindingSpec, DatasetSharingMode, EnvVariableSpec,
    EnvironmentScope, EnvironmentSpec, ExampleStub, ExtractRuleSpec, GrpcCallType, GrpcMethodSpec,
    LoadPlanSpec, LoadProfileMode, LoadProfileSpec, LoadReportSource, LoadStageSpec, ProjectMeta,
    ProtocolKind, ScenarioSpec, ScenarioStepKind, ScenarioStepSpec, SimMockProjectEnvelope,
    SlaOperator, SlaRuleSpec, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};
use simmock_runner::error::BilingualError;
use simmock_runner::{
    decode_hdr_histogram_b64, detect_main_bank_ops, histogram_to_latency_summary,
    merge_hdr_histograms_b64, run_load_plan, scenario_report_to_junit_xml, BankConnectorConfig,
    BankConnectorManager, LoadControllerConfig, LoadWorker, LocalLoadWorker, LocalLoadWorkerConfig,
    MetricsTick, MockServerConfig, MockServerHandle, ScenarioExecutor, ScenarioRunConfig,
    SecretProvider, WorkSlice, MAX_BANK_POOL_CONNECTIONS,
};
use simmock_template::{DesktopLocalPolicy, OutboundPolicy};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const ORDER_PROTO: &str = r#"
syntax = "proto3";
package commerce;

message QuoteRequest {
  string sku = 1;
  int32 quantity = 2;
}

message QuoteReply {
  string sku = 1;
  string note = 2;
}

service OrderService {
  rpc GetQuote (QuoteRequest) returns (QuoteReply);
}
"#;

// ---------------------------------------------------------------------------
// Shared Test Helpers
// ---------------------------------------------------------------------------

struct MapSecretProvider {
    entries: HashMap<String, String>,
}

impl MapSecretProvider {
    fn empty() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let entries = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Self { entries }
    }
}

#[async_trait::async_trait]
impl SecretProvider for MapSecretProvider {
    async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
        Ok(self.entries.get(secret_ref).cloned())
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("simmock_scn_load_e2e_{prefix}_{pid}_{seq}"));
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

fn empty_stub(name: &str, status_code: u16, response_body: &str) -> ExampleStub {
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
        response_body: response_body.to_owned(),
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

fn base_api(
    protocol: ProtocolKind,
    method: &str,
    path: &str,
    match_type: MatchType,
    name: &str,
    examples: Vec<ExampleStub>,
) -> ApiSpec {
    ApiSpec {
        protocol,
        directory_path: String::new(),
        method: method.to_owned(),
        path: path.to_owned(),
        match_type,
        priority: 0,
        name: name.to_owned(),
        description: String::new(),
        sort_order: 0,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples,
    }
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

fn sql_op(
    key: &str,
    datasource_key: &str,
    sql_text: &str,
    is_write: bool,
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
        max_rows: None,
        is_write,
        capture_rules,
    }
}

fn bank_step(
    id: &str,
    operation_key: &str,
    assertions: Vec<AssertionSpec>,
) -> ScenarioStepSpec {
    ScenarioStepSpec {
        id: id.to_owned(),
        kind: ScenarioStepKind::BankOp,
        api_key: None,
        operation_key: Some(operation_key.to_owned()),
        operation_set_slug: None,
        override_body: None,
        var_name: None,
        value: None,
        target_set_slug: None,
        delay_ms: None,
        extract: Vec::new(),
        assertions,
    }
}

fn api_step(
    id: &str,
    api_key: &str,
    override_body: Option<&str>,
    extract: Vec<ExtractRuleSpec>,
    assertions: Vec<AssertionSpec>,
) -> ScenarioStepSpec {
    ScenarioStepSpec {
        id: id.to_owned(),
        kind: ScenarioStepKind::ApiCall,
        api_key: Some(api_key.to_owned()),
        operation_key: None,
        operation_set_slug: None,
        override_body: override_body.map(str::to_owned),
        var_name: None,
        value: None,
        target_set_slug: None,
        delay_ms: None,
        extract,
        assertions,
    }
}

fn set_var_step(id: &str, var_name: &str, value: Value) -> ScenarioStepSpec {
    ScenarioStepSpec {
        id: id.to_owned(),
        kind: ScenarioStepKind::SetVar,
        api_key: None,
        operation_key: None,
        operation_set_slug: None,
        override_body: None,
        var_name: Some(var_name.to_owned()),
        value: Some(value),
        target_set_slug: None,
        delay_ms: None,
        extract: Vec::new(),
        assertions: Vec::new(),
    }
}

/// Spawns an ultra-lightweight in-process HTTP/1.1 Keep-Alive loopback server.
async fn spawn_keepalive_http_server(
    status: StatusCode,
    body: &'static [u8],
) -> (u16, Arc<AtomicUsize>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback keep-alive server");
    let port = listener.local_addr().expect("server local_addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let _ = stream.set_nodelay(true);
                    let hits_conn = Arc::clone(&hits_bg);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |_req| {
                            hits_conn.fetch_add(1, Ordering::Relaxed);
                            async move {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(body)))
                                        .expect("static HTTP response"),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (port, hits, stop_tx)
}

/// Spawns a keep-alive loopback server that records the `?id=` query parameter of every request.
async fn spawn_recording_id_server() -> (u16, Arc<StdMutex<Vec<String>>>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind recording loopback server");
    let port = listener.local_addr().expect("server local_addr").port();
    let recorded = Arc::new(StdMutex::new(Vec::<String>::new()));
    let recorded_bg = Arc::clone(&recorded);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let _ = stream.set_nodelay(true);
                    let recorded_conn = Arc::clone(&recorded_bg);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let recorded_req = Arc::clone(&recorded_conn);
                            let id_val = req.uri().query().and_then(|q| {
                                q.split('&')
                                    .find_map(|pair| pair.strip_prefix("id="))
                                    .map(str::to_owned)
                            });
                            async move {
                                if let Some(id) = id_val {
                                    recorded_req.lock().expect("lock recorded ids").push(id);
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                        .expect("valid response"),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (port, recorded, stop_tx)
}

struct LoadScenarioPhases {
    setup: Vec<ScenarioStepSpec>,
    main: Vec<ScenarioStepSpec>,
    teardown: Vec<ScenarioStepSpec>,
}

fn build_http_load_project(
    code: &str,
    base_url: String,
    api_path: &str,
    plan: LoadPlanSpec,
    phases: LoadScenarioPhases,
    bank: BankSpec,
) -> SimMockProjectEnvelope {
    let api = base_api(
        ProtocolKind::Http,
        "GET",
        api_path,
        MatchType::Exact,
        "BenchEndpoint",
        vec![empty_stub("ok", 200, r#"{"ok":true}"#)],
    );
    let scenario = ScenarioSpec {
        id: plan.scenario_id.clone(),
        name: format!("Scenario {}", plan.scenario_id),
        description: String::new(),
        variables: BTreeMap::new(),
        setup_steps: phases.setup,
        main_steps: phases.main,
        teardown_steps: phases.teardown,
    };

    SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_owned(),
        exported_at: "2026-12-05T00:00:00Z".to_owned(),
        project: ProjectMeta {
            code: code.to_owned(),
            name: format!("SimMock {code}"),
            description: String::new(),
            faker_locale: "en_US".to_owned(),
            base_path: String::new(),
            default_port: 0,
            global_headers: BTreeMap::new(),
            upstream_proxy: None,
        },
        directories: Vec::new(),
        environments: vec![EnvironmentSpec {
            slug: plan.target_env_slug.clone(),
            name: plan.target_env_slug.clone(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "BASE_URL".to_owned(),
                default_value: Some(base_url),
                is_secret: false,
                description: String::new(),
            }],
        }],
        apis: vec![api],
        bank,
        scenarios: vec![scenario],
        load_plans: vec![plan],
        assets_manifest: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// E2E Scenario 1: Three-Phase Multi-Protocol (HTTP + GraphQL + gRPC) + SQLite
//                 + Secret Scrubbing + Guaranteed Teardown + JUnit XML
// ---------------------------------------------------------------------------

#[tokio::test]
async fn three_phase_multiproto_sqlite_scenario_e2e_and_junit_xml() {
    let secret_token = "simmock-secret-bearer-token-948271";
    let env_slug = "local-e2e";

    // 1. Configure HTTP, GraphQL, and Unary gRPC APIs on one MockServerHandle port.
    let mut http_authed_stub = empty_stub(
        "order_authed",
        200,
        r#"{"order_id":"${request.path_params.id}","auth_ok":true,"status":"confirmed"}"#,
    );
    http_authed_stub.is_default = false;
    http_authed_stub.match_headers.insert(
        "Authorization".to_owned(),
        json!({ "equalTo": format!("Bearer {secret_token}") }),
    );
    http_authed_stub
        .response_headers
        .insert("X-Order-Handler".to_owned(), "simmock-http-e2e".to_owned());
    let http_unauthed_stub = empty_stub("order_unauthed", 401, r#"{"auth_ok":false}"#);

    let http_order_api = base_api(
        ProtocolKind::Http,
        "POST",
        "/api/orders/${vars.seed_order_id}",
        MatchType::Exact,
        "ConfirmOrderHttp",
        Vec::new(),
    );
    let mock_http_order_api = base_api(
        ProtocolKind::Http,
        "POST",
        "/api/orders/{id}",
        MatchType::Template,
        "ConfirmOrderHttp",
        vec![http_authed_stub, http_unauthed_stub],
    );

    let mut gql_order_stub = empty_stub(
        "get_order_gql",
        200,
        r#"{"data":{"order":{"id":"${graphql.variables.id}","op":"${graphql.operationName}","state":"ready"}}}"#,
    );
    gql_order_stub.is_default = false;
    gql_order_stub
        .match_body
        .insert("operationName".to_owned(), json!("GetOrder"));
    gql_order_stub
        .match_body
        .insert("jsonpath:$.variables.id".to_owned(), json!("ord-5001"));
    let gql_fallback = empty_stub("gql_fallback", 400, r#"{"errors":[{"message":"bad query"}]}"#);
    let graphql_api = base_api(
        ProtocolKind::Graphql,
        "POST",
        "/graphql",
        MatchType::Exact,
        "OrderGraphQL",
        vec![gql_order_stub, gql_fallback],
    );

    let grpc_unary_stub = empty_stub(
        "quote_unary",
        200,
        r#"{"sku":"${request.body.sku}","note":"qty:${request.body.quantity}"}"#,
    );
    let mut grpc_unary_api = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/commerce.OrderService/GetQuote",
        MatchType::Exact,
        "OrderQuoteGrpc",
        vec![grpc_unary_stub],
    );
    grpc_unary_api.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "order.proto".to_owned(),
        service: "commerce.OrderService".to_owned(),
        method_name: "GetQuote".to_owned(),
        call_type: GrpcCallType::Unary,
        use_reflection: false,
    });

    let mut proto_sources = BTreeMap::new();
    proto_sources.insert("order.proto".to_owned(), ORDER_PROTO.to_owned());

    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let mock_project = SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_owned(),
        exported_at: "2026-12-05T00:00:00Z".to_owned(),
        project: ProjectMeta {
            code: "multiproto-mock".to_owned(),
            name: "MultiProto Mock".to_owned(),
            description: String::new(),
            faker_locale: "en_US".to_owned(),
            base_path: String::new(),
            default_port: 0,
            global_headers: BTreeMap::new(),
            upstream_proxy: None,
        },
        directories: Vec::new(),
        environments: vec![EnvironmentSpec {
            slug: env_slug.to_owned(),
            name: env_slug.to_owned(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: Vec::new(),
        }],
        apis: vec![mock_http_order_api, graphql_api.clone(), grpc_unary_api.clone()],
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    };

    let mock_server = MockServerHandle::start(
        MockServerConfig::new(mock_project, Arc::clone(&policy))
            .with_proto_sources(proto_sources.clone()),
    )
    .await
    .expect("single-port multi-protocol mock server starts");
    let base_url = format!("http://127.0.0.1:{}", mock_server.port());

    // 2. Configure SQLite :memory: Data Bank operations + 3-phase scenarios.
    let bank = BankSpec {
        datasources: vec![sqlite_ds("mem_db", ":memory:")],
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![
                sql_op(
                    "create_orders_table",
                    "mem_db",
                    "CREATE TABLE IF NOT EXISTS test_orders (id TEXT PRIMARY KEY, sku TEXT NOT NULL, note TEXT NOT NULL)",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "insert_seed_order",
                    "mem_db",
                    "INSERT INTO test_orders (id, sku, note) VALUES (${vars.seed_order_id}, ${vars.seed_sku}, 'seeded-by-setup')",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "read_seed_order",
                    "mem_db",
                    "SELECT id, sku, note FROM test_orders WHERE id = ${vars.seed_order_id}",
                    false,
                    vec![
                        CaptureRuleSpec {
                            var: "captured_sku".to_owned(),
                            path: "$.rows[0].sku".to_owned(),
                            regex: None,
                            target_set_slug: None,
                        },
                        CaptureRuleSpec {
                            var: "captured_note".to_owned(),
                            path: "$.rows[0].note".to_owned(),
                            regex: None,
                            target_set_slug: None,
                        },
                    ],
                ),
                sql_op(
                    "cleanup_seed_order",
                    "mem_db",
                    "DELETE FROM test_orders WHERE id = ${vars.seed_order_id}",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "count_orders",
                    "mem_db",
                    "SELECT COUNT(*) AS cnt FROM test_orders",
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

    let mut scenario_vars = BTreeMap::new();
    scenario_vars.insert("seed_order_id".to_owned(), json!("ord-5001"));
    scenario_vars.insert("seed_sku".to_owned(), json!("SKU-DELTA-42"));

    let setup_steps = vec![
        bank_step("setup-ddl", "create_orders_table", Vec::new()),
        bank_step("setup-seed", "insert_seed_order", Vec::new()),
        set_var_step("setup-setvar", "target_sku", json!("${vars.seed_sku}")),
    ];
    let teardown_steps = vec![bank_step("teardown-cleanup", "cleanup_seed_order", Vec::new())];

    let happy_scenario = ScenarioSpec {
        id: "scn-multiproto-happy".to_owned(),
        name: "Multi-Protocol Checkout E2E".to_owned(),
        description: String::new(),
        variables: scenario_vars.clone(),
        setup_steps: setup_steps.clone(),
        main_steps: vec![
            api_step(
                "main-http",
                "ConfirmOrderHttp",
                Some(r#"{"confirm":true}"#),
                vec![
                    ExtractRuleSpec {
                        var: "http_order_id".to_owned(),
                        source: "jsonpath".to_owned(),
                        expr: "$.order_id".to_owned(),
                        target_set_slug: None,
                    },
                    ExtractRuleSpec {
                        var: "http_handler".to_owned(),
                        source: "header".to_owned(),
                        expr: "x-order-handler".to_owned(),
                        target_set_slug: None,
                    },
                ],
                vec![
                    AssertionSpec {
                        target: "status".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(200)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.auth_ok".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(true)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.order_id".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("${vars.seed_order_id}")),
                    },
                ],
            ),
            api_step(
                "main-graphql",
                "POST:/graphql",
                Some(
                    r#"{"query":"query GetOrder($id: ID!) { order(id: $id) { id op state } }","operationName":"GetOrder","variables":{"id":"${vars.http_order_id}"}}"#,
                ),
                Vec::new(),
                vec![
                    AssertionSpec {
                        target: "status".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(200)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.data.order.id".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("${vars.http_order_id}")),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.data.order.op".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("GetOrder")),
                    },
                ],
            ),
            api_step(
                "main-grpc",
                "/commerce.OrderService/GetQuote",
                Some(r#"{"sku":"${vars.target_sku}","quantity":3}"#),
                Vec::new(),
                vec![
                    AssertionSpec {
                        target: "grpc_status".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!(0)),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.sku".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("${vars.target_sku}")),
                    },
                    AssertionSpec {
                        target: "jsonpath:$.note".to_owned(),
                        operator: MatchOperator::EqualTo,
                        expected: Some(json!("qty:3")),
                    },
                ],
            ),
            bank_step(
                "main-sqlite-read",
                "read_seed_order",
                vec![AssertionSpec {
                    target: "jsonpath:$.rows[0].sku".to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(json!("${vars.seed_sku}")),
                }],
            ),
        ],
        teardown_steps: teardown_steps.clone(),
    };

    let failing_main_scenario = ScenarioSpec {
        id: "scn-multiproto-fail-main".to_owned(),
        name: "Main Failure Guaranteed Teardown".to_owned(),
        description: String::new(),
        variables: scenario_vars,
        setup_steps,
        main_steps: vec![api_step(
            "main-http-failing-assert",
            "ConfirmOrderHttp",
            Some(r#"{"confirm":true}"#),
            Vec::new(),
            vec![AssertionSpec {
                target: "jsonpath:$.status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("unexpected-${env.API_TOKEN}")),
            }],
        )],
        teardown_steps,
    };

    let mut global_headers = BTreeMap::new();
    global_headers.insert(
        "Authorization".to_owned(),
        "Bearer ${env.API_TOKEN}".to_owned(),
    );

    let runner_project = SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_owned(),
        exported_at: "2026-12-05T00:00:00Z".to_owned(),
        project: ProjectMeta {
            code: "multiproto-e2e".to_owned(),
            name: "MultiProto E2E".to_owned(),
            description: String::new(),
            faker_locale: "en_US".to_owned(),
            base_path: String::new(),
            default_port: 0,
            global_headers,
            upstream_proxy: None,
        },
        directories: Vec::new(),
        environments: vec![EnvironmentSpec {
            slug: env_slug.to_owned(),
            name: env_slug.to_owned(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![
                EnvVariableSpec {
                    key: "BASE_URL".to_owned(),
                    default_value: Some(base_url),
                    is_secret: false,
                    description: String::new(),
                },
                EnvVariableSpec {
                    key: "API_TOKEN".to_owned(),
                    default_value: None,
                    is_secret: true,
                    description: "Runtime secret injected via SecretProvider".to_owned(),
                },
            ],
        }],
        apis: vec![http_order_api, graphql_api, grpc_unary_api],
        bank: bank.clone(),
        scenarios: vec![happy_scenario, failing_main_scenario],
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    };

    let secrets: Arc<dyn SecretProvider> = Arc::new(MapSecretProvider::from_pairs(&[(
        "project/multiproto-e2e/env/local-e2e/API_TOKEN",
        secret_token,
    )]));

    let executor = ScenarioExecutor::build(
        ScenarioRunConfig::new(runner_project.clone(), Arc::clone(&policy), Arc::clone(&secrets))
            .with_env_slug(env_slug)
            .with_local_mock_port(mock_server.port())
            .with_proto_sources(proto_sources.clone()),
    )
    .await
    .expect("build ScenarioExecutor");

    // 3. Execute happy-path three-phase scenario.
    let report = executor
        .run_scenario("scn-multiproto-happy")
        .await
        .expect("happy scenario executes");

    assert!(
        report.passed,
        "expected happy scenario to pass, error: {:?}, main: {:?}",
        report.error, report.main_results
    );
    assert_eq!(report.setup_results.len(), 3);
    assert_eq!(report.main_results.len(), 4);
    assert_eq!(report.teardown_results.len(), 1);
    assert!(report.setup_results.iter().all(|s| s.passed));
    assert!(report.main_results.iter().all(|s| s.passed));
    assert!(report.teardown_results.iter().all(|s| s.passed));
    assert_eq!(report.failed_assertions, 0);

    // Extracted & captured non-secret vars are present; secret env var is strictly stripped.
    assert_eq!(
        report.final_vars.get("http_order_id"),
        Some(&json!("ord-5001"))
    );
    assert_eq!(
        report.final_vars.get("http_handler"),
        Some(&json!("simmock-http-e2e"))
    );
    assert_eq!(
        report.final_vars.get("captured_sku"),
        Some(&json!("SKU-DELTA-42"))
    );
    assert_eq!(
        report.final_vars.get("captured_note"),
        Some(&json!("seeded-by-setup"))
    );
    assert!(
        !report.final_vars.contains_key("API_TOKEN"),
        "secret env key must be stripped from final_vars"
    );
    let final_vars_serialized = serde_json::to_string(&report.final_vars).expect("serialize vars");
    assert!(
        !final_vars_serialized.contains(secret_token),
        "secret token value must never appear in final_vars"
    );

    // JUnit XML contains all 8 steps, 0 failures, and zero secret leakage.
    let junit_xml = scenario_report_to_junit_xml(&report);
    assert!(junit_xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(junit_xml.contains("<testsuites>"));
    assert!(junit_xml.contains("tests=\"8\" failures=\"0\""));
    assert!(junit_xml.contains("main-http"));
    assert!(junit_xml.contains("main-graphql"));
    assert!(junit_xml.contains("main-grpc"));
    assert!(junit_xml.contains("main-sqlite-read"));
    assert!(junit_xml.contains("teardown-cleanup"));
    assert!(
        !junit_xml.contains(secret_token),
        "secret token value must never appear in JUnit XML"
    );

    // Verify teardown_steps actually deleted the seeded SQLite row.
    let ds = &bank.datasources[0];
    let count_op = bank
        .sets
        .iter()
        .flat_map(|s| s.operations.iter())
        .find(|op| op.key == "count_orders")
        .expect("count_orders op");
    let count_after_happy = executor
        .bank_manager()
        .execute_operation(ds, count_op, &json!({}), &[])
        .await
        .expect("count rows after happy teardown");
    assert_eq!(
        count_after_happy.captured_vars.get("remaining_rows"),
        Some(&json!(0)),
        "teardown_steps must delete seeded rows from SQLite"
    );

    // 4. Execute main-failure scenario and verify teardown_steps STILL executes and secrets stay scrubbed.
    let fail_report = executor
        .run_scenario("scn-multiproto-fail-main")
        .await
        .expect("failing main scenario returns structured report");

    assert!(!fail_report.passed);
    assert_eq!(fail_report.failed_assertions, 1);
    assert_eq!(fail_report.main_results.len(), 1);
    assert!(!fail_report.main_results[0].passed);
    assert_eq!(fail_report.teardown_results.len(), 1);
    assert!(
        fail_report.teardown_results[0].passed,
        "teardown_steps must still execute and succeed when main_steps fails"
    );
    assert!(!fail_report.final_vars.contains_key("API_TOKEN"));

    let fail_junit = scenario_report_to_junit_xml(&fail_report);
    assert!(fail_junit.contains("failures=\"1\""));
    assert!(fail_junit.contains("<failure "));
    assert!(
        !fail_junit.contains(secret_token),
        "secret token value must be scrubbed from failure JUnit XML"
    );
    let fail_report_json = serde_json::to_string(&fail_report).expect("serialize fail report");
    assert!(
        !fail_report_json.contains(secret_token),
        "secret token value must be scrubbed from failed ScenarioExecutionReport"
    );

    let count_after_fail = executor
        .bank_manager()
        .execute_operation(ds, count_op, &json!({}), &[])
        .await
        .expect("count rows after failing main teardown");
    assert_eq!(
        count_after_fail.captured_vars.get("remaining_rows"),
        Some(&json!(0)),
        "SQLite rows must be cleaned up by teardown_steps even after main assertion failure"
    );

    executor.close().await;
    mock_server.shutdown().await;
}

// ---------------------------------------------------------------------------
// E2E Scenario 2: All 4 Load Profiles (`FixedVu`, `ConstantRps`, `Ramping`, `Spike`)
//                 + Canonical `LoadReportEnvelope` Validation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_four_load_profiles_produce_valid_load_report_envelopes() {
    let (port, _hits, stop_srv) =
        spawn_keepalive_http_server(StatusCode::OK, br#"{"ok":true}"#).await;
    let base_url = format!("http://127.0.0.1:{port}");
    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let secrets: Arc<dyn SecretProvider> = Arc::new(MapSecretProvider::empty());

    let profiles: Vec<(&str, LoadProfileSpec)> = vec![
        (
            "fixed-vu",
            LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 4,
                target_rps: None,
                duration_sec: Some(1),
                stages: Vec::new(),
            },
        ),
        (
            "constant-rps-open-loop",
            LoadProfileSpec {
                mode: LoadProfileMode::ConstantRps,
                max_vus: 8,
                target_rps: Some(60),
                duration_sec: Some(1),
                stages: Vec::new(),
            },
        ),
        (
            "ramping",
            LoadProfileSpec {
                mode: LoadProfileMode::Ramping,
                max_vus: 6,
                target_rps: None,
                duration_sec: None,
                stages: vec![
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: None,
                        target_vus: Some(2),
                    },
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: None,
                        target_vus: Some(6),
                    },
                ],
            },
        ),
        (
            "spike",
            LoadProfileSpec {
                mode: LoadProfileMode::Spike,
                max_vus: 8,
                target_rps: None,
                duration_sec: None,
                stages: vec![
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: Some(40),
                        target_vus: None,
                    },
                    LoadStageSpec {
                        duration_sec: 1,
                        target_rps: Some(120),
                        target_vus: None,
                    },
                ],
            },
        ),
    ];

    for (label, profile) in profiles {
        let plan_id = format!("plan-{label}");
        let plan = LoadPlanSpec {
            id: plan_id.clone(),
            name: format!("Profile {label}"),
            scenario_id: "scn-profile".to_owned(),
            target_env_slug: "local".to_owned(),
            profile,
            datasets: Vec::new(),
            sla_rules: vec![
                SlaRuleSpec {
                    metric: "error_rate".to_owned(),
                    operator: SlaOperator::Eq,
                    threshold: 0.0,
                    abort_on_breach: false,
                },
                SlaRuleSpec {
                    metric: "p99_ms".to_owned(),
                    operator: SlaOperator::Lt,
                    threshold: 5_000.0,
                    abort_on_breach: false,
                },
            ],
            push_report_to_server: false,
        };

        let project = build_http_load_project(
            "load-profiles-e2e",
            base_url.clone(),
            "/ping",
            plan,
            LoadScenarioPhases {
                setup: Vec::new(),
                main: vec![api_step(
                    "ping-step",
                    "GET:/ping",
                    None,
                    Vec::new(),
                    Vec::new(),
                )],
                teardown: Vec::new(),
            },
            BankSpec::default(),
        );

        let (tick_tx, mut tick_rx) = mpsc::channel::<MetricsTick>(32);
        let out = run_load_plan(
            LoadControllerConfig::new(
                project,
                &plan_id,
                LoadReportSource::Cli,
                Arc::clone(&policy),
                Arc::clone(&secrets),
            )
            .with_on_tick(tick_tx),
        )
        .await
        .unwrap_or_else(|err| panic!("profile `{label}` run_load_plan failed: {err:?}"));

        let mut observed_ticks = 0usize;
        while tick_rx.try_recv().is_ok() {
            observed_ticks += 1;
        }
        assert!(
            observed_ticks >= 1,
            "profile `{label}` should stream at least one MetricsTick"
        );

        let report = &out.report;
        assert_eq!(report.format, LOAD_REPORT_FORMAT);
        assert_eq!(report.format, "simmock-load-report");
        assert!(
            report.summary.total_requests > 0,
            "profile `{label}` must complete > 0 requests"
        );
        assert_eq!(
            report.summary.failed_requests, 0,
            "profile `{label}` must have 0 failed requests (error_breakdown={:?})",
            report.summary.error_breakdown
        );
        assert_eq!(
            report.summary.success_requests,
            report.summary.total_requests
        );
        assert!(
            !report.timeseries_1s.is_empty(),
            "profile `{label}` timeseries_1s must be non-empty"
        );
        assert!(
            report.sla_passed,
            "profile `{label}` SLA must pass, got {:?}",
            report.sla_results
        );
        assert!(report.sla_results.iter().all(|entry| entry.passed));

        let hist_b64 = report
            .hdr_histogram_b64
            .as_deref()
            .expect("hdr_histogram_b64 must be present");
        let decoded = decode_hdr_histogram_b64(hist_b64)
            .unwrap_or_else(|err| panic!("profile `{label}` histogram decode failed: {err:?}"));
        assert_eq!(
            decoded.len(),
            report.summary.total_requests,
            "profile `{label}` decoded histogram count must match total_requests"
        );
    }

    let _ = stop_srv.send(true);
}

// ---------------------------------------------------------------------------
// E2E Scenario 3: CSV Partitioning (`UniqueOnce`, `Sequential`, `Random`)
//                 & Lossless Cross-Worker `hdrhistogram` Merge
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csv_partitioning_modes_and_lossless_cross_worker_histogram_merge() {
    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let secrets: Arc<dyn SecretProvider> = Arc::new(MapSecretProvider::empty());

    // Part A: 2 concurrent LocalLoadWorker slices over a shared 20-row UniqueOnce CSV.
    let (port, recorded_ids, stop_srv) = spawn_recording_id_server().await;
    let base_url = format!("http://127.0.0.1:{port}");

    let plan = LoadPlanSpec {
        id: "plan-csv-unique".to_owned(),
        name: "CSV UniqueOnce Partitioned".to_owned(),
        scenario_id: "scn-csv".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 3,
            target_rps: None,
            duration_sec: Some(5),
            stages: Vec::new(),
        },
        datasets: vec![DatasetBindingSpec {
            name: "csv".to_owned(),
            asset_key: "users_csv".to_owned(),
            sharing_mode: DatasetSharingMode::UniqueOnce,
            has_header: true,
        }],
        sla_rules: Vec::new(),
        push_report_to_server: false,
    };

    let project = build_http_load_project(
        "csv-unique-e2e",
        base_url.clone(),
        "/consume?id=${csv.id}",
        plan,
        LoadScenarioPhases {
            setup: Vec::new(),
            main: vec![api_step(
                "consume-step",
                "BenchEndpoint",
                None,
                Vec::new(),
                Vec::new(),
            )],
            teardown: Vec::new(),
        },
        BankSpec::default(),
    );

    let mut csv_payload = String::from("id\n");
    let mut expected_ids = BTreeSet::new();
    for idx in 0..20 {
        let id = format!("row-{idx:02}");
        csv_payload.push_str(&id);
        csv_payload.push('\n');
        expected_ids.insert(id);
    }
    let mut inline_csvs = BTreeMap::new();
    inline_csvs.insert("users_csv".to_owned(), csv_payload.into_bytes());

    let worker_0 = LocalLoadWorker::new(
        LocalLoadWorkerConfig::new(project.clone(), Arc::clone(&policy), Arc::clone(&secrets))
            .with_inline_csvs(inline_csvs.clone()),
    );
    let worker_1 = LocalLoadWorker::new(
        LocalLoadWorkerConfig::new(project, Arc::clone(&policy), Arc::clone(&secrets))
            .with_inline_csvs(inline_csvs),
    );

    let (tx0, _rx0) = mpsc::channel(16);
    let (tx1, _rx1) = mpsc::channel(16);

    let slice_0 = WorkSlice {
        slice_id: "unique-slice-0".to_owned(),
        plan_id: "plan-csv-unique".to_owned(),
        scenario_id: "scn-csv".to_owned(),
        target_env_slug: "local".to_owned(),
        worker_index: 0,
        total_workers: 2,
        max_vus: 3,
        target_rps: None,
        duration_sec: 5,
        csv_offset: 0,
        csv_stride: 2,
    };
    let slice_1 = WorkSlice {
        slice_id: "unique-slice-1".to_owned(),
        plan_id: "plan-csv-unique".to_owned(),
        scenario_id: "scn-csv".to_owned(),
        target_env_slug: "local".to_owned(),
        worker_index: 1,
        total_workers: 2,
        max_vus: 3,
        target_rps: None,
        duration_sec: 5,
        csv_offset: 1,
        csv_stride: 2,
    };

    let (res_0, res_1) = tokio::join!(
        worker_0.execute_slice(slice_0, tx0),
        worker_1.execute_slice(slice_1, tx1),
    );
    let report_0 = res_0.expect("worker 0 slice succeeds");
    let report_1 = res_1.expect("worker 1 slice succeeds");

    assert_eq!(report_0.requests_total, 10);
    assert_eq!(report_0.requests_failed, 0);
    assert_eq!(report_1.requests_total, 10);
    assert_eq!(report_1.requests_failed, 0);

    let observed_vec = recorded_ids.lock().expect("lock recorded ids").clone();
    assert_eq!(
        observed_vec.len(),
        20,
        "every row 0..20 must be consumed exactly once across both workers"
    );
    let observed_set: BTreeSet<String> = observed_vec.into_iter().collect();
    assert_eq!(
        observed_set, expected_ids,
        "0 duplicates and 0 missed rows across concurrent UniqueOnce workers"
    );

    // Lossless cross-worker HDR histogram merge.
    let merged = merge_hdr_histograms_b64(&[
        report_0.histogram_snapshot_b64.as_str(),
        report_1.histogram_snapshot_b64.as_str(),
    ])
    .expect("merge worker HDR histograms");
    assert_eq!(
        merged.len(),
        report_0.requests_total + report_1.requests_total,
        "merged histogram sample count must equal sum of worker totals"
    );
    let latency = histogram_to_latency_summary(&merged);
    assert!(latency.min >= 0.0 && latency.min <= latency.p50);
    assert!(latency.p50 <= latency.p95 && latency.p95 <= latency.p99 && latency.p99 <= latency.max);

    let _ = stop_srv.send(true);

    // Part B: Verify Sequential and Random modes respect disjoint (offset, stride) partitions.
    let mut ten_rows_csv = String::from("id\n");
    let mut even_ids = BTreeSet::new();
    let mut odd_ids = BTreeSet::new();
    for idx in 0..10 {
        let id = format!("item-{idx}");
        ten_rows_csv.push_str(&id);
        ten_rows_csv.push('\n');
        if idx % 2 == 0 {
            even_ids.insert(id);
        } else {
            odd_ids.insert(id);
        }
    }

    for mode in [DatasetSharingMode::Sequential, DatasetSharingMode::Random] {
        let (port_even, rec_even, stop_even) = spawn_recording_id_server().await;
        let (port_odd, rec_odd, stop_odd) = spawn_recording_id_server().await;

        let make_plan = |id: &str| LoadPlanSpec {
            id: id.to_owned(),
            name: id.to_owned(),
            scenario_id: "scn-part".to_owned(),
            target_env_slug: "local".to_owned(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::ConstantRps,
                max_vus: 2,
                target_rps: Some(40),
                duration_sec: Some(1),
                stages: Vec::new(),
            },
            datasets: vec![DatasetBindingSpec {
                name: "csv".to_owned(),
                asset_key: "ten_rows".to_owned(),
                sharing_mode: mode,
                has_header: true,
            }],
            sla_rules: Vec::new(),
            push_report_to_server: false,
        };

        let proj_even = build_http_load_project(
            "csv-part-even",
            format!("http://127.0.0.1:{port_even}"),
            "/hit?id=${csv.id}",
            make_plan("plan-part"),
            LoadScenarioPhases {
                setup: Vec::new(),
                main: vec![api_step(
                    "s1",
                    "BenchEndpoint",
                    None,
                    Vec::new(),
                    Vec::new(),
                )],
                teardown: Vec::new(),
            },
            BankSpec::default(),
        );
        let proj_odd = build_http_load_project(
            "csv-part-odd",
            format!("http://127.0.0.1:{port_odd}"),
            "/hit?id=${csv.id}",
            make_plan("plan-part"),
            LoadScenarioPhases {
                setup: Vec::new(),
                main: vec![api_step(
                    "s1",
                    "BenchEndpoint",
                    None,
                    Vec::new(),
                    Vec::new(),
                )],
                teardown: Vec::new(),
            },
            BankSpec::default(),
        );

        let mut csv_map = BTreeMap::new();
        csv_map.insert("ten_rows".to_owned(), ten_rows_csv.as_bytes().to_vec());

        let w_even = LocalLoadWorker::new(
            LocalLoadWorkerConfig::new(proj_even, Arc::clone(&policy), Arc::clone(&secrets))
                .with_inline_csvs(csv_map.clone()),
        );
        let w_odd = LocalLoadWorker::new(
            LocalLoadWorkerConfig::new(proj_odd, Arc::clone(&policy), Arc::clone(&secrets))
                .with_inline_csvs(csv_map),
        );

        let (tx_e, _rx_e) = mpsc::channel(16);
        let (tx_o, _rx_o) = mpsc::channel(16);

        let (re, ro) = tokio::join!(
            w_even.execute_slice(
                WorkSlice {
                    slice_id: "part-even".to_owned(),
                    plan_id: "plan-part".to_owned(),
                    scenario_id: "scn-part".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 2,
                    max_vus: 2,
                    target_rps: Some(40.0),
                    duration_sec: 1,
                    csv_offset: 0,
                    csv_stride: 2,
                },
                tx_e,
            ),
            w_odd.execute_slice(
                WorkSlice {
                    slice_id: "part-odd".to_owned(),
                    plan_id: "plan-part".to_owned(),
                    scenario_id: "scn-part".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 1,
                    total_workers: 2,
                    max_vus: 2,
                    target_rps: Some(40.0),
                    duration_sec: 1,
                    csv_offset: 1,
                    csv_stride: 2,
                },
                tx_o,
            ),
        );

        let rep_e = re.expect("even worker succeeds");
        let rep_o = ro.expect("odd worker succeeds");
        assert!(rep_e.requests_total > 0 && rep_e.requests_failed == 0);
        assert!(rep_o.requests_total > 0 && rep_o.requests_failed == 0);

        let seen_even: BTreeSet<String> = rec_even
            .lock()
            .expect("lock even")
            .iter()
            .cloned()
            .collect();
        let seen_odd: BTreeSet<String> = rec_odd
            .lock()
            .expect("lock odd")
            .iter()
            .cloned()
            .collect();

        assert!(
            !seen_even.is_empty() && seen_even.is_subset(&even_ids),
            "mode {:?} worker 0 must only consume even rows, got {:?}",
            mode,
            seen_even
        );
        assert!(
            !seen_odd.is_empty() && seen_odd.is_subset(&odd_ids),
            "mode {:?} worker 1 must only consume odd rows, got {:?}",
            mode,
            seen_odd
        );
        assert!(
            seen_even.is_disjoint(&seen_odd),
            "mode {:?} worker partitions must be completely disjoint",
            mode
        );
        if mode == DatasetSharingMode::Sequential {
            // Sequential wraps around across all 5 rows in each partition under 40 RPS for 1s.
            assert_eq!(seen_even, even_ids);
            assert_eq!(seen_odd, odd_ids);
        }

        let _ = stop_even.send(true);
        let _ = stop_odd.send(true);
    }
}

// ---------------------------------------------------------------------------
// E2E Scenario 4: SLA `abort_on_breach` + Guaranteed SQLite Teardown
//                 & DB/Redis `main_steps` Pool-Cap Guardrail (`<= 32`)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sla_abort_on_breach_runs_sqlite_teardown_and_main_bank_pool_cap_guardrail() {
    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let secrets: Arc<dyn SecretProvider> = Arc::new(MapSecretProvider::empty());

    // Part A: 10s plan with SLA `error_rate < 0.01` (`abort_on_breach: true`) hitting HTTP 500.
    let (err_port, _err_hits, stop_err_srv) =
        spawn_keepalive_http_server(StatusCode::INTERNAL_SERVER_ERROR, br#"{"error":"boom"}"#)
            .await;

    let tmp_abort = TempDirGuard::create("sla_abort");
    let abort_ds = sqlite_ds("audit_db", "audit.sqlite");
    let count_audit_op = sql_op(
        "count_audit",
        "audit_db",
        "SELECT COUNT(*) AS cnt FROM abort_audit",
        false,
        vec![CaptureRuleSpec {
            var: "cnt".to_owned(),
            path: "$.rows[0].cnt".to_owned(),
            regex: None,
            target_set_slug: None,
        }],
    );
    let abort_bank = BankSpec {
        datasources: vec![abort_ds.clone()],
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![
                sql_op(
                    "create_audit_table",
                    "audit_db",
                    "CREATE TABLE IF NOT EXISTS abort_audit (marker TEXT PRIMARY KEY)",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "insert_audit_marker",
                    "audit_db",
                    "INSERT INTO abort_audit (marker) VALUES ('active-run')",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "delete_audit_marker",
                    "audit_db",
                    "DELETE FROM abort_audit WHERE marker = 'active-run'",
                    true,
                    Vec::new(),
                ),
                count_audit_op.clone(),
            ],
        }],
    };

    let abort_plan = LoadPlanSpec {
        id: "plan-sla-abort".to_owned(),
        name: "SLA Abort Plan".to_owned(),
        scenario_id: "scn-sla-abort".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 4,
            target_rps: None,
            duration_sec: Some(10),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: vec![SlaRuleSpec {
            metric: "error_rate".to_owned(),
            operator: SlaOperator::Lt,
            threshold: 0.01,
            abort_on_breach: true,
        }],
        push_report_to_server: false,
    };

    let abort_project = build_http_load_project(
        "sla-abort-e2e",
        format!("http://127.0.0.1:{err_port}"),
        "/fail",
        abort_plan,
        LoadScenarioPhases {
            setup: vec![
                bank_step("setup-ddl", "create_audit_table", Vec::new()),
                bank_step("setup-insert", "insert_audit_marker", Vec::new()),
            ],
            main: vec![api_step(
                "main-500",
                "GET:/fail",
                None,
                Vec::new(),
                Vec::new(),
            )],
            teardown: vec![bank_step(
                "teardown-delete",
                "delete_audit_marker",
                Vec::new(),
            )],
        },
        abort_bank,
    );

    let started = Instant::now();
    let abort_out = run_load_plan(
        LoadControllerConfig::new(
            abort_project,
            "plan-sla-abort",
            LoadReportSource::Cli,
            Arc::clone(&policy),
            Arc::clone(&secrets),
        )
        .with_sqlite_root(tmp_abort.path().to_path_buf()),
    )
    .await
    .expect("SLA abort run_load_plan completes cleanly with report");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(4),
        "10s plan with abort_on_breach must abort promptly (< 4s), took {:?}",
        elapsed
    );
    assert!(!abort_out.report.sla_passed);
    assert!(abort_out.report.summary.failed_requests > 0);
    assert_eq!(abort_out.teardown_results.len(), 1);
    assert!(
        abort_out.teardown_results[0].passed,
        "SQLite teardown_steps must still execute after SLA abort"
    );

    // Inspect the on-disk SQLite file directly to verify teardown deleted the setup row.
    let verifier = BankConnectorManager::new(
        BankConnectorConfig::new(Arc::clone(&policy), Arc::clone(&secrets))
            .with_sqlite_root(Some(tmp_abort.path().to_path_buf())),
    );
    let audit_res = verifier
        .execute_operation(&abort_ds, &count_audit_op, &json!({}), &[])
        .await
        .expect("verify audit table after SLA abort");
    assert_eq!(
        audit_res.captured_vars.get("cnt"),
        Some(&json!(0)),
        "SQLite audit row must be deleted by teardown_steps after SLA abort"
    );
    verifier.close_all().await;
    let _ = stop_err_srv.send(true);

    // Part B: DB/Redis `main_steps` detection + pool-cap clamping (`999` -> `<= 32`).
    let tmp_bank = TempDirGuard::create("main_bank_cap");
    let main_bank_ds = sqlite_ds("main_db", "main_loop.sqlite");
    let main_bank = BankSpec {
        datasources: vec![main_bank_ds],
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![
                sql_op(
                    "setup_items_table",
                    "main_db",
                    "CREATE TABLE IF NOT EXISTS bench_items (id TEXT PRIMARY KEY, label TEXT NOT NULL)",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "seed_bench_item",
                    "main_db",
                    "INSERT INTO bench_items (id, label) VALUES ('item-a', 'alpha')",
                    true,
                    Vec::new(),
                ),
                sql_op(
                    "read_bench_item",
                    "main_db",
                    "SELECT id, label FROM bench_items WHERE id = 'item-a'",
                    false,
                    vec![CaptureRuleSpec {
                        var: "item_label".to_owned(),
                        path: "$.rows[0].label".to_owned(),
                        regex: None,
                        target_set_slug: None,
                    }],
                ),
                sql_op(
                    "cleanup_bench_item",
                    "main_db",
                    "DELETE FROM bench_items WHERE id = 'item-a'",
                    true,
                    Vec::new(),
                ),
            ],
        }],
    };

    let bank_plan = LoadPlanSpec {
        id: "plan-main-bank".to_owned(),
        name: "Main Bank Guardrail Plan".to_owned(),
        scenario_id: "scn-main-bank".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 4,
            target_rps: None,
            duration_sec: Some(1),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: vec![SlaRuleSpec {
            metric: "error_rate".to_owned(),
            operator: SlaOperator::Eq,
            threshold: 0.0,
            abort_on_breach: false,
        }],
        push_report_to_server: false,
    };

    let bank_project = build_http_load_project(
        "main-bank-guardrail",
        "http://127.0.0.1:1".to_owned(),
        "/unused",
        bank_plan,
        LoadScenarioPhases {
            setup: vec![
                bank_step("setup-ddl", "setup_items_table", Vec::new()),
                bank_step("setup-seed", "seed_bench_item", Vec::new()),
            ],
            main: vec![bank_step("main-read", "read_bench_item", Vec::new())],
            teardown: vec![bank_step("teardown-clean", "cleanup_bench_item", Vec::new())],
        },
        main_bank,
    );

    let detected = detect_main_bank_ops(&bank_project.scenarios[0], &bank_project);
    assert_eq!(detected, vec!["read_bench_item".to_owned()]);

    let controller_cfg = LoadControllerConfig::new(
        bank_project,
        "plan-main-bank",
        LoadReportSource::Cli,
        Arc::clone(&policy),
        Arc::clone(&secrets),
    )
    .with_sqlite_root(tmp_bank.path().to_path_buf())
    .with_max_bank_connections(999);

    assert!(
        controller_cfg.max_bank_connections <= 32,
        "max_bank_connections must be clamped to <= 32, got {}",
        controller_cfg.max_bank_connections
    );
    assert_eq!(
        controller_cfg.max_bank_connections,
        MAX_BANK_POOL_CONNECTIONS
    );

    let bank_out = run_load_plan(controller_cfg)
        .await
        .expect("main_steps SQLite load plan succeeds with clamped pool cap");

    assert_eq!(bank_out.main_bank_ops, vec!["read_bench_item".to_owned()]);
    assert!(bank_out.report.summary.total_requests > 0);
    assert_eq!(bank_out.report.summary.failed_requests, 0);
    assert!(bank_out.report.sla_passed);
    assert_eq!(bank_out.teardown_results.len(), 1);
    assert!(bank_out.teardown_results[0].passed);
}

// ---------------------------------------------------------------------------
// E2E Scenario 5: Single-Machine `>= 10,000 RPS` Loopback Load Benchmark
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_qps_loopback_benchmark() {
    let (port, server_hits, stop_srv) =
        spawn_keepalive_http_server(StatusCode::OK, br#"{"ok":true}"#).await;

    let plan = LoadPlanSpec {
        id: "plan-high-qps-bench".to_owned(),
        name: "Single-Machine High-QPS Loopback Benchmark".to_owned(),
        scenario_id: "scn-bench".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 64,
            target_rps: None,
            duration_sec: Some(2),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: vec![SlaRuleSpec {
            metric: "error_rate".to_owned(),
            operator: SlaOperator::Eq,
            threshold: 0.0,
            abort_on_breach: false,
        }],
        push_report_to_server: false,
    };

    let project = build_http_load_project(
        "high-qps-bench",
        format!("http://127.0.0.1:{port}"),
        "/bench",
        plan,
        LoadScenarioPhases {
            setup: Vec::new(),
            main: vec![api_step(
                "bench-get",
                "GET:/bench",
                None,
                Vec::new(),
                Vec::new(),
            )],
            teardown: Vec::new(),
        },
        BankSpec::default(),
    );

    let out = run_load_plan(LoadControllerConfig::new(
        project,
        "plan-high-qps-bench",
        LoadReportSource::Cli,
        Arc::new(DesktopLocalPolicy::new()),
        Arc::new(MapSecretProvider::empty()),
    ))
    .await
    .expect("high-QPS loopback load plan succeeds");

    let report = &out.report;
    let lat = &report.summary.latency_ms;
    println!(
        "[high_qps_loopback_benchmark] avg_rps={:.2} peak_rps={:.2} total_requests={} server_hits={} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} p999_ms={:.3}",
        report.summary.avg_rps,
        report.summary.peak_rps,
        report.summary.total_requests,
        server_hits.load(Ordering::Relaxed),
        lat.p50,
        lat.p95,
        lat.p99,
        lat.p999,
    );

    assert!(report.summary.total_requests > 0);
    assert_eq!(
        report.summary.failed_requests, 0,
        "high_qps_loopback_benchmark must have 0 failed requests (error_breakdown={:?})",
        report.summary.error_breakdown
    );
    assert!(
        report.sla_passed,
        "benchmark SLA must pass, got {:?}",
        report.sla_results
    );

    #[cfg(not(debug_assertions))]
    assert!(
        report.summary.avg_rps >= 10_000.0,
        "release loopback throughput must be >= 10,000 RPS, measured {:.2} RPS",
        report.summary.avg_rps
    );

    #[cfg(debug_assertions)]
    assert!(
        report.summary.avg_rps >= 500.0,
        "debug loopback throughput must be >= 500 RPS, measured {:.2} RPS",
        report.summary.avg_rps
    );

    let _ = stop_srv.send(true);
}
