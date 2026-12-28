use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use simmock_matcher::MatchType;
use simmock_protocol::{
    ApiSpec, BankSpec, DatasetBindingSpec, DatasetSharingMode, EnvVariableSpec, EnvironmentScope,
    EnvironmentSpec, ExtractRuleSpec, LoadPlanSpec, LoadProfileMode, LoadProfileSpec,
    LoadReportSource, ProjectMeta, ProtocolKind, ScenarioSpec, ScenarioStepKind, ScenarioStepSpec,
    SimMockProjectEnvelope, SlaOperator, SlaRuleSpec, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};
use simmock_template::{BilingualError, DesktopLocalPolicy, ServerStrictPolicy};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};

use simmock_runner::{
    decode_hdr_histogram_b64, encode_grpc_frame, run_distributed_load_plan,
    run_distributed_remote_load_plan, GrpcRemoteWorker, GrpcRemoteWorkerServer, LoadControllerConfig,
    LoadWorker, MetricsTick, RemoteWorkerConfig, RemoteWorkerEndpoint, RemoteWorkerRuntimeContext,
    RemoteWorkerServerConfig, SecretProvider, WorkSlice, MAX_GRPC_FRAME_BYTES,
};

struct EmptySecrets;
#[async_trait::async_trait]
impl SecretProvider for EmptySecrets {
    async fn get_secret(&self, _secret_ref: &str) -> Result<Option<String>, BilingualError> {
        Ok(None)
    }
}

#[derive(Default)]
struct CounterState {
    setup_hits: AtomicU64,
    main_hits: AtomicU64,
    teardown_hits: AtomicU64,
    seen_users_by_worker: Mutex<BTreeMap<String, Vec<String>>>,
}

async fn spawn_counter_http_server() -> (u16, Arc<CounterState>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let state = Arc::new(CounterState::default());
    let state_bg = Arc::clone(&state);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let st = Arc::clone(&state_bg);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let s = Arc::clone(&st);
                            async move {
                                let path = req.uri().path().to_owned();
                                let query = req.uri().query().unwrap_or("").to_owned();
                                match path.as_str() {
                                    "/setup" => {
                                        s.setup_hits.fetch_add(1, Ordering::SeqCst);
                                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(br#"{"seed":"ok"}"#))))
                                    }
                                    "/main" => {
                                        s.main_hits.fetch_add(1, Ordering::SeqCst);
                                        let mut worker = String::new();
                                        let mut uid = String::new();
                                        for pair in query.split('&') {
                                            if let Some((k, v)) = pair.split_once('=') {
                                                if k == "w" {
                                                    worker = v.to_owned();
                                                } else if k == "u" {
                                                    uid = v.to_owned();
                                                }
                                            }
                                        }
                                        if !worker.is_empty() && !uid.is_empty() {
                                            s.seen_users_by_worker
                                                .lock()
                                                .unwrap()
                                                .entry(worker)
                                                .or_default()
                                                .push(uid);
                                        }
                                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(br#"{"ok":true}"#))))
                                    }
                                    "/teardown" => {
                                        s.teardown_hits.fetch_add(1, Ordering::SeqCst);
                                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(br#"{"clean":true}"#))))
                                    }
                                    _ => {
                                        let mut resp = Response::new(Full::new(Bytes::from_static(b"not found")));
                                        *resp.status_mut() = StatusCode::NOT_FOUND;
                                        Ok::<_, Infallible>(resp)
                                    }
                                }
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

    (port, state, stop_tx)
}

fn build_distributed_project(port: u16, plan: LoadPlanSpec, with_setup_teardown: bool) -> SimMockProjectEnvelope {
    let setup_steps = if with_setup_teardown {
        vec![ScenarioStepSpec {
            id: "setup_1".to_owned(),
            kind: ScenarioStepKind::ApiCall,
            api_key: Some("POST:/setup".to_owned()),
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: None,
            value: None,
            target_set_slug: None,
            delay_ms: None,
            extract: vec![ExtractRuleSpec {
                var: "seed_flag".to_owned(),
                source: "jsonpath".to_owned(),
                expr: "$.seed".to_owned(),
                target_set_slug: None,
            }],
            assertions: Vec::new(),
        }]
    } else {
        Vec::new()
    };

    let main_steps = vec![ScenarioStepSpec {
        id: "main_1".to_owned(),
        kind: ScenarioStepKind::ApiCall,
        api_key: Some("Main".to_owned()),
        operation_key: None,
        operation_set_slug: None,
        override_body: None,
        var_name: None,
        value: None,
        target_set_slug: None,
        delay_ms: None,
        extract: Vec::new(),
        assertions: Vec::new(),
    }];

    let teardown_steps = if with_setup_teardown {
        vec![ScenarioStepSpec {
            id: "teardown_1".to_owned(),
            kind: ScenarioStepKind::ApiCall,
            api_key: Some("POST:/teardown".to_owned()),
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: None,
            value: None,
            target_set_slug: None,
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        }]
    } else {
        Vec::new()
    };

    SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_owned(),
        exported_at: "2026-12-07T00:00:00Z".to_owned(),
        project: ProjectMeta {
            code: "dist-load".to_owned(),
            name: "Distributed Load".to_owned(),
            description: String::new(),
            base_path: String::new(),
            faker_locale: "en_US".to_owned(),
            default_port: 8080,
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
                default_value: Some(format!("http://127.0.0.1:{port}")),
                is_secret: false,
                description: String::new(),
            }],
        }],
        apis: vec![
            ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: String::new(),
                method: "POST".to_owned(),
                path: "/setup".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Setup".to_owned(),
                description: String::new(),
                sort_order: 0,
                grpc: None,
                examples: Vec::new(),
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                assertions: Vec::new(),
            },
            ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: String::new(),
                method: "GET".to_owned(),
                path: "/main?w=${vars.seed_flag}&u=${csv.uid}".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Main".to_owned(),
                description: String::new(),
                sort_order: 1,
                grpc: None,
                examples: Vec::new(),
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                assertions: Vec::new(),
            },
            ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: String::new(),
                method: "POST".to_owned(),
                path: "/teardown".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Teardown".to_owned(),
                description: String::new(),
                sort_order: 2,
                grpc: None,
                examples: Vec::new(),
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                assertions: Vec::new(),
            },
        ],
        bank: BankSpec::default(),
        scenarios: vec![ScenarioSpec {
            id: "scn-dist".to_owned(),
            name: "Dist Scenario".to_owned(),
            description: String::new(),
            variables: {
                let mut m = BTreeMap::new();
                m.insert("seed_flag".to_owned(), serde_json::json!("none"));
                m
            },
            setup_steps,
            main_steps,
            teardown_steps,
        }],
        load_plans: vec![plan],
        assets_manifest: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distributed_two_remote_workers_shard_csv_execute_single_setup_teardown_and_merge_hdr() {
    let (mock_port, counters, stop_mock) = spawn_counter_http_server().await;

    let server_cfg = RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()))
        .with_auth_token(Some("worker-cluster-secret-token".to_owned()));
    let srv1 = GrpcRemoteWorkerServer::bind("127.0.0.1:0".parse().unwrap(), server_cfg.clone())
        .await
        .expect("bind worker 1");
    let srv2 = GrpcRemoteWorkerServer::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
        .await
        .expect("bind worker 2");

    let addr1 = srv1.addr();
    let addr2 = srv2.addr();

    let plan = LoadPlanSpec {
        id: "plan-dist".to_owned(),
        name: "Dist Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::ConstantRps,
            max_vus: 4,
            target_rps: Some(40),
            duration_sec: Some(2),
            stages: Vec::new(),
        },
        datasets: vec![DatasetBindingSpec {
            name: "csv".to_owned(),
            asset_key: "datasets/users.csv".to_owned(),
            sharing_mode: DatasetSharingMode::Sequential,
            has_header: true,
        }],
        sla_rules: vec![
            SlaRuleSpec {
                metric: "error_rate".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 0.05,
                abort_on_breach: false,
            },
            SlaRuleSpec {
                metric: "p99_ms".to_owned(),
                operator: SlaOperator::Lt,
                threshold: 2_000.0,
                abort_on_breach: false,
            },
        ],
        push_report_to_server: false,
    };

    let project = build_distributed_project(mock_port, plan, true);
    let mut inline_csvs = BTreeMap::new();
    inline_csvs.insert(
        "datasets/users.csv".to_owned(),
        b"uid\nu0\nu1\nu2\nu3\n".to_vec(),
    );

    let (tick_tx, mut tick_rx) = mpsc::channel(64);
    let ctrl_cfg = LoadControllerConfig::new(
        project,
        "plan-dist",
        LoadReportSource::Cli,
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(EmptySecrets),
    )
    .with_inline_csvs(inline_csvs)
    .with_on_tick(tick_tx);

    let endpoints = vec![
        RemoteWorkerEndpoint::new(format!("http://{addr1}"))
            .with_auth_token(Some("worker-cluster-secret-token".to_owned())),
        RemoteWorkerEndpoint::new(format!("http://{addr2}"))
            .with_auth_token(Some("worker-cluster-secret-token".to_owned())),
    ];

    let output = run_distributed_remote_load_plan(ctrl_cfg, &endpoints)
        .await
        .expect("distributed remote run succeeds");

    // 1. Setup & Teardown MUST execute strictly ONCE on controller!
    assert_eq!(counters.setup_hits.load(Ordering::SeqCst), 1);
    assert_eq!(counters.teardown_hits.load(Ordering::SeqCst), 1);

    // 2. Post-setup variable (`seed_flag = "ok"`) propagated to both remote workers & CSV rows served!
    let main_hits = counters.main_hits.load(Ordering::SeqCst);
    assert!(main_hits >= 10, "expected >= 10 distributed main hits, got {main_hits}");
    assert_eq!(output.report.summary.total_requests, main_hits);
    assert_eq!(output.report.format, LOAD_REPORT_FORMAT);
    assert!(output.report.sla_passed);

    {
        let seen_map = counters.seen_users_by_worker.lock().unwrap();
        let ok_uids: HashSet<&str> = seen_map
            .get("ok")
            .expect("setup variable `ok` reached main_1")
            .iter()
            .map(String::as_str)
            .collect();
        assert!(ok_uids.len() >= 2, "CSV users across 2 workers must populate multiple UIDs");
    }

    // 3. Lossless HdrHistogram merge count matches total_requests!
    let b64 = output
        .report
        .hdr_histogram_b64
        .as_deref()
        .expect("merged histogram b64 present");
    let merged = decode_hdr_histogram_b64(b64).expect("decode merged hdr");
    assert_eq!(merged.len(), output.report.summary.total_requests);

    // 4. Ticks streamed cleanly over HTTP/2 gRPC!
    let mut tick_count = 0usize;
    while tick_rx.try_recv().is_ok() {
        tick_count += 1;
    }
    assert!(tick_count >= 1, "expected live ticks streamed over HTTP/2 gRPC");

    // 5. UniqueOnce sharding across 2 workers: 6 rows (`u0..u5`), csv_stride = 2 -> exact disjoint 6 hits!
    let unique_plan = LoadPlanSpec {
        id: "plan-unique".to_owned(),
        name: "Unique Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 2,
            target_rps: None,
            duration_sec: Some(5),
            stages: Vec::new(),
        },
        datasets: vec![DatasetBindingSpec {
            name: "csv".to_owned(),
            asset_key: "datasets/unique_users.csv".to_owned(),
            sharing_mode: DatasetSharingMode::UniqueOnce,
            has_header: true,
        }],
        sla_rules: Vec::new(),
        push_report_to_server: false,
    };
    let unique_proj = build_distributed_project(mock_port, unique_plan, false);
    let mut unique_csvs = BTreeMap::new();
    unique_csvs.insert(
        "datasets/unique_users.csv".to_owned(),
        b"uid\nu0\nu1\nu2\nu3\nu4\nu5\n".to_vec(),
    );
    counters.seen_users_by_worker.lock().unwrap().clear();
    counters.main_hits.store(0, Ordering::SeqCst);

    let unique_out = tokio::time::timeout(
        Duration::from_secs(10),
        run_distributed_remote_load_plan(
            LoadControllerConfig::new(
                unique_proj,
                "plan-unique",
                LoadReportSource::Cli,
                Arc::new(DesktopLocalPolicy::default()),
                Arc::new(EmptySecrets),
            )
            .with_inline_csvs(unique_csvs),
            &endpoints,
        ),
    )
    .await
    .expect("plan-unique must finish within 10s")
    .expect("UniqueOnce distributed run succeeds");

    assert_eq!(unique_out.report.summary.total_requests, 6);
    assert_eq!(counters.main_hits.load(Ordering::SeqCst), 6);
    let unique_seen: HashSet<String> = counters
        .seen_users_by_worker
        .lock()
        .unwrap()
        .get("none")
        .expect("unique rows recorded")
        .iter()
        .cloned()
        .collect();
    assert_eq!(unique_seen.len(), 6, "all 6 CSV rows must be consumed disjointly once across workers");

    srv1.shutdown().await;
    srv2.shutdown().await;
    let _ = stop_mock.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distributed_worker_auth_rejection_health_outbound_block_and_stop_slice_cancel() {
    let (mock_port, counters, stop_mock) = spawn_counter_http_server().await;

    let server_cfg = RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()))
        .with_auth_token(Some("expected-token-xyz".to_owned()));
    let srv = GrpcRemoteWorkerServer::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
        .await
        .expect("bind");
    let addr = srv.addr();

    let long_plan = LoadPlanSpec {
        id: "plan-stop".to_owned(),
        name: "Stop Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 2,
            target_rps: None,
            duration_sec: Some(15),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: Vec::new(),
        push_report_to_server: false,
    };
    let project = build_distributed_project(mock_port, long_plan, true);
    let ctx = RemoteWorkerRuntimeContext::sanitized(
        project.clone(),
        BTreeMap::new(),
        Vec::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        2_000,
        4,
    )
    .expect("sanitized");

    // Wrong auth token -> UNAUTHENTICATED (status 16) and token NOT leaked
    let bad_worker = GrpcRemoteWorker::new(
        RemoteWorkerConfig::new(
            format!("http://{addr}"),
            Arc::new(DesktopLocalPolicy::default()),
            ctx.clone(),
        )
        .with_auth_token(Some("wrong-token".to_owned())),
    );
    let auth_err = bad_worker.health().await.expect_err("must reject bad token");
    assert!(auth_err.en.contains("16"), "expected gRPC UNAUTHENTICATED 16, got {}", auth_err.en);

    // Valid token -> Health OK
    let good_worker = GrpcRemoteWorker::new(
        RemoteWorkerConfig::new(
            format!("http://{addr}"),
            Arc::new(DesktopLocalPolicy::default()),
            ctx.clone(),
        )
        .with_auth_token(Some("expected-token-xyz".to_owned())),
    );
    let (ready, active) = good_worker.health().await.expect("health ok");
    assert!(ready);
    assert_eq!(active, 0);

    // ServerStrictPolicy blocks loopback worker dial BEFORE connect!
    let strict_worker = GrpcRemoteWorker::new(
        RemoteWorkerConfig::new(
            format!("http://{addr}"),
            Arc::new(ServerStrictPolicy::default()),
            ctx,
        )
        .with_auth_token(Some("expected-token-xyz".to_owned())),
    );
    let ssrf_err = strict_worker.health().await.expect_err("strict policy blocks loopback");
    assert_eq!(ssrf_err.code, "outbound.ssrf_blocked");

    // Mid-flight cancel_rx triggers StopSlice over HTTP/2 gRPC and runs teardown!
    let (cancel_tx, cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        let _ = cancel_tx.send(true);
    });

    let ctrl_cfg = LoadControllerConfig::new(
        project,
        "plan-stop",
        LoadReportSource::Cli,
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(EmptySecrets),
    )
    .with_cancel_rx(cancel_rx);

    let started = std::time::Instant::now();
    let out = run_distributed_remote_load_plan(
        ctrl_cfg,
        &[RemoteWorkerEndpoint::new(format!("http://{addr}"))
            .with_auth_token(Some("expected-token-xyz".to_owned()))],
    )
    .await
    .expect("cancelled slice still produces partial report & teardown");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "StopSlice cancel must finish far before 15s plan"
    );
    assert_eq!(counters.setup_hits.load(Ordering::SeqCst), 1);
    assert_eq!(counters.teardown_hits.load(Ordering::SeqCst), 1);
    let _ = out;

    srv.shutdown().await;
    let _ = stop_mock.send(());
}

#[tokio::test]
async fn distributed_load_plan_validates_empty_workers_and_runs_teardown_on_worker_error() {
    struct FailingWorker;
    #[async_trait::async_trait]
    impl LoadWorker for FailingWorker {
        async fn execute_slice(
            &self,
            _slice: WorkSlice,
            _on_tick: mpsc::Sender<MetricsTick>,
        ) -> Result<simmock_runner::FinalWorkerReport, BilingualError> {
            Err(BilingualError::new("test.fail", "模拟失败", "simulated failure"))
        }
        async fn stop_slice(&self, _slice_id: &str) -> Result<(), BilingualError> {
            Ok(())
        }
    }

    let (mock_port, counters, stop_mock) = spawn_counter_http_server().await;
    let plan = LoadPlanSpec {
        id: "plan-err".to_owned(),
        name: "Err Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 1,
            target_rps: None,
            duration_sec: Some(1),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: Vec::new(),
        push_report_to_server: false,
    };
    let project = build_distributed_project(mock_port, plan, true);

    let empty_err = run_distributed_load_plan(
        LoadControllerConfig::new(
            project.clone(),
            "plan-err",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ),
        Vec::new(),
    )
    .await
    .expect_err("empty workers rejected");
    assert_eq!(empty_err.code, "runner.load_config_invalid");

    let worker_err = run_distributed_load_plan(
        LoadControllerConfig::new(
            project,
            "plan-err",
            LoadReportSource::Cli,
            Arc::new(DesktopLocalPolicy::default()),
            Arc::new(EmptySecrets),
        ),
        vec![Arc::new(FailingWorker)],
    )
    .await
    .expect_err("failing worker propagates error");
    assert_eq!(worker_err.code, "test.fail");
    assert_eq!(counters.setup_hits.load(Ordering::SeqCst), 1);
    assert_eq!(counters.teardown_hits.load(Ordering::SeqCst), 1);

    let oversized = encode_grpc_frame(&vec![0u8; MAX_GRPC_FRAME_BYTES + 1]);
    assert!(oversized.len() > MAX_GRPC_FRAME_BYTES);

    let _ = stop_mock.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_worker_blocks_missing_inline_csv_and_recovers_on_pre_cancel_and_client_drop() {
    use simmock_protocol::{AssetKind, AssetManifestEntry};

    let (mock_port, _counters, stop_mock) = spawn_counter_http_server().await;
    let worker_cfg = RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()));
    let srv = GrpcRemoteWorkerServer::bind("127.0.0.1:0".parse().unwrap(), worker_cfg)
        .await
        .expect("bind worker");
    let worker_url = format!("http://{}", srv.addr());

    // 1. Worker with asset_root=None must reject on-disk CSV references when inline_csvs is missing.
    let plan_csv = LoadPlanSpec {
        id: "plan-csv-guard".to_owned(),
        name: "CSV Guard Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        push_report_to_server: false,
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 1,
            target_rps: None,
            duration_sec: Some(2),
            stages: Vec::new(),
        },
        datasets: vec![DatasetBindingSpec {
            name: "csv".to_owned(),
            asset_key: "escape-key".to_owned(),
            sharing_mode: DatasetSharingMode::Sequential,
            has_header: true,
        }],
        sla_rules: Vec::new(),
    };
    let mut proj_csv = build_distributed_project(mock_port, plan_csv, false);
    proj_csv.assets_manifest = vec![AssetManifestEntry {
        asset_key: "escape-key".to_owned(),
        kind: AssetKind::DatasetCsv,
        relative_path: "../../etc/passwd".to_owned(),
        sha256: "00".repeat(32),
        size_bytes: 10,
        mime_type: "text/csv".to_owned(),
    }];
    let ctx_csv = RemoteWorkerRuntimeContext::sanitized(
        proj_csv,
        BTreeMap::new(),
        Vec::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        5_000,
        2,
    )
    .expect("ctx csv");
    let worker_csv = GrpcRemoteWorker::new(RemoteWorkerConfig::new(
        worker_url.clone(),
        Arc::new(DesktopLocalPolicy::default()),
        ctx_csv,
    ));
    let (tick_tx, _tick_rx) = mpsc::channel(8);
    let err_csv = worker_csv
        .execute_slice(
            WorkSlice {
                slice_id: "slice-csv-guard".to_owned(),
                plan_id: "plan-csv-guard".to_owned(),
                scenario_id: "scn-dist".to_owned(),
                target_env_slug: "local".to_owned(),
                worker_index: 0,
                total_workers: 1,
                max_vus: 1,
                target_rps: None,
                duration_sec: 2,
                csv_offset: 0,
                csv_stride: 1,
            },
            tick_tx,
        )
        .await
        .expect_err("missing inline csv with asset_root=None must fail");
    assert!(err_csv.en.contains("missing inline CSV"), "got: {}", err_csv.en);

    // 2. Pre-cancelled StopSlice prevents subsequent ExecuteSlice from running iterations.
    let plan_long = LoadPlanSpec {
        id: "plan-long".to_owned(),
        name: "Long Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        push_report_to_server: false,
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 1,
            target_rps: None,
            duration_sec: Some(20),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: Vec::new(),
    };
    let proj_long = build_distributed_project(mock_port, plan_long, false);
    let ctx_long = RemoteWorkerRuntimeContext::sanitized(
        proj_long,
        BTreeMap::new(),
        Vec::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        5_000,
        2,
    )
    .expect("ctx long");
    let worker_long = GrpcRemoteWorker::new(RemoteWorkerConfig::new(
        worker_url.clone(),
        Arc::new(DesktopLocalPolicy::default()),
        ctx_long,
    ));
    worker_long
        .stop_slice("slice-pre-cancel")
        .await
        .expect("pre-cancel rpc");
    let (tick_tx2, _tick_rx2) = mpsc::channel(8);
    let pre_report = worker_long
        .execute_slice(
            WorkSlice {
                slice_id: "slice-pre-cancel".to_owned(),
                plan_id: "plan-long".to_owned(),
                scenario_id: "scn-dist".to_owned(),
                target_env_slug: "local".to_owned(),
                worker_index: 0,
                total_workers: 1,
                max_vus: 1,
                target_rps: None,
                duration_sec: 20,
                csv_offset: 0,
                csv_stride: 1,
            },
            tick_tx2,
        )
        .await
        .expect("pre-cancelled slice finishes cleanly");
    assert_eq!(pre_report.requests_total, 0);

    // 3. Dropping client mid-slice triggers server disconnect cancellation and frees active_slices.
    let worker_drop = worker_long.clone();
    let (tick_tx3, _tick_rx3) = mpsc::channel(8);
    let handle = tokio::spawn(async move {
        let _ = worker_drop
            .execute_slice(
                WorkSlice {
                    slice_id: "slice-client-drop".to_owned(),
                    plan_id: "plan-long".to_owned(),
                    scenario_id: "scn-dist".to_owned(),
                    target_env_slug: "local".to_owned(),
                    worker_index: 0,
                    total_workers: 1,
                    max_vus: 1,
                    target_rps: None,
                    duration_sec: 20,
                    csv_offset: 0,
                    csv_stride: 1,
                },
                tick_tx3,
            )
            .await;
    });

    let mut observed_active = false;
    for _ in 0..30 {
        let (_, active) = worker_long.health().await.expect("health poll");
        if active == 1 {
            observed_active = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(observed_active, "slice should register active before drop");

    handle.abort();
    let _ = handle.await;

    let mut freed = false;
    for _ in 0..40 {
        let (_, active) = worker_long.health().await.expect("health after drop");
        if active == 0 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "dropped client stream must cancel slice and clear active_slices");

    srv.shutdown().await;
    let _ = stop_mock.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sibling_fail_fast_cancels_surviving_worker_without_waiting_full_duration() {
    let (mock_port, counters, stop_mock) = spawn_counter_http_server().await;
    let srv_ok = GrpcRemoteWorkerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()))
            .with_auth_token(Some("shared-token".to_owned())),
    )
    .await
    .expect("bind ok worker");
    let srv_bad = GrpcRemoteWorkerServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()))
            .with_auth_token(Some("different-token".to_owned())),
    )
    .await
    .expect("bind mismatch worker");

    let plan = LoadPlanSpec {
        id: "plan-failfast".to_owned(),
        name: "Fail-fast Plan".to_owned(),
        scenario_id: "scn-dist".to_owned(),
        target_env_slug: "local".to_owned(),
        push_report_to_server: false,
        profile: LoadProfileSpec {
            mode: LoadProfileMode::FixedVu,
            max_vus: 2,
            target_rps: None,
            duration_sec: Some(25),
            stages: Vec::new(),
        },
        datasets: Vec::new(),
        sla_rules: Vec::new(),
    };
    let project = build_distributed_project(mock_port, plan, true);
    let cfg = LoadControllerConfig::new(
        project,
        "plan-failfast",
        LoadReportSource::Cli,
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(EmptySecrets),
    );

    let endpoints = vec![
        RemoteWorkerEndpoint::new(format!("http://{}", srv_ok.addr()))
            .with_auth_token(Some("shared-token".to_owned())),
        RemoteWorkerEndpoint::new(format!("http://{}", srv_bad.addr()))
            .with_auth_token(Some("shared-token".to_owned())),
    ];

    let started = std::time::Instant::now();
    let err = run_distributed_remote_load_plan(cfg, &endpoints)
        .await
        .expect_err("auth mismatch on sibling worker must fail distributed plan");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "sibling fail-fast should abort well under 25s (elapsed={elapsed:?})"
    );
    assert!(err.en.contains("16"), "expected UNAUTHENTICATED, got: {}", err.en);
    assert_eq!(counters.setup_hits.load(Ordering::SeqCst), 1);
    assert_eq!(counters.teardown_hits.load(Ordering::SeqCst), 1);

    srv_ok.shutdown().await;
    srv_bad.shutdown().await;
    let _ = stop_mock.send(());
}
