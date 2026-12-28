//! Command-line interface and isolated load-test worker for SimMock.

mod worker_ipc;
mod workspace;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use simmock_matcher::{compile_linear_regex, MatchOperator, MatchType, StubCandidate};
use simmock_protocol::{
    compute_project_sync_plan, compute_stats, current_rfc3339, export_api_to_curl,
    export_native_json, export_openapi_json, export_openapi_yaml, export_postman_collection,
    import_curl, import_har, import_native_json, import_openapi, import_postman_collection,
    import_postman_environment, import_proto, import_websocat, project_canonical_sha256,
    validate_project_json_secrets, validate_project_secrets, ApiSpec, AssetKind, BankSpec,
    EnvironmentScope, ImportFormat as ProtocolImportFormat, ImportOptions,
    ImportReport, LoadReportSource, ProjectMeta, ProtocolKind, ScenarioSpec, ScenarioStepKind,
    ScenarioStepSpec, SimMockProjectEnvelope, SyncAction, SyncEntityKind, SyncPlan, PROJECT_FORMAT,
};
use simmock_runner::error::sanitize_ascii;
use simmock_runner::{
    detect_main_bank_ops, run_distributed_remote_load_plan, run_load_plan,
    scenario_report_to_junit_xml, validate_sla_rules, GrpcRemoteWorkerServer,
    LoadControllerConfig, MockServerConfig, MockServerHandle, RemoteWorkerEndpoint,
    RemoteWorkerServerConfig, RunnerHttpClient, RunnerHttpRequest, ScenarioExecutor,
    ScenarioRunConfig, MAX_BANK_POOL_CONNECTIONS,
};
use simmock_template::{
    BilingualError, DesktopLocalPolicy, OutboundBlockedError, OutboundCaller, OutboundContext,
    OutboundPolicy, TemplateEngine,
};
use url::{Host, Url};

use crate::workspace::{
    is_loopback_target_url, load_plan_dataset_csvs, load_validated_project, resolve_env_base_url,
    scrub_bilingual_error, validate_relative_asset_path, write_text_file, EnvSecretProvider,
};

#[derive(Debug, Parser)]
#[command(
    name = "simmock-cli",
    about = "SimMock core CLI and isolated load-test worker",
    arg_required_else_help = true
)]
struct Cli {
    /// Print wired workspace crate names and exit.
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a project JSON file or plain-text workspace directory.
    Validate(ValidateArgs),
    /// Manage the headless multi-protocol mock server.
    Mock(MockArgs),
    /// Execute a three-phase scenario and emit test reports.
    Run(RunArgs),
    /// Execute a load-test plan and optionally push reports to a server.
    Load(LoadArgs),
    /// Run in controlled load-test worker mode.
    Worker(WorkerArgs),
    /// Import an external specification or collection into a SimMock workspace.
    Import(ImportArgs),
    /// Export a SimMock workspace into another format.
    Export(ExportArgs),
    /// Synchronize local and server environments with a remote SimMock server.
    Sync(SyncArgs),
}

#[derive(Debug, Args)]
struct ValidateArgs {
    /// Path to a project JSON file or workspace directory containing simmock.project.json.
    path: PathBuf,
    /// Enforce strict structural checks in addition to secret hygiene.
    #[arg(long)]
    strict: bool,
}

#[derive(Debug, Args)]
struct MockArgs {
    #[command(subcommand)]
    command: MockCommands,
}

#[derive(Debug, Subcommand)]
enum MockCommands {
    /// Start the multi-protocol mock server on a single port.
    Serve(MockServeArgs),
}

#[derive(Debug, Args)]
struct MockServeArgs {
    /// Path to the SimMock workspace directory or project file.
    dir: PathBuf,
    /// Listening TCP port for the multi-protocol listener.
    #[arg(long, default_value_t = 9001)]
    port: u16,
    /// Bind on all interfaces (0.0.0.0) for LAN access instead of loopback only.
    #[arg(long)]
    lan: bool,
    /// Allow resolving mock secret variables from process environment variables (disabled by default).
    #[arg(long)]
    allow_env_secrets: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Path to the SimMock workspace directory or project file.
    dir: PathBuf,
    /// Scenario identifier to execute.
    #[arg(long)]
    scenario: String,
    /// Target environment slug.
    #[arg(long)]
    env: Option<String>,
    /// Output path for a JUnit XML report.
    #[arg(long)]
    junit: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct LoadArgs {
    /// Path to the SimMock workspace directory or project file.
    dir: PathBuf,
    /// Load plan identifier to execute.
    #[arg(long)]
    plan: String,
    /// Optional SimMock server URL for archiving the load report.
    #[arg(long)]
    push_server: Option<String>,
    /// Environment variable name holding the server API token.
    #[arg(long)]
    token_env: Option<String>,
    /// Confirm execution against non-loopback target hosts.
    #[arg(long)]
    confirm_target: bool,
    /// Optional comma-separated list of remote gRPC worker URLs for distributed execution.
    #[arg(long, value_delimiter = ',')]
    remote_workers: Vec<String>,
    /// Environment variable name holding the shared Bearer token for remote workers.
    #[arg(long)]
    worker_token_env: Option<String>,
}

#[derive(Debug, Args)]
struct WorkerArgs {
    /// Communicate with the controller over newline-delimited JSON on stdio.
    #[arg(long)]
    stdio_ipc: bool,
    /// Listen for distributed load control RPCs over HTTP/2 gRPC on this socket address.
    #[arg(long)]
    grpc_listen: Option<SocketAddr>,
    /// Environment variable name holding the Bearer token required by the gRPC worker.
    #[arg(long)]
    auth_token_env: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormat {
    Simmock,
    Postman,
    Openapi,
    Curl,
    Har,
    Proto,
    Websocat,
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// Input format to import from.
    format: ImportFormat,
    /// Source file path to import.
    input: PathBuf,
    /// Output workspace directory or project JSON path.
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Simmock,
    Openapi,
    Postman,
    Har,
    Curl,
}

#[derive(Debug, Args)]
struct ExportArgs {
    /// Source SimMock workspace directory or project file.
    dir: PathBuf,
    /// Target export format.
    format: ExportFormat,
    /// Output file path.
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
}

#[derive(Debug, Args)]
struct SyncArgs {
    #[command(subcommand)]
    command: SyncCommands,
}

#[derive(Debug, Subcommand)]
enum SyncCommands {
    /// Pull updates from a remote SimMock server into the workspace.
    Pull(SyncPullArgs),
    /// Push local workspace changes to a remote SimMock server.
    Push(SyncPushArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EnvScopeArg {
    Local,
    Server,
}

impl EnvScopeArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Server => "server",
        }
    }

    const fn matches_scope(self, scope: EnvironmentScope) -> bool {
        matches!(
            (self, scope),
            (Self::Local, EnvironmentScope::Local) | (Self::Server, EnvironmentScope::Server)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConflictStrategyArg {
    Abort,
    PreferLocal,
    PreferRemote,
}

impl ConflictStrategyArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Abort => "abort",
            Self::PreferLocal => "prefer_local",
            Self::PreferRemote => "prefer_remote",
        }
    }
}

#[derive(Debug, Args)]
struct SyncPullArgs {
    /// Path to the SimMock workspace directory.
    dir: PathBuf,
    /// Remote SimMock server URL.
    #[arg(long)]
    server: Option<String>,
    /// Restrict synchronization to a single environment scope.
    #[arg(long, value_enum)]
    env_scope: Option<EnvScopeArg>,
}

#[derive(Debug, Args)]
struct SyncPushArgs {
    /// Path to the SimMock workspace directory.
    dir: PathBuf,
    /// Remote SimMock server URL.
    #[arg(long)]
    server: Option<String>,
    /// Restrict synchronization to a single environment scope.
    #[arg(long, value_enum)]
    env_scope: Option<EnvScopeArg>,
    /// Conflict resolution strategy when remote changes diverge.
    #[arg(long, value_enum, default_value_t = ConflictStrategyArg::Abort)]
    conflict: ConflictStrategyArg,
}

#[derive(Debug)]
struct CliOutcome {
    stdout: Option<String>,
    exit_code: ExitCode,
}

impl CliOutcome {
    fn ok_stdout(msg: String) -> Self {
        Self {
            stdout: Some(msg),
            exit_code: ExitCode::SUCCESS,
        }
    }

    fn silent_ok() -> Self {
        Self {
            stdout: None,
            exit_code: ExitCode::SUCCESS,
        }
    }
}

fn format_workspace_info() -> String {
    format!(
        "simmock-cli -> ({}, {})",
        simmock_protocol::crate_name(),
        simmock_runner::crate_name()
    )
}

// ---------------------------------------------------------------------------
// 1. validate
// ---------------------------------------------------------------------------

fn execute_validate(args: &ValidateArgs) -> Result<CliOutcome, BilingualError> {
    let ws = load_validated_project(&args.path)?;

    if args.strict {
        run_strict_project_checks(&ws.project)?;
    }

    let digest = project_canonical_sha256(&ws.project)?;
    Ok(CliOutcome::ok_stdout(format!(
        "OK: `{}` validated (project={}, sha256={})",
        ws.project_file.display(),
        ws.project.project.code,
        digest
    )))
}

fn run_strict_project_checks(project: &SimMockProjectEnvelope) -> Result<(), BilingualError> {
    if project.project.code.trim().is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_project_code",
            "严格校验失败：project.code 不能为空",
            "Strict validation failed: project.code must not be empty",
        ));
    }

    let mut engine = TemplateEngine::new().with_locale(Some(project.project.faker_locale.as_str()));
    let placeholder_ctx = build_strict_template_context(project);

    for api in &project.apis {
        if api.match_type == MatchType::Regex {
            compile_linear_regex(&api.path)?;
        }

        validate_assertion_regexes(&api.assertions)?;
        validate_step_regexes(&api.pre_steps)?;
        validate_step_regexes(&api.post_steps)?;

        for stub in &api.examples {
            let candidate = StubCandidate::from_maps(
                stub.name.clone(),
                stub.match_mode,
                stub.is_default,
                stub.sort_order,
                Some(&stub.match_headers),
                Some(&stub.match_query),
                Some(&stub.match_path_params),
                Some(&stub.match_body),
            );
            for rule in &candidate.predicates {
                if rule.operator == MatchOperator::Matches {
                    if let Some(Value::String(pattern)) = &rule.expected {
                        if !pattern.contains("${") {
                            compile_linear_regex(pattern)?;
                        }
                    }
                }
            }

            if let Some(ws_rules) = &stub.ws_rules {
                for on_msg in &ws_rules.on_message {
                    if on_msg.match_operator == MatchOperator::Matches
                        && !on_msg.match_value.contains("${")
                    {
                        compile_linear_regex(&on_msg.match_value)?;
                    }
                }
            }

            validate_step_regexes(&stub.pre_steps)?;

            for header_val in stub.response_headers.values() {
                if header_val.contains("${") {
                    if let Err(err) = engine.render_text(header_val, &placeholder_ctx) {
                        if is_static_template_error(&err) {
                            return Err(err);
                        }
                    }
                }
            }

            if !stub.response_body.trim().is_empty() {
                validate_stub_response_template(&mut engine, &stub.response_body, &placeholder_ctx)?;
            }
        }
    }

    for scenario in &project.scenarios {
        validate_step_regexes(&scenario.setup_steps)?;
        validate_step_regexes(&scenario.main_steps)?;
        validate_step_regexes(&scenario.teardown_steps)?;
    }

    for plan in &project.load_plans {
        validate_sla_rules(&plan.sla_rules)?;
    }

    Ok(())
}

fn validate_assertion_regexes(
    assertions: &[simmock_protocol::AssertionSpec],
) -> Result<(), BilingualError> {
    for assertion in assertions {
        if assertion.operator == MatchOperator::Matches {
            if let Some(Value::String(pattern)) = &assertion.expected {
                if !pattern.contains("${") {
                    compile_linear_regex(pattern)?;
                }
            }
        }
    }
    Ok(())
}

fn validate_step_regexes(steps: &[ScenarioStepSpec]) -> Result<(), BilingualError> {
    for step in steps {
        validate_assertion_regexes(&step.assertions)?;
        for extract in &step.extract {
            if extract.source.eq_ignore_ascii_case("regex") && !extract.expr.contains("${") {
                compile_linear_regex(&extract.expr)?;
            }
        }
    }
    Ok(())
}

fn build_strict_template_context(project: &SimMockProjectEnvelope) -> Value {
    let mut vars = serde_json::Map::new();
    if let Some(env) = project
        .environments
        .iter()
        .find(|e| e.is_default)
        .or_else(|| project.environments.first())
    {
        for v in &env.variables {
            if !v.is_secret {
                if let Some(val) = &v.default_value {
                    vars.insert(v.key.clone(), Value::String(val.clone()));
                }
            }
        }
    }
    json!({
        "req": {
            "method": "GET",
            "path": "/",
            "headers": {},
            "query": {},
            "path_params": {},
            "body": {},
        },
        "vars": vars,
        "csv": {},
        "bank": {},
    })
}

fn is_static_template_error(err: &BilingualError) -> bool {
    !matches!(
        err.code.as_str(),
        "template.undefined_variable" | "template.http_disabled"
    )
}

fn validate_stub_response_template(
    engine: &mut TemplateEngine,
    response_body: &str,
    placeholder_ctx: &Value,
) -> Result<(), BilingualError> {
    if let Ok(parsed_json) = serde_json::from_str::<Value>(response_body) {
        // First inspect every string leaf independently so an earlier runtime-variable reference
        // (`${req.body.id}`) does not mask a syntax error in a sibling field.
        validate_json_template_leaves(engine, &parsed_json, placeholder_ctx)?;

        if let Err(err) = engine.render_json(&parsed_json, placeholder_ctx) {
            if is_static_template_error(&err) {
                return Err(err);
            }
        }
        return Ok(());
    }

    if let Err(err) = engine.render_text(response_body, placeholder_ctx) {
        if is_static_template_error(&err) {
            return Err(err);
        }
    }
    Ok(())
}

fn validate_json_template_leaves(
    engine: &mut TemplateEngine,
    node: &Value,
    placeholder_ctx: &Value,
) -> Result<(), BilingualError> {
    match node {
        Value::String(s) => {
            if s.contains("${") {
                if let Err(err) = engine.render_text(s, placeholder_ctx) {
                    if is_static_template_error(&err) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_json_template_leaves(engine, item, placeholder_ctx)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            // Skip inside `$raw` payloads because they are intentionally unevaluated literals.
            if map.len() == 1 && map.contains_key("$raw") {
                return Ok(());
            }
            // Validate object-level `$` directive names/typos/homoglyphs directly via empty-value probe.
            let mut key_probe = serde_json::Map::new();
            for key in map.keys() {
                if key.starts_with('$') {
                    key_probe.insert(key.clone(), Value::Null);
                }
            }
            if !key_probe.is_empty() {
                if let Err(err) = engine.render_json(&Value::Object(key_probe), placeholder_ctx) {
                    if matches!(
                        err.code.as_str(),
                        "template.directive_repeat_object_key"
                            | "template.directive_homoglyph"
                            | "template.directive_typo"
                            | "template.unknown_directive"
                    ) {
                        return Err(err);
                    }
                }
            }
            for (k, v) in map {
                if k == "$raw" {
                    continue;
                }
                validate_json_template_leaves(engine, v, placeholder_ctx)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// 2. mock serve
// ---------------------------------------------------------------------------

async fn execute_mock_serve(args: &MockServeArgs) -> Result<CliOutcome, BilingualError> {
    let ws = load_validated_project(&args.dir)?;
    let ip = if args.lan {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let bind_addr = SocketAddr::new(IpAddr::V4(ip), args.port);

    let mut cfg = MockServerConfig::new(ws.project, Arc::new(DesktopLocalPolicy::default()))
        .with_bind_addr(bind_addr)
        .with_asset_root(ws.workspace_dir)
        .with_proto_sources(ws.proto_sources);
    if args.allow_env_secrets {
        cfg = cfg
            .with_secrets(Arc::new(EnvSecretProvider))
            .with_resolve_mock_secrets(true);
    }

    let handle = MockServerHandle::start(cfg).await?;

    let ready = json!({
        "status": "listening",
        "addr": handle.local_addr().to_string(),
        "port": handle.port(),
    });
    println!("{ready}");
    let _ = std::io::stdout().flush();

    wait_for_shutdown_signal().await;
    handle.shutdown().await;
    Ok(CliOutcome::silent_ok())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

// ---------------------------------------------------------------------------
// 3. run
// ---------------------------------------------------------------------------

async fn execute_run(args: &RunArgs) -> Result<CliOutcome, BilingualError> {
    let ws = load_validated_project(&args.dir)?;

    let mut cfg = ScenarioRunConfig::new(
        ws.project,
        Arc::new(DesktopLocalPolicy::default()),
        Arc::new(EnvSecretProvider),
    )
    .with_proto_sources(ws.proto_sources)
    .with_sqlite_root(ws.workspace_dir);

    if let Some(env_slug) = &args.env {
        cfg = cfg.with_env_slug(env_slug.clone());
    }

    let executor = ScenarioExecutor::build(cfg).await?;
    let report_res = executor.run_scenario(&args.scenario).await;
    executor.close().await;
    let report = report_res?;

    if let Some(junit_path) = &args.junit {
        let xml = scenario_report_to_junit_xml(&report);
        write_text_file(junit_path, &xml)?;
    }

    let rendered = serde_json::to_string_pretty(&report).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("场景执行报告序列化失败: {detail}"),
            format!(
                "Failed to serialize scenario report: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome {
        stdout: Some(rendered),
        exit_code: if report.passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    })
}

// ---------------------------------------------------------------------------
// 4. load
// ---------------------------------------------------------------------------

async fn execute_load(args: &LoadArgs) -> Result<CliOutcome, BilingualError> {
    let (remote_endpoints, worker_token) = resolve_remote_worker_endpoints(args)?;
    let ws = load_validated_project(&args.dir)?;

    let plan = ws
        .project
        .load_plans
        .iter()
        .find(|p| p.id == args.plan)
        .ok_or_else(|| {
            BilingualError::new(
                "cli.load_plan_not_found",
                format!("未找到标识为 `{}` 的压测计划", args.plan),
                format!(
                    "Load plan `{}` not found in project",
                    sanitize_ascii(&args.plan)
                ),
            )
        })?
        .clone();

    let scenario = ws
        .project
        .scenarios
        .iter()
        .find(|s| s.id == plan.scenario_id)
        .ok_or_else(|| {
            BilingualError::new(
                "cli.scenario_not_found",
                format!("压测计划引用的场景 `{}` 不存在", plan.scenario_id),
                format!(
                    "Scenario `{}` referenced by load plan not found",
                    sanitize_ascii(&plan.scenario_id)
                ),
            )
        })?;

    // Guard non-loopback target hosts unless `--confirm-target` is explicitly supplied.
    if !args.confirm_target {
        if let Some(base_url) =
            resolve_effective_load_base_url(&ws.project, Some(&plan.target_env_slug), scenario)
        {
            if !is_loopback_target_url(&base_url) {
                return Err(BilingualError::new(
                    "cli.target_confirmation_required",
                    format!(
                        "压测目标环境 `{}` 的有效 BASE_URL `{base_url}` 非本机回环地址，请显式传入 `--confirm-target` 确认压测目标",
                        plan.target_env_slug
                    ),
                    format!(
                        "Target environment `{}` effective BASE_URL `{}` is non-loopback; pass `--confirm-target` to confirm load execution",
                        sanitize_ascii(&plan.target_env_slug),
                        sanitize_ascii(&base_url)
                    ),
                ));
            }
        }
        for (api_label, full_url) in collect_scenario_full_target_urls(scenario, &ws.project) {
            if !is_loopback_target_url(&full_url) {
                return Err(BilingualError::new(
                    "cli.target_confirmation_required",
                    format!(
                        "场景引用的接口 `{api_label}` 指向非本机回环地址 `{full_url}`，请显式传入 `--confirm-target` 确认压测目标"
                    ),
                    format!(
                        "API `{}` referenced by scenario targets non-loopback URL `{}`; pass `--confirm-target` to confirm load execution",
                        sanitize_ascii(&api_label),
                        sanitize_ascii(&full_url)
                    ),
                ));
            }
        }
    }

    // Pre-validate optional `--push-server` URL and bearer token before running the load test.
    let push_target = if let Some(server_url) = &args.push_server {
        let normalized_server = validate_http_server_url(server_url, "--push-server")?;
        let token_env = args.token_env.as_deref().unwrap_or("SIMMOCK_TOKEN");
        let token = read_non_empty_env_token(token_env, "--push-server")?;
        Some((normalized_server, token))
    } else {
        None
    };

    let main_bank_ops = detect_main_bank_ops(scenario, &ws.project);
    if !main_bank_ops.is_empty() {
        let notice = json!({
            "level": "warning",
            "code": "cli.main_loop_bank_ops_warning",
            "zh": format!(
                "检测到压测主循环包含数据银行 DB/Redis 步骤 ({})，已强制限制连接池上限 <= {}",
                main_bank_ops.join(", "),
                MAX_BANK_POOL_CONNECTIONS
            ),
            "en": format!(
                "Detected data bank DB/Redis operations in load main loop ({}); enforced pool cap <= {}",
                sanitize_ascii(&main_bank_ops.join(", ")),
                MAX_BANK_POOL_CONNECTIONS
            ),
            "operations": main_bank_ops,
        });
        eprintln!("{notice}");
    }

    let outbound_policy: Arc<dyn OutboundPolicy> = if args.confirm_target {
        Arc::new(DesktopLocalPolicy::default())
    } else {
        Arc::new(LoopbackOnlyOutboundPolicy::new(
            DesktopLocalPolicy::default(),
        ))
    };

    let mut cfg = LoadControllerConfig::new(
        ws.project.clone(),
        args.plan.clone(),
        LoadReportSource::Cli,
        outbound_policy,
        Arc::new(EnvSecretProvider),
    )
    .with_asset_root(ws.workspace_dir.clone())
    .with_sqlite_root(ws.workspace_dir.clone())
    .with_proto_sources(ws.proto_sources);

    if !main_bank_ops.is_empty() {
        cfg = cfg.with_max_bank_connections(MAX_BANK_POOL_CONNECTIONS);
    }

    let output = if remote_endpoints.is_empty() {
        run_load_plan(cfg).await?
    } else {
        let inline_csvs = load_plan_dataset_csvs(&ws.workspace_dir, &ws.project, &plan)?;
        cfg = cfg.with_inline_csvs(inline_csvs);
        run_distributed_remote_load_plan(cfg, &remote_endpoints)
            .await
            .map_err(|err| scrub_bilingual_error(err, worker_token.as_deref()))?
    };

    if let Some((server_url, token)) = push_target {
        let endpoint = format!(
            "{}/api/projects/{}/load-reports",
            server_url.trim_end_matches('/'),
            percent_encode_path_segment(&ws.project.project.code)
        );
        let payload = serde_json::to_vec(&output.report).map_err(|err| {
            let detail = err.to_string();
            BilingualError::new(
                "cli.serialize_failed",
                format!("压测报告序列化失败: {detail}"),
                format!(
                    "Failed to serialize load report: {}",
                    sanitize_ascii(&detail)
                ),
            )
        })?;

        let client = RunnerHttpClient::new(
            Arc::new(DesktopLocalPolicy::default()),
            OutboundCaller::RunnerStep,
        );
        let mut req = RunnerHttpRequest::new("POST", endpoint);
        req.headers
            .insert("content-type".to_owned(), "application/json".to_owned());
        req.headers
            .insert("authorization".to_owned(), format!("Bearer {token}"));
        req.body = Some(payload);

        let resp = client
            .execute(req)
            .await
            .map_err(|err| scrub_bilingual_error(err, Some(&token)))?;

        if !(200..300).contains(&resp.status) {
            let body_preview: String = resp.body_text().chars().take(256).collect();
            let err = BilingualError::new(
                "cli.push_report_failed",
                format!(
                    "推送压测报告至服务端失败 (HTTP {}): {}",
                    resp.status, body_preview
                ),
                format!(
                    "Failed to push load report to server (HTTP {}): {}",
                    resp.status,
                    sanitize_ascii(&body_preview)
                ),
            );
            return Err(scrub_bilingual_error(err, Some(&token)));
        }
    }

    let rendered = serde_json::to_string_pretty(&output.report).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("压测报告序列化失败: {detail}"),
            format!(
                "Failed to serialize load report: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome {
        stdout: Some(rendered),
        exit_code: if output.report.sla_passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    })
}

// ---------------------------------------------------------------------------
// 5. worker
// ---------------------------------------------------------------------------

async fn execute_worker(args: &WorkerArgs) -> Result<CliOutcome, BilingualError> {
    match (args.stdio_ipc, args.grpc_listen) {
        (true, None) => {
            if args.auth_token_env.is_some() {
                return Err(BilingualError::new(
                    "cli.invalid_arguments",
                    "`--auth-token-env` 仅可与 `--grpc-listen` 搭配使用",
                    "`--auth-token-env` can only be used with `--grpc-listen`",
                ));
            }
            worker_ipc::run_stdio_ipc().await?;
            Ok(CliOutcome::silent_ok())
        }
        (false, Some(bind_addr)) => {
            let auth_token = args
                .auth_token_env
                .as_deref()
                .map(|env_name| read_non_empty_env_token(env_name, "--auth-token-env"))
                .transpose()?;
            let auth_required = auth_token.is_some();
            let cfg = RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()))
                .with_auth_token(auth_token);
            let handle = GrpcRemoteWorkerServer::bind(bind_addr, cfg).await?;

            let ready = json!({
                "status": "listening",
                "protocol": "grpc",
                "addr": handle.addr().to_string(),
                "auth_required": auth_required,
            });
            println!("{ready}");
            let _ = std::io::stdout().flush();

            wait_for_shutdown_signal().await;
            handle.shutdown().await;
            Ok(CliOutcome::silent_ok())
        }
        (true, Some(_)) => Err(BilingualError::new(
            "cli.invalid_arguments",
            "worker 子命令不可同时传入 `--stdio-ipc` 与 `--grpc-listen`",
            "The `worker` subcommand cannot combine `--stdio-ipc` and `--grpc-listen`",
        )),
        (false, None) => Err(BilingualError::new(
            "cli.invalid_arguments",
            "worker 子命令必须传入 `--stdio-ipc` 或 `--grpc-listen` 之一",
            "The `worker` subcommand requires either `--stdio-ipc` or `--grpc-listen`",
        )),
    }
}

// ---------------------------------------------------------------------------
// 6. import
// ---------------------------------------------------------------------------

fn execute_import(args: &ImportArgs) -> Result<CliOutcome, BilingualError> {
    let raw = fs::read_to_string(&args.input).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!("无法读取导入源文件 `{}`: {detail}", args.input.display()),
            format!(
                "Failed to read import source file `{}`: {}",
                sanitize_ascii(&args.input.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    let options = ImportOptions::default();
    let report: ImportReport = match args.format {
        ImportFormat::Simmock => import_native_json(&raw)?,
        ImportFormat::Postman => import_postman_any(&raw, &options)?,
        ImportFormat::Openapi => import_openapi(&raw, &options)?,
        ImportFormat::Curl => import_curl(&raw, &options)?,
        ImportFormat::Har => import_har(&raw, &options)?,
        ImportFormat::Proto => import_proto(&raw, &options)?,
        ImportFormat::Websocat => import_websocat(&raw, &options)?,
    };

    validate_project_secrets(&report.project)?;

    let (output_file, workspace_dir) = resolve_import_output_path(&args.output);
    let serialized = export_native_json(&report.project, true)?;
    write_text_file(&output_file, &serialized)?;

    // When importing `.proto`, materialize the `.proto` file referenced in `assets_manifest`
    // so the resulting workspace can immediately run `mock serve`, `run`, or `load`.
    if matches!(args.format, ImportFormat::Proto) {
        if let Some(entry) = report
            .project
            .assets_manifest
            .iter()
            .find(|a| a.kind == AssetKind::Proto)
        {
            let clean_rel = validate_relative_asset_path(&entry.relative_path)?;
            write_text_file(&workspace_dir.join(clean_rel), &raw)?;
        }
    }

    let summary = json!({
        "status": "imported",
        "format": report.format,
        "project_code": report.project.project.code,
        "output_path": output_file.display().to_string(),
        "apis_count": report.stats.apis,
        "examples_count": report.stats.examples,
        "environments_count": report.stats.environments,
        "skipped_scripts": report.skipped_scripts,
        "warnings": report.diagnostics,
        "stats": report.stats,
    });

    let rendered = serde_json::to_string_pretty(&summary).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("导入摘要序列化失败: {detail}"),
            format!(
                "Failed to serialize import summary: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome::ok_stdout(rendered))
}

fn import_postman_any(raw: &str, options: &ImportOptions) -> Result<ImportReport, BilingualError> {
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
    {
        if obj.get("values").is_some_and(Value::is_array) && !obj.contains_key("item") {
            let (env, diagnostics) = import_postman_environment(raw, options.environment_scope)?;
            let code = options
                .project_code
                .clone()
                .unwrap_or_else(|| env.slug.clone());
            let name = options
                .project_name
                .clone()
                .unwrap_or_else(|| env.name.clone());
            let project = SimMockProjectEnvelope {
                format: PROJECT_FORMAT.to_owned(),
                exported_at: current_rfc3339(),
                project: ProjectMeta {
                    code,
                    name,
                    description: String::new(),
                    faker_locale: options.faker_locale.clone(),
                    base_path: String::new(),
                    default_port: options.default_port,
                    global_headers: BTreeMap::new(),
                    upstream_proxy: None,
                },
                directories: Vec::new(),
                environments: vec![env],
                apis: Vec::new(),
                bank: BankSpec::default(),
                scenarios: Vec::new(),
                load_plans: Vec::new(),
                assets_manifest: Vec::new(),
            };
            validate_project_secrets(&project)?;
            let stats = compute_stats(&project, 0, 0);
            return Ok(ImportReport {
                format: ProtocolImportFormat::PostmanCollection,
                project,
                diagnostics,
                skipped_scripts: Vec::new(),
                stats,
            });
        }
    }

    import_postman_collection(raw, options)
}

fn resolve_import_output_path(output: &Path) -> (PathBuf, PathBuf) {
    let is_json_file = !output.is_dir()
        && output
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    if is_json_file {
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (output.to_path_buf(), dir)
    } else {
        (output.join("simmock.project.json"), output.to_path_buf())
    }
}

// ---------------------------------------------------------------------------
// 7. export
// ---------------------------------------------------------------------------

fn execute_export(args: &ExportArgs) -> Result<CliOutcome, BilingualError> {
    let ws = load_validated_project(&args.dir)?;

    let (format_label, content) = match args.format {
        ExportFormat::Simmock => ("simmock", export_native_json(&ws.project, true)?),
        ExportFormat::Openapi => {
            let wants_yaml = args
                .output
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
            if wants_yaml {
                ("openapi_yaml", export_openapi_yaml(&ws.project)?)
            } else {
                ("openapi", export_openapi_json(&ws.project)?)
            }
        }
        ExportFormat::Postman => ("postman", export_postman_collection(&ws.project)?),
        ExportFormat::Curl => {
            let base_url = resolve_env_base_url(&ws.project, None).unwrap_or_else(|| {
                format!("http://127.0.0.1:{}", ws.project.project.default_port)
            });
            let commands: Vec<String> = ws
                .project
                .apis
                .iter()
                .map(|api| {
                    let cmd = export_api_to_curl(api, &base_url);
                    if ws.project.apis.len() > 1 {
                        format!("# {}\n{cmd}", api.name)
                    } else {
                        cmd
                    }
                })
                .collect();
            ("curl", commands.join("\n\n"))
        }
        ExportFormat::Har => ("har", export_project_to_har_json(&ws.project)?),
    };

    write_text_file(&args.output, &content)?;

    let summary = json!({
        "status": "exported",
        "format": format_label,
        "project_code": ws.project.project.code,
        "apis_count": ws.project.apis.len(),
        "output_path": args.output.display().to_string(),
        "bytes_written": content.len(),
    });

    let rendered = serde_json::to_string_pretty(&summary).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("导出摘要序列化失败: {detail}"),
            format!(
                "Failed to serialize export summary: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome::ok_stdout(rendered))
}

fn export_project_to_har_json(project: &SimMockProjectEnvelope) -> Result<String, BilingualError> {
    validate_project_secrets(project)?;
    let base_url = resolve_env_base_url(project, None)
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", project.project.default_port));
    let trimmed_base = base_url.trim_end_matches('/');

    let mut entries = Vec::new();
    for api in &project.apis {
        let path = if api.path.starts_with('/') {
            api.path.clone()
        } else {
            format!("/{}", api.path)
        };
        let url = format!("{trimmed_base}{path}");
        let method = if api.method.trim().is_empty() {
            "GET".to_owned()
        } else {
            api.method.trim().to_ascii_uppercase()
        };
        let default_stub = api
            .examples
            .iter()
            .find(|stub| stub.is_default)
            .or_else(|| api.examples.first());

        let (status, resp_body, resp_headers, mime_type) = if let Some(stub) = default_stub {
            let headers: Vec<Value> = stub
                .response_headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let mime = stub
                .response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| {
                    if stub.response_format.eq_ignore_ascii_case("text") {
                        "text/plain".to_owned()
                    } else {
                        "application/json".to_owned()
                    }
                });
            (stub.status_code, stub.response_body.clone(), headers, mime)
        } else {
            (200, "{}".to_owned(), Vec::new(), "application/json".to_owned())
        };

        entries.push(json!({
            "startedDateTime": current_rfc3339(),
            "time": 0,
            "request": {
                "method": method,
                "url": url,
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": [],
                "queryString": [],
                "headersSize": -1,
                "bodySize": 0
            },
            "response": {
                "status": status,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": resp_headers,
                "content": {
                    "size": resp_body.len(),
                    "mimeType": mime_type,
                    "text": resp_body
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": resp_body.len()
            },
            "cache": {},
            "timings": { "send": 0, "wait": 0, "receive": 0 }
        }));
    }

    let har = json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "simmock-cli",
                "version": env!("CARGO_PKG_VERSION")
            },
            "entries": entries
        }
    });

    serde_json::to_string_pretty(&har).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("HAR 导出序列化失败: {detail}"),
            format!("Failed to serialize HAR export: {}", sanitize_ascii(&detail)),
        )
    })
}

// ---------------------------------------------------------------------------
// 8. sync pull / sync push
// ---------------------------------------------------------------------------

struct RemoteSyncSnapshot {
    project: SimMockProjectEnvelope,
    base_hashes: BTreeMap<String, String>,
}

async fn execute_sync_pull(args: &SyncPullArgs) -> Result<CliOutcome, BilingualError> {
    let server_raw = args.server.as_deref().unwrap_or("").trim();
    if server_raw.is_empty() {
        return Err(BilingualError::new(
            "cli.invalid_arguments",
            "`sync pull` 必须指定 `--server <url>`",
            "`sync pull` requires `--server <url>`",
        ));
    }
    let server_url = validate_http_server_url(server_raw, "--server")?;
    let token = std::env::var("SIMMOCK_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let ws = load_validated_project(&args.dir)?;
    let remote_snap = fetch_remote_sync_snapshot(
        &server_url,
        &ws.project.project.code,
        args.env_scope,
        token.as_deref(),
        false,
        &ws.project,
    )
    .await?;

    let include_local_envs = matches!(args.env_scope, Some(EnvScopeArg::Local));
    let plan = compute_project_sync_plan(
        &remote_snap.base_hashes,
        &ws.project,
        &remote_snap.project,
        include_local_envs,
    )?;

    let mut merged = ws.project.clone();
    let mut applied_pulls = Vec::new();
    let mut conflicts = Vec::new();

    for item in &plan.items {
        if item.kind == SyncEntityKind::Environment
            && !env_item_allowed_for_scope(
                &item.entity_key,
                &remote_snap.project,
                &ws.project,
                args.env_scope,
            )
        {
            continue;
        }
        match item.action {
            SyncAction::Pull => {
                apply_entity_from_source(
                    &mut merged,
                    &remote_snap.project,
                    item.kind,
                    &item.entity_key,
                );
                applied_pulls.push(item.entity_key.clone());
            }
            SyncAction::ResolveConflict => {
                conflicts.push(item.entity_key.clone());
            }
            SyncAction::Skip | SyncAction::Push | SyncAction::UpdateBase => {}
        }
    }

    validate_project_secrets(&merged)?;
    let serialized = export_native_json(&merged, true)?;
    write_text_file(&ws.project_file, &serialized)?;

    let summary = json!({
        "status": "pulled",
        "project_code": merged.project.code,
        "output_path": ws.project_file.display().to_string(),
        "applied_pulls": applied_pulls,
        "conflicts": conflicts,
        "plan": sync_plan_summary_json(&plan),
    });

    let rendered = serde_json::to_string_pretty(&summary).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("同步拉取摘要序列化失败: {detail}"),
            format!(
                "Failed to serialize sync pull summary: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome::ok_stdout(rendered))
}

async fn execute_sync_push(args: &SyncPushArgs) -> Result<CliOutcome, BilingualError> {
    let server_raw = args.server.as_deref().unwrap_or("").trim();
    if server_raw.is_empty() {
        return Err(BilingualError::new(
            "cli.invalid_arguments",
            "`sync push` 必须指定 `--server <url>`",
            "`sync push` requires `--server <url>`",
        ));
    }
    let server_url = validate_http_server_url(server_raw, "--server")?;
    let token = std::env::var("SIMMOCK_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let ws = load_validated_project(&args.dir)?;
    let remote_snap = fetch_remote_sync_snapshot(
        &server_url,
        &ws.project.project.code,
        args.env_scope,
        token.as_deref(),
        true,
        &ws.project,
    )
    .await?;

    let include_local_envs = matches!(args.env_scope, Some(EnvScopeArg::Local));
    let plan = compute_project_sync_plan(
        &remote_snap.base_hashes,
        &ws.project,
        &remote_snap.project,
        include_local_envs,
    )?;

    let conflict_keys: Vec<String> = plan
        .items
        .iter()
        .filter(|item| item.action == SyncAction::ResolveConflict)
        .filter(|item| {
            item.kind != SyncEntityKind::Environment
                || env_item_allowed_for_scope(
                    &item.entity_key,
                    &ws.project,
                    &remote_snap.project,
                    args.env_scope,
                )
        })
        .map(|item| item.entity_key.clone())
        .collect();

    if !conflict_keys.is_empty() && args.conflict == ConflictStrategyArg::Abort {
        return Err(BilingualError::new(
            "cli.sync_conflict",
            format!(
                "检测到 {} 项远端同步冲突（{}），已按 abort 策略中止推送",
                conflict_keys.len(),
                conflict_keys.join(", ")
            ),
            format!(
                "Detected {} remote sync conflicts ({}); aborted push per abort strategy",
                conflict_keys.len(),
                sanitize_ascii(&conflict_keys.join(", "))
            ),
        ));
    }

    let mut payload = remote_snap.project.clone();
    payload.project = ws.project.project.clone();
    payload.exported_at = current_rfc3339();

    let mut pushed_items = Vec::new();
    for item in &plan.items {
        let should_push = match item.action {
            SyncAction::Push => true,
            SyncAction::ResolveConflict => args.conflict == ConflictStrategyArg::PreferLocal,
            SyncAction::Skip | SyncAction::Pull | SyncAction::UpdateBase => false,
        };
        if !should_push {
            continue;
        }
        if item.kind == SyncEntityKind::Environment
            && !env_item_allowed_for_scope(
                &item.entity_key,
                &ws.project,
                &remote_snap.project,
                args.env_scope,
            )
        {
            continue;
        }
        if item.kind == SyncEntityKind::BankDatasource {
            // Preserve read-only Server-managed preset datasources from remote without
            // overwriting them or falsely recording them as pushed.
            if let Some(ds_key) = item.entity_key.strip_prefix("bank_ds:") {
                if remote_snap
                    .project
                    .bank
                    .datasources
                    .iter()
                    .any(|ds| ds.key == ds_key && ds.managed_by_server)
                {
                    continue;
                }
            }
        }
        apply_entity_from_source(&mut payload, &ws.project, item.kind, &item.entity_key);
        pushed_items.push(item.entity_key.clone());
    }

    validate_project_secrets(&payload)?;

    let mut push_url = format!(
        "{}/api/projects/{}/sync/push",
        server_url.trim_end_matches('/'),
        percent_encode_path_segment(&ws.project.project.code)
    );
    if let Some(scope) = args.env_scope {
        push_url.push_str("?env_scope=");
        push_url.push_str(scope.as_str());
    }

    let server_conflict_strategy = match args.conflict {
        ConflictStrategyArg::PreferLocal => "local",
        ConflictStrategyArg::Abort | ConflictStrategyArg::PreferRemote => "fail",
    };
    let push_envelope = serde_json::json!({
        "project": payload,
        "base_hashes": remote_snap.base_hashes,
        "plan": plan,
        "include_local_envs": include_local_envs,
        "conflict_strategy": server_conflict_strategy,
    });
    let body_bytes = serde_json::to_vec(&push_envelope).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("同步推送报文序列化失败: {detail}"),
            format!(
                "Failed to serialize sync push payload: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    let client = RunnerHttpClient::new(
        Arc::new(DesktopLocalPolicy::default()),
        OutboundCaller::RunnerStep,
    );
    let mut req = RunnerHttpRequest::new("POST", push_url);
    req.headers
        .insert("content-type".to_owned(), "application/json".to_owned());
    if let Some(tok) = token.as_deref() {
        req.headers
            .insert("authorization".to_owned(), format!("Bearer {tok}"));
    }
    req.body = Some(body_bytes);

    let resp = client
        .execute(req)
        .await
        .map_err(|err| scrub_bilingual_error(err, token.as_deref()))?;

    if !(200..300).contains(&resp.status) {
        let preview: String = resp.body_text().chars().take(256).collect();
        let err = BilingualError::new(
            "cli.sync_push_failed",
            format!("同步推送至服务端失败 (HTTP {}): {preview}", resp.status),
            format!(
                "Sync push to server failed (HTTP {}): {}",
                resp.status,
                sanitize_ascii(&preview)
            ),
        );
        return Err(scrub_bilingual_error(err, token.as_deref()));
    }

    let summary = json!({
        "status": "pushed",
        "project_code": payload.project.code,
        "conflict_strategy": args.conflict.as_str(),
        "pushed_items": pushed_items,
        "resolved_conflicts": conflict_keys,
        "plan": sync_plan_summary_json(&plan),
    });

    let rendered = serde_json::to_string_pretty(&summary).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.serialize_failed",
            format!("同步推送摘要序列化失败: {detail}"),
            format!(
                "Failed to serialize sync push summary: {}",
                sanitize_ascii(&detail)
            ),
        )
    })?;

    Ok(CliOutcome::ok_stdout(rendered))
}

async fn fetch_remote_sync_snapshot(
    server_url: &str,
    project_code: &str,
    env_scope: Option<EnvScopeArg>,
    token: Option<&str>,
    allow_not_found_empty: bool,
    local_template: &SimMockProjectEnvelope,
) -> Result<RemoteSyncSnapshot, BilingualError> {
    let mut pull_url = format!(
        "{}/api/projects/{}/sync/pull",
        server_url.trim_end_matches('/'),
        percent_encode_path_segment(project_code)
    );
    if let Some(scope) = env_scope {
        pull_url.push_str("?env_scope=");
        pull_url.push_str(scope.as_str());
    }

    let client = RunnerHttpClient::new(
        Arc::new(DesktopLocalPolicy::default()),
        OutboundCaller::RunnerStep,
    );
    let mut req = RunnerHttpRequest::new("GET", pull_url);
    req.headers
        .insert("accept".to_owned(), "application/json".to_owned());
    if let Some(tok) = token {
        req.headers
            .insert("authorization".to_owned(), format!("Bearer {tok}"));
    }

    let resp = client
        .execute(req)
        .await
        .map_err(|err| scrub_bilingual_error(err, token))?;

    if allow_not_found_empty && resp.status == 404 {
        return Ok(RemoteSyncSnapshot {
            project: SimMockProjectEnvelope {
                format: PROJECT_FORMAT.to_owned(),
                exported_at: current_rfc3339(),
                project: local_template.project.clone(),
                directories: Vec::new(),
                environments: Vec::new(),
                apis: Vec::new(),
                bank: BankSpec::default(),
                scenarios: Vec::new(),
                load_plans: Vec::new(),
                assets_manifest: Vec::new(),
            },
            base_hashes: BTreeMap::new(),
        });
    }

    if !(200..300).contains(&resp.status) {
        let preview: String = resp.body_text().chars().take(256).collect();
        let err = BilingualError::new(
            "cli.sync_pull_failed",
            format!("从服务端拉取同步快照失败 (HTTP {}): {preview}", resp.status),
            format!(
                "Failed to fetch remote sync snapshot (HTTP {}): {}",
                resp.status,
                sanitize_ascii(&preview)
            ),
        );
        return Err(scrub_bilingual_error(err, token));
    }

    let raw_value: Value = serde_json::from_slice(&resp.body).map_err(|err| {
        let detail = err.to_string();
        scrub_bilingual_error(
            BilingualError::new(
                "cli.invalid_json",
                format!("远端同步快照 JSON 解析失败: {detail}"),
                format!(
                    "Failed to parse remote sync snapshot JSON: {}",
                    sanitize_ascii(&detail)
                ),
            ),
            token,
        )
    })?;

    let (project_val, base_hashes) = if raw_value.get("format").and_then(Value::as_str)
        == Some(PROJECT_FORMAT)
    {
        (raw_value, BTreeMap::new())
    } else if let Some(proj_val) = raw_value.get("project").cloned() {
        let hashes = raw_value
            .get("base_hashes")
            .cloned()
            .map(serde_json::from_value::<BTreeMap<String, String>>)
            .transpose()
            .map_err(|err| {
                let detail = err.to_string();
                scrub_bilingual_error(
                    BilingualError::new(
                        "cli.invalid_json",
                        format!("远端同步基线哈希解析失败: {detail}"),
                        format!(
                            "Failed to parse remote sync base_hashes: {}",
                            sanitize_ascii(&detail)
                        ),
                    ),
                    token,
                )
            })?
            .unwrap_or_default();
        (proj_val, hashes)
    } else {
        return Err(BilingualError::new(
            "cli.invalid_json",
            "远端同步响应缺少有效的 SimMock 项目快照",
            "Remote sync response is missing a valid SimMock project snapshot",
        ));
    };

    validate_project_json_secrets(&project_val)
        .map_err(|err| scrub_bilingual_error(err, token))?;
    let project: SimMockProjectEnvelope = serde_json::from_value(project_val).map_err(|err| {
        let detail = err.to_string();
        scrub_bilingual_error(
            BilingualError::new(
                "cli.invalid_json",
                format!("远端项目契约反序列化失败: {detail}"),
                format!(
                    "Failed to deserialize remote project contract: {}",
                    sanitize_ascii(&detail)
                ),
            ),
            token,
        )
    })?;
    validate_project_secrets(&project).map_err(|err| scrub_bilingual_error(err, token))?;

    Ok(RemoteSyncSnapshot {
        project,
        base_hashes,
    })
}

fn env_item_allowed_for_scope(
    entity_key: &str,
    source: &SimMockProjectEnvelope,
    target: &SimMockProjectEnvelope,
    env_scope: Option<EnvScopeArg>,
) -> bool {
    let Some(scope_arg) = env_scope else {
        return true;
    };
    let Some(slug) = entity_key.strip_prefix("env:") else {
        return true;
    };
    if let Some(env) = source.environments.iter().find(|e| e.slug == slug) {
        return scope_arg.matches_scope(env.scope);
    }
    if let Some(env) = target.environments.iter().find(|e| e.slug == slug) {
        return scope_arg.matches_scope(env.scope);
    }
    true
}

fn api_sync_key(api: &ApiSpec) -> String {
    let proto = match api.protocol {
        ProtocolKind::Http => "http",
        ProtocolKind::Graphql => "graphql",
        ProtocolKind::Sse => "sse",
        ProtocolKind::Websocket => "websocket",
        ProtocolKind::Grpc => "grpc",
    };
    format!("api:{proto}:{}:{}", api.method, api.path)
}

fn apply_entity_from_source(
    dest: &mut SimMockProjectEnvelope,
    source: &SimMockProjectEnvelope,
    kind: SyncEntityKind,
    entity_key: &str,
) {
    match kind {
        SyncEntityKind::Directory => {
            if let Some(dir) = entity_key.strip_prefix("dir:") {
                let exists_in_source = source.directories.iter().any(|d| d == dir);
                if exists_in_source {
                    let set: BTreeSet<String> = dest
                        .directories
                        .iter()
                        .cloned()
                        .chain(std::iter::once(dir.to_owned()))
                        .collect();
                    dest.directories = set.into_iter().collect();
                } else {
                    dest.directories.retain(|d| d != dir);
                }
            }
        }
        SyncEntityKind::Environment => {
            if let Some(slug) = entity_key.strip_prefix("env:") {
                if let Some(src_env) = source.environments.iter().find(|e| e.slug == slug) {
                    if let Some(dst_env) = dest.environments.iter_mut().find(|e| e.slug == slug) {
                        *dst_env = src_env.clone();
                    } else {
                        dest.environments.push(src_env.clone());
                    }
                } else {
                    dest.environments.retain(|e| e.slug != slug);
                }
            }
        }
        SyncEntityKind::BankDatasource => {
            if let Some(key) = entity_key.strip_prefix("bank_ds:") {
                if let Some(src_ds) = source.bank.datasources.iter().find(|d| d.key == key) {
                    if let Some(dst_ds) = dest
                        .bank
                        .datasources
                        .iter_mut()
                        .find(|d| d.key == key)
                    {
                        *dst_ds = src_ds.clone();
                    } else {
                        dest.bank.datasources.push(src_ds.clone());
                    }
                } else {
                    dest.bank.datasources.retain(|d| d.key != key);
                }
            }
        }
        SyncEntityKind::BankSet => {
            if let Some(slug) = entity_key.strip_prefix("bank_set:") {
                if let Some(src_set) = source.bank.sets.iter().find(|s| s.slug == slug) {
                    if let Some(dst_set) = dest.bank.sets.iter_mut().find(|s| s.slug == slug) {
                        *dst_set = src_set.clone();
                    } else {
                        dest.bank.sets.push(src_set.clone());
                    }
                } else {
                    dest.bank.sets.retain(|s| s.slug != slug);
                }
            }
        }
        SyncEntityKind::Request => {}
        SyncEntityKind::Api => {
            if let Some(src_api) = source.apis.iter().find(|api| api_sync_key(api) == entity_key) {
                if let Some(dst_api) = dest
                    .apis
                    .iter_mut()
                    .find(|api| api_sync_key(api) == entity_key)
                {
                    *dst_api = src_api.clone();
                } else {
                    dest.apis.push(src_api.clone());
                }
            } else {
                dest.apis.retain(|api| api_sync_key(api) != entity_key);
            }
        }
        SyncEntityKind::Scenario => {
            if let Some(id) = entity_key.strip_prefix("scenario:") {
                if let Some(src_scn) = source.scenarios.iter().find(|s| s.id == id) {
                    if let Some(dst_scn) = dest.scenarios.iter_mut().find(|s| s.id == id) {
                        *dst_scn = src_scn.clone();
                    } else {
                        dest.scenarios.push(src_scn.clone());
                    }
                } else {
                    dest.scenarios.retain(|s| s.id != id);
                }
            }
        }
        SyncEntityKind::LoadPlan => {
            if let Some(id) = entity_key.strip_prefix("load_plan:") {
                if let Some(src_plan) = source.load_plans.iter().find(|p| p.id == id) {
                    if let Some(dst_plan) = dest.load_plans.iter_mut().find(|p| p.id == id) {
                        *dst_plan = src_plan.clone();
                    } else {
                        dest.load_plans.push(src_plan.clone());
                    }
                } else {
                    dest.load_plans.retain(|p| p.id != id);
                }
            }
        }
        SyncEntityKind::Asset => {
            if let Some(key) = entity_key.strip_prefix("asset:") {
                if let Some(src_asset) = source
                    .assets_manifest
                    .iter()
                    .find(|a| a.asset_key == key)
                {
                    if let Some(dst_asset) = dest
                        .assets_manifest
                        .iter_mut()
                        .find(|a| a.asset_key == key)
                    {
                        *dst_asset = src_asset.clone();
                    } else {
                        dest.assets_manifest.push(src_asset.clone());
                    }
                } else {
                    dest.assets_manifest.retain(|a| a.asset_key != key);
                }
            }
        }
    }
}

fn sync_plan_summary_json(plan: &SyncPlan) -> Value {
    json!({
        "unchanged_count": plan.unchanged_count,
        "push_count": plan.push_count,
        "pull_count": plan.pull_count,
        "converged_count": plan.converged_count,
        "conflict_count": plan.conflict_count,
        "skipped_local_envs": plan.skipped_local_envs,
    })
}

// ---------------------------------------------------------------------------
// Load target confirmation policy & pre-flight target inspection helpers
// ---------------------------------------------------------------------------

struct LoopbackOnlyOutboundPolicy {
    inner: DesktopLocalPolicy,
}

impl LoopbackOnlyOutboundPolicy {
    fn new(inner: DesktopLocalPolicy) -> Self {
        Self { inner }
    }
}

fn is_loopback_parsed_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[async_trait::async_trait]
impl OutboundPolicy for LoopbackOnlyOutboundPolicy {
    async fn check_url(
        &self,
        url: &Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        self.inner.check_url(url, ctx).await?;
        if !is_loopback_parsed_url(url) {
            let raw = url.as_str();
            return Err(OutboundBlockedError::new(
                raw,
                "outbound.loopback_only",
                BilingualError::new(
                    "cli.target_confirmation_required",
                    format!(
                        "出站目标 `{raw}` 非本机回环地址，未启用 `--confirm-target` 时已由 outbound.loopback_only 策略拦截"
                    ),
                    format!(
                        "Outbound target `{}` is non-loopback and blocked by outbound.loopback_only without `--confirm-target`",
                        sanitize_ascii(raw)
                    ),
                ),
            ));
        }
        Ok(())
    }
}

fn resolve_effective_load_base_url(
    project: &SimMockProjectEnvelope,
    env_slug: Option<&str>,
    scenario: &ScenarioSpec,
) -> Option<String> {
    let mut base_url: Option<String> = None;

    // 1. Global Data Bank variables (lowest precedence)
    if let Some(global_set) = project.bank.sets.iter().find(|s| s.slug == "global") {
        for bv in &global_set.variables {
            if bv.is_secret {
                continue;
            }
            let symbol = {
                let name = bv.name.trim();
                if name.is_empty() {
                    bv.key.trim()
                } else {
                    name
                }
            };
            if symbol.eq_ignore_ascii_case("BASE_URL") {
                if let Some(val) = bv.value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    base_url = Some(val.to_owned());
                }
            }
        }
    }

    // 2. Active environment variables (override global bank defaults)
    if let Some(env_base) = resolve_env_base_url(project, env_slug) {
        base_url = Some(env_base);
    }

    // 3. Scenario-scoped variables (highest initial precedence)
    if let Some(val) = scenario.variables.get("BASE_URL").or_else(|| {
        scenario
            .variables
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("BASE_URL"))
            .map(|(_, v)| v)
    }) {
        let rendered = match val {
            Value::String(s) => s.trim().to_owned(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        if !rendered.is_empty() {
            base_url = Some(rendered);
        }
    }

    base_url
}

fn has_url_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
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

fn resolve_scenario_api<'a>(
    project: &'a SimMockProjectEnvelope,
    raw_key: &str,
) -> Option<&'a ApiSpec> {
    let key = raw_key.trim();
    if key.is_empty() {
        return None;
    }

    if let Some(found) = project.apis.iter().find(|api| canonical_api_key(api) == key) {
        return Some(found);
    }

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

    let trimmed_key = key.trim_start_matches('/');
    if let Some(found) = project.apis.iter().find(|api| {
        api.protocol == ProtocolKind::Grpc && grpc_api_normalized_path(api) == trimmed_key
    }) {
        return Some(found);
    }

    project
        .apis
        .iter()
        .find(|api| !api.name.is_empty() && api.name == key)
}

fn collect_scenario_full_target_urls(
    scenario: &ScenarioSpec,
    project: &SimMockProjectEnvelope,
) -> Vec<(String, String)> {
    let mut visited_apis = HashSet::new();
    let mut urls = Vec::new();
    collect_steps_full_target_urls(
        &scenario.setup_steps,
        project,
        &mut visited_apis,
        &mut urls,
    );
    collect_steps_full_target_urls(
        &scenario.main_steps,
        project,
        &mut visited_apis,
        &mut urls,
    );
    collect_steps_full_target_urls(
        &scenario.teardown_steps,
        project,
        &mut visited_apis,
        &mut urls,
    );
    urls
}

fn collect_steps_full_target_urls(
    steps: &[ScenarioStepSpec],
    project: &SimMockProjectEnvelope,
    visited_apis: &mut HashSet<String>,
    urls: &mut Vec<(String, String)>,
) {
    for step in steps {
        if step.kind != ScenarioStepKind::ApiCall {
            continue;
        }
        let Some(api_key) = step.api_key.as_deref().map(str::trim) else {
            continue;
        };
        let Some(api) = resolve_scenario_api(project, api_key) else {
            continue;
        };
        let canonical = canonical_api_key(api);
        if visited_apis.insert(canonical.clone()) {
            let trimmed_path = api.path.trim();
            if has_url_scheme(trimmed_path) {
                let label = if api.name.trim().is_empty() {
                    canonical
                } else {
                    api.name.clone()
                };
                urls.push((label, trimmed_path.to_owned()));
            }
            collect_steps_full_target_urls(&api.pre_steps, project, visited_apis, urls);
            collect_steps_full_target_urls(&api.post_steps, project, visited_apis, urls);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared URL helpers
// ---------------------------------------------------------------------------

fn validate_http_server_url(raw: &str, flag_name: &str) -> Result<String, BilingualError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.invalid_arguments",
            format!("参数 `{flag_name}` 提供的服务端 URL `{trimmed}` 无效: {detail}"),
            format!(
                "Invalid server URL `{}` provided for `{flag_name}`: {}",
                sanitize_ascii(trimmed),
                sanitize_ascii(&detail)
            ),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(BilingualError::new(
            "cli.invalid_arguments",
            format!("参数 `{flag_name}` 必须为有效的 http/https URL"),
            format!("Flag `{flag_name}` must be a valid http/https URL"),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn read_non_empty_env_token(
    env_name: &str,
    flag_context: &str,
) -> Result<String, BilingualError> {
    std::env::var(env_name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            BilingualError::new(
                "cli.missing_token",
                format!("启用 `{flag_context}` 时环境变量 `{env_name}` 未设置或为空"),
                format!(
                    "Environment variable `{}` is missing or empty while `{}` is set",
                    sanitize_ascii(env_name),
                    sanitize_ascii(flag_context)
                ),
            )
        })
}

fn resolve_remote_worker_endpoints(
    args: &LoadArgs,
) -> Result<(Vec<RemoteWorkerEndpoint>, Option<String>), BilingualError> {
    if args.remote_workers.is_empty() {
        if args.worker_token_env.is_some() {
            return Err(BilingualError::new(
                "cli.invalid_arguments",
                "`--worker-token-env` 仅可与 `--remote-workers` 搭配使用",
                "`--worker-token-env` can only be used with `--remote-workers`",
            ));
        }
        return Ok((Vec::new(), None));
    }

    let worker_token = args
        .worker_token_env
        .as_deref()
        .map(|env_name| read_non_empty_env_token(env_name, "--worker-token-env"))
        .transpose()?;

    let mut endpoints = Vec::with_capacity(args.remote_workers.len());
    for raw in &args.remote_workers {
        let normalized = validate_http_server_url(raw, "--remote-workers")?;
        if !args.confirm_target && !is_loopback_target_url(&normalized) {
            return Err(BilingualError::new(
                "cli.target_confirmation_required",
                format!(
                    "远程 Worker `{normalized}` 非本机回环地址，请显式传入 `--confirm-target` 确认执行"
                ),
                format!(
                    "Remote worker `{}` is non-loopback; pass `--confirm-target` to confirm execution",
                    sanitize_ascii(&normalized)
                ),
            ));
        }
        endpoints.push(RemoteWorkerEndpoint::new(normalized).with_auth_token(worker_token.clone()));
    }

    Ok((endpoints, worker_token))
}

fn percent_encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Top-level dispatch
// ---------------------------------------------------------------------------

async fn run_cli(cli: Cli) -> Result<CliOutcome, BilingualError> {
    if cli.info {
        return Ok(CliOutcome::ok_stdout(format_workspace_info()));
    }

    let Some(command) = cli.command else {
        return Ok(CliOutcome::silent_ok());
    };

    match command {
        Commands::Validate(args) => execute_validate(&args),
        Commands::Mock(mock) => match mock.command {
            MockCommands::Serve(args) => execute_mock_serve(&args).await,
        },
        Commands::Run(args) => execute_run(&args).await,
        Commands::Load(args) => execute_load(&args).await,
        Commands::Worker(args) => execute_worker(&args).await,
        Commands::Import(args) => execute_import(&args),
        Commands::Export(args) => execute_export(&args),
        Commands::Sync(sync) => match sync.command {
            SyncCommands::Pull(args) => execute_sync_pull(&args).await,
            SyncCommands::Push(args) => execute_sync_push(&args).await,
        },
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(outcome) => {
            if let Some(msg) = outcome.stdout {
                println!("{msg}");
            }
            outcome.exit_code
        }
        Err(err) => {
            let payload =
                serde_json::to_string_pretty(&err).unwrap_or_else(|_| err.to_string());
            eprintln!("{payload}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{format_workspace_info, run_cli, Cli};

    #[test]
    fn formats_upstream_crate_info() {
        assert_eq!(
            format_workspace_info(),
            "simmock-cli -> (simmock-protocol, simmock-runner)"
        );
    }

    #[test]
    fn parses_all_subcommands() {
        let cases: &[&[&str]] = &[
            &["simmock-cli", "validate", "./mock", "--strict"],
            &["simmock-cli", "mock", "serve", "./mock", "--port", "9001", "--lan"],
            &[
                "simmock-cli",
                "run",
                "./mock",
                "--scenario",
                "checkout-e2e",
                "--env",
                "staging",
                "--junit",
                "report.xml",
            ],
            &[
                "simmock-cli",
                "load",
                "./mock",
                "--plan",
                "peak-10k",
                "--push-server",
                "https://mock.example.internal",
                "--token-env",
                "SIMMOCK_TOKEN",
                "--confirm-target",
            ],
            &[
                "simmock-cli",
                "load",
                "./mock",
                "--plan",
                "peak-10k",
                "--remote-workers",
                "http://127.0.0.1:50051,http://127.0.0.1:50052",
                "--worker-token-env",
                "SIMMOCK_WORKER_TOKEN",
            ],
            &["simmock-cli", "worker", "--stdio-ipc"],
            &[
                "simmock-cli",
                "worker",
                "--grpc-listen",
                "127.0.0.1:50051",
                "--auth-token-env",
                "SIMMOCK_WORKER_TOKEN",
            ],
            &["simmock-cli", "import", "postman", "./col.json", "-o", "./mock"],
            &["simmock-cli", "export", "./mock", "openapi", "-o", "./spec.json"],
            &[
                "simmock-cli",
                "sync",
                "pull",
                "./mock",
                "--server",
                "https://mock.example.internal",
                "--env-scope",
                "server",
            ],
            &[
                "simmock-cli",
                "sync",
                "push",
                "./mock",
                "--server",
                "https://mock.example.internal",
                "--env-scope",
                "local",
                "--conflict",
                "prefer-local",
            ],
        ];

        for args in cases {
            Cli::try_parse_from(*args)
                .unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn info_flag_runs_cleanly() {
        let cli = Cli::try_parse_from(["simmock-cli", "--info"]).expect("parse --info");
        let outcome = run_cli(cli).await.expect("run_cli --info");
        assert_eq!(
            outcome.stdout.as_deref(),
            Some("simmock-cli -> (simmock-protocol, simmock-runner)")
        );
    }

    #[tokio::test]
    async fn loopback_only_outbound_policy_allows_loopback_and_blocks_remote_hosts() {
        use simmock_template::{DesktopLocalPolicy, OutboundContext, OutboundPolicy};
        use url::Url;

        let policy = super::LoopbackOnlyOutboundPolicy::new(DesktopLocalPolicy::default());
        let ctx = OutboundContext::default();

        for allowed in [
            "http://127.0.0.1:9001/ping",
            "http://localhost:9001/ping",
            "http://[::1]:9001/ping",
        ] {
            let parsed = Url::parse(allowed).expect("parse allowed url");
            assert!(
                policy.check_url(&parsed, &ctx).await.is_ok(),
                "expected loopback url `{allowed}` to pass"
            );
        }

        let remote = Url::parse("https://prod.example.com/orders").expect("parse remote url");
        let err = policy
            .check_url(&remote, &ctx)
            .await
            .expect_err("non-loopback url must be blocked");
        assert_eq!(err.reason, "outbound.loopback_only");
        assert_eq!(err.error.code, "cli.target_confirmation_required");
        assert!(err.error.en.is_ascii());
    }

    #[tokio::test]
    async fn worker_flag_validation_rejects_ambiguous_or_missing_modes() {
        let neither = Cli::try_parse_from(["simmock-cli", "worker"]).expect("parse neither");
        let err_neither = run_cli(neither).await.expect_err("neither mode must fail");
        assert_eq!(err_neither.code, "cli.invalid_arguments");

        let both = Cli::try_parse_from([
            "simmock-cli",
            "worker",
            "--stdio-ipc",
            "--grpc-listen",
            "127.0.0.1:50051",
        ])
        .expect("parse both");
        let err_both = run_cli(both).await.expect_err("both modes must fail");
        assert_eq!(err_both.code, "cli.invalid_arguments");

        let stdio_with_token = Cli::try_parse_from([
            "simmock-cli",
            "worker",
            "--stdio-ipc",
            "--auth-token-env",
            "SIMMOCK_CLI_NONEXISTENT_WORKER_AUTH_TEST",
        ])
        .expect("parse stdio with auth-token-env");
        let err_stdio_token = run_cli(stdio_with_token)
            .await
            .expect_err("stdio-ipc with auth-token-env must fail");
        assert_eq!(err_stdio_token.code, "cli.invalid_arguments");

        let missing_auth_env = Cli::try_parse_from([
            "simmock-cli",
            "worker",
            "--grpc-listen",
            "127.0.0.1:0",
            "--auth-token-env",
            "SIMMOCK_CLI_NONEXISTENT_WORKER_AUTH_TEST",
        ])
        .expect("parse grpc-listen missing auth env");
        let err_missing = run_cli(missing_auth_env)
            .await
            .expect_err("missing auth-token-env must fail");
        assert_eq!(err_missing.code, "cli.missing_token");
    }

    #[tokio::test]
    async fn load_remote_workers_flag_validation_rejects_invalid_and_unconfirmed_targets() {
        let token_without_workers = Cli::try_parse_from([
            "simmock-cli",
            "load",
            ".",
            "--plan",
            "p1",
            "--worker-token-env",
            "SIMMOCK_CLI_NONEXISTENT_WORKER_AUTH_TEST",
        ])
        .expect("parse token without workers");
        let err_unused_token = run_cli(token_without_workers)
            .await
            .expect_err("worker-token-env without remote-workers must fail");
        assert_eq!(err_unused_token.code, "cli.invalid_arguments");

        let invalid_url = Cli::try_parse_from([
            "simmock-cli",
            "load",
            ".",
            "--plan",
            "p1",
            "--remote-workers",
            "ftp://127.0.0.1:50051",
        ])
        .expect("parse invalid remote-workers scheme");
        let err_invalid = run_cli(invalid_url)
            .await
            .expect_err("invalid scheme must fail");
        assert_eq!(err_invalid.code, "cli.invalid_arguments");

        let non_loopback = Cli::try_parse_from([
            "simmock-cli",
            "load",
            ".",
            "--plan",
            "p1",
            "--remote-workers",
            "https://worker.example.internal:50051",
        ])
        .expect("parse non-loopback remote worker");
        let err_remote = run_cli(non_loopback)
            .await
            .expect_err("non-loopback worker without --confirm-target must fail");
        assert_eq!(err_remote.code, "cli.target_confirmation_required");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn load_with_remote_workers_executes_distributed_e2e_via_cli() {
        use std::collections::BTreeMap;
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use bytes::Bytes;
        use http::{Request, Response};
        use http_body_util::Full;
        use hyper::body::Incoming;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use simmock_matcher::MatchType;
        use simmock_protocol::{
            ApiSpec, AssetKind, AssetManifestEntry, BankSpec, DatasetBindingSpec,
            DatasetSharingMode, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, LoadPlanSpec,
            LoadProfileMode, LoadProfileSpec, ProjectMeta, ProtocolKind, ScenarioSpec,
            ScenarioStepKind, ScenarioStepSpec, SimMockProjectEnvelope, PROJECT_FORMAT,
        };
        use simmock_runner::{GrpcRemoteWorkerServer, RemoteWorkerServerConfig};
        use simmock_template::DesktopLocalPolicy;
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        static CLI_TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_port = listener.local_addr().expect("target addr").port();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(|_req: Request<Incoming>| async {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(br#"{"ok":true}"#))))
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

        let worker_cfg = RemoteWorkerServerConfig::new(Arc::new(DesktopLocalPolicy::default()));
        let worker_handle = GrpcRemoteWorkerServer::bind("127.0.0.1:0".parse().unwrap(), worker_cfg)
            .await
            .expect("bind remote worker");
        let worker_addr = worker_handle.addr();

        let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_dir = std::env::temp_dir().join(format!(
            "simmock_cli_dist_e2e_{}_{}",
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp project dir");

        std::fs::create_dir_all(temp_dir.join("datasets")).expect("create datasets dir");
        std::fs::write(
            temp_dir.join("datasets/users.csv"),
            "uid\nu1\nu2\nu3\nu4\n",
        )
        .expect("write csv dataset");

        let envelope = SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-07T00:00:00Z".to_owned(),
            project: ProjectMeta {
                code: "cli-dist-e2e".to_owned(),
                name: "CLI Distributed E2E".to_owned(),
                description: String::new(),
                base_path: String::new(),
                faker_locale: "en_US".to_owned(),
                default_port: target_port,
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
                    default_value: Some(format!("http://127.0.0.1:{target_port}")),
                    is_secret: false,
                    description: String::new(),
                }],
            }],
            apis: vec![ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: String::new(),
                method: "GET".to_owned(),
                path: "/ping?u=${csv.uid}".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Ping".to_owned(),
                description: String::new(),
                sort_order: 0,
                grpc: None,
                examples: Vec::new(),
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                assertions: Vec::new(),
            }],
            bank: BankSpec::default(),
            scenarios: vec![ScenarioSpec {
                id: "scn-cli-dist".to_owned(),
                name: "CLI Dist Scenario".to_owned(),
                description: String::new(),
                variables: BTreeMap::new(),
                setup_steps: Vec::new(),
                main_steps: vec![ScenarioStepSpec {
                    id: "step-ping".to_owned(),
                    kind: ScenarioStepKind::ApiCall,
                    api_key: Some("GET:/ping?u=${csv.uid}".to_owned()),
                    operation_key: None,
                    operation_set_slug: None,
                    override_body: None,
                    var_name: None,
                    value: None,
                    target_set_slug: None,
                    delay_ms: None,
                    extract: Vec::new(),
                    assertions: Vec::new(),
                }],
                teardown_steps: Vec::new(),
            }],
            load_plans: vec![LoadPlanSpec {
                id: "plan-cli-dist".to_owned(),
                name: "CLI Dist Plan".to_owned(),
                scenario_id: "scn-cli-dist".to_owned(),
                target_env_slug: "local".to_owned(),
                push_report_to_server: false,
                profile: LoadProfileSpec {
                    mode: LoadProfileMode::ConstantRps,
                    max_vus: 2,
                    target_rps: Some(20),
                    duration_sec: Some(1),
                    stages: Vec::new(),
                },
                datasets: vec![DatasetBindingSpec {
                    name: "csv".to_owned(),
                    asset_key: "datasets/users.csv".to_owned(),
                    sharing_mode: DatasetSharingMode::Sequential,
                    has_header: true,
                }],
                sla_rules: Vec::new(),
            }],
            assets_manifest: vec![AssetManifestEntry {
                asset_key: "datasets/users.csv".to_owned(),
                kind: AssetKind::DatasetCsv,
                relative_path: "datasets/users.csv".to_owned(),
                sha256: "00".repeat(32),
                size_bytes: 17,
                mime_type: "text/csv".to_owned(),
            }],
        };

        let project_json = serde_json::to_string_pretty(&envelope).expect("serialize project");
        std::fs::write(temp_dir.join("simmock.project.json"), project_json)
            .expect("write project file");

        let cli = Cli::try_parse_from([
            "simmock-cli",
            "load",
            &temp_dir.to_string_lossy(),
            "--plan",
            "plan-cli-dist",
            "--remote-workers",
            &format!("http://{worker_addr}"),
        ])
        .expect("parse distributed cli args");

        let outcome = run_cli(cli).await.expect("run_cli distributed load");
        assert_eq!(outcome.exit_code, std::process::ExitCode::SUCCESS);
        let stdout = outcome.stdout.as_deref().expect("json report stdout");
        let report: serde_json::Value = serde_json::from_str(stdout).expect("parse report json");
        let total_requests = report["summary"]["total_requests"].as_u64().unwrap_or(0);
        let success_requests = report["summary"]["success_requests"].as_u64().unwrap_or(0);
        assert!(total_requests > 0, "expected summary.total_requests > 0, got {report}");
        assert_eq!(success_requests, total_requests, "expected all requests to succeed, got {report}");

        let _ = std::fs::remove_dir_all(&temp_dir);
        worker_handle.shutdown().await;
        let _ = stop_tx.send(());
    }
}
