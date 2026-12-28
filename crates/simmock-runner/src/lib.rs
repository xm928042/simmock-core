//! Multi-protocol execution engine, scenario runner, and load-test core for SimMock.

pub mod assertion;
pub mod bank_guard;
pub mod bank_manager;
pub mod dataset;
pub mod error;
pub mod graphql;
pub mod grpc;
pub mod http_client;
pub mod load_engine;
pub mod mock_server;
pub mod multi_gateway;
pub mod redis_connector;
pub mod remote_worker;
pub mod scenario;
pub mod secrets;
pub mod sql_compiler;
pub mod sql_connector;
pub mod sse;
pub mod websocket;
pub mod worker;

pub use assertion::{
    evaluate_assertions, evaluate_extract_rules, AssertionOutcome, StepResponseView,
};
pub use bank_guard::{
    analyze_sql_statement, analyze_sql_statement_for_dialect, validate_redis_command,
    validate_sql_access, validate_sql_access_for_dialect, SqlAnalysis, SqlDialect,
    SqlStatementKind,
};
pub use bank_manager::{
    apply_mutations_to_sets, clamp_http_bank_timeout_ms, scrub_json_with_secret_values,
    scrub_text_with_secret_values, BankConnectorConfig, BankConnectorManager,
    BankHttpExecutionResult, BankOperationResult, CapturedVarMutation, DataSourceHealthReport,
    DEFAULT_HTTP_BANK_TIMEOUT_MS, MAX_HTTP_BANK_TIMEOUT_MS,
};
pub use dataset::{CsvDataset, DatasetPartition, MAX_CSV_DATASET_BYTES};
pub use graphql::{
    GraphQlClient, GraphQlClientRequest, GraphQlClientResponse, GraphQlSchemaSummary,
    GraphQlTypeSummary,
};
pub use grpc::{
    decode_grpc_frames, encode_grpc_frame, grpc_status_code, grpc_status_name,
    DynamicProtoRegistry, GrpcClient, GrpcClientRequest, GrpcClientResponse,
    DEFAULT_GRPC_TIMEOUT_MS,
};
pub use http_client::{
    default_rustls_client_config, encode_multipart_form_data, generate_multipart_boundary,
    insecure_rustls_client_config, HttpTimingBreakdown, MultipartField, MultipartFieldValue,
    RunnerHttpClient, RunnerHttpRequest, RunnerHttpResponse, RunnerHttpTransport,
    DEFAULT_HTTP_TIMEOUT_MS, DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RESPONSE_BYTES,
};
pub use load_engine::{
    decode_hdr_histogram_b64, encode_hdr_histogram_b64, evaluate_sla_rules,
    histogram_to_latency_summary, merge_hdr_histograms_b64, new_latency_histogram,
    record_latency_us, run_load_plan, validate_sla_rules, KeepAliveHttpClient,
    KeepAliveHttpResponse, LoadControllerConfig, LoadRunOutput, LocalLoadWorker,
    LocalLoadWorkerConfig, SlaMetricsSnapshot, HISTOGRAM_MAX_US, HISTOGRAM_MIN_US,
    HISTOGRAM_SIGFIGS,
};
pub use mock_server::{
    MockMatchSource, MockServerConfig, MockServerHandle, MockTrafficEvent, RecordedStubEntry,
};
pub use multi_gateway::{
    MultiProjectGatewayHandle, MultiProjectMockGateway, ProjectRuntimeSnapshot,
};
pub use remote_worker::{
    detect_distributed_secret_isolation_warnings, run_distributed_load_plan,
    run_distributed_remote_load_plan, GrpcRemoteWorker, GrpcRemoteWorkerServer,
    RemoteWorkerConfig, RemoteWorkerEndpoint, RemoteWorkerRuntimeContext,
    RemoteWorkerServerConfig, RemoteWorkerServerHandle, MAX_GRPC_FRAME_BYTES,
    WORKER_SERVICE_EXECUTE_PATH, WORKER_SERVICE_HEALTH_PATH, WORKER_SERVICE_STOP_PATH,
};
pub use redis_connector::{
    connect_redis, execute_redis_command, parse_redis_db_index, ping_redis, redis_value_to_json,
    RedisConnectContext, RedisExecutionResult, RedisPoolHandle,
};
pub use scenario::{
    detect_main_bank_ops, scenario_report_to_junit_xml, ScenarioExecutionReport, ScenarioExecutor,
    ScenarioRunConfig, StepExecutionOutcome, MAX_STEP_NESTING_DEPTH,
};
pub use secrets::SecretProvider;
pub use sql_compiler::{compile_parameterized_sql, CompiledSqlQuery, SqlBindValue};
pub use sql_connector::{
    build_policy_url_for_datasource, clamp_bank_timeout_ms, clamp_pool_max_connections,
    clamp_sql_max_rows, connect_sql_pool, datasource_dialect, execute_sql_query, ping_sql_pool,
    resolve_sqlite_path, SqlConnectContext, SqlExecutionResult, SqlPoolHandle, SqliteTargetPath,
    DEFAULT_BANK_POOL_CONNECTIONS, DEFAULT_BANK_TIMEOUT_MS, DEFAULT_SQL_MAX_ROWS,
    HARD_MAX_SQL_ROWS, MAX_BANK_POOL_CONNECTIONS, MAX_BANK_TIMEOUT_MS,
};
pub use sse::{
    SseClient, SseClientRequest, SseEventParser, SseReceivedEvent, SseStreamResult,
    DEFAULT_SSE_MAX_EVENTS, DEFAULT_SSE_TIMEOUT_MS, MAX_UNLIMITED_SSE_RETAINED_EVENTS,
};
pub use websocket::{
    WsClient, WsClientRequest, WsConnectRequest, WsHandshakeInfo, WsLiveEvent, WsLiveHandle,
    WsSessionResult, DEFAULT_WS_TIMEOUT_MS,
};
pub use worker::{FinalWorkerReport, LoadWorker, MetricsTick, ScenarioPhase, WorkSlice};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-runner"
}

/// Verifies upstream dependency linkage across the core DAG.
#[must_use]
pub const fn upstream_crates() -> (&'static str, &'static str, &'static str, &'static str) {
    (
        simmock_faker::crate_name(),
        simmock_template::crate_name(),
        simmock_matcher::crate_name(),
        simmock_protocol::crate_name(),
    )
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_crates};

    #[test]
    fn links_all_upstream_core_crates() {
        assert_eq!(crate_name(), "simmock-runner");
        assert_eq!(
            upstream_crates(),
            (
                "simmock-faker",
                "simmock-template",
                "simmock-matcher",
                "simmock-protocol"
            )
        );
    }
}
