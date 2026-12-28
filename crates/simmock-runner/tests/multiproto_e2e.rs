//! Full-protocol single-port bidirectional E2E integration suite for `simmock-runner`.
//!
//! Verifies real loopback TCP/HTTP/1.1/HTTP/2/WebSocket/SSE/GraphQL/gRPC traffic
//! across all five protocols hosted simultaneously on a single `MockServerHandle` port,
//! alongside `OutboundPolicy` SSRF/self-loop enforcement, upstream passthrough recording,
//! live hot-reload, graceful shutdown, and `MockTrafficEvent` telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use simmock_matcher::{MatchMode, MatchOperator, MatchType, WsFrameMessage};
use simmock_protocol::{
    ApiSpec, BankSpec, EnvVariableSpec, EnvironmentScope, EnvironmentSpec, ExampleStub,
    GrpcCallType, GrpcMethodSpec, ProjectMeta, ProtocolKind, SimMockProjectEnvelope, SseEventSpec,
    UpstreamProxySpec, WsFrameSpec, WsFrameType, WsIntervalPushSpec, WsOnMessageRule, WsRulesSpec,
    PROJECT_FORMAT,
};
use simmock_runner::{
    DynamicProtoRegistry, GraphQlClient, GraphQlClientRequest, GrpcClient, GrpcClientRequest,
    MockMatchSource, MockServerConfig, MockServerHandle, MockTrafficEvent, RunnerHttpClient,
    RunnerHttpRequest, SseClient, SseClientRequest, SseReceivedEvent, WsClient, WsClientRequest,
};
use simmock_template::{
    DesktopLocalPolicy, DnsResolver, OutboundBlockedError, OutboundCaller, OutboundContext,
    OutboundPolicy, ServerStrictPolicy,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const COMMERCE_PROTO: &str = r#"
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

message BatchReply {
  int32 count = 1;
  string summary = 2;
}

service Commerce {
  rpc GetQuote (QuoteRequest) returns (QuoteReply);
  rpc StreamQuotes (QuoteRequest) returns (stream QuoteReply);
  rpc BatchQuotes (stream QuoteRequest) returns (BatchReply);
  rpc ChatQuotes (stream QuoteRequest) returns (stream QuoteReply);
  rpc UnregisteredMethod (QuoteRequest) returns (QuoteReply);
}
"#;

const HOT_RELOAD_INITIAL_PROTO: &str = r#"
syntax = "proto3";
package hot;

message HelloReq {
  string who = 1;
}

message HelloResp {
  string greeting = 1;
}

service Greeter {
  rpc Hello (HelloReq) returns (HelloResp);
}
"#;

const HOT_RELOAD_UPDATED_PROTO: &str = r#"
syntax = "proto3";
package hot;

message HelloReq {
  string who = 1;
}

message HelloResp {
  string greeting = 1;
  string badge = 2;
}

service Greeter {
  rpc Hello (HelloReq) returns (HelloResp);
  rpc Farewell (HelloReq) returns (HelloResp);
}
"#;

/// Static DNS resolver used in SSRF redirect tests so tests never depend on external DNS.
struct StaticLoopbackResolver;

#[async_trait::async_trait]
impl DnsResolver for StaticLoopbackResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, std::io::Error> {
        Ok(vec![IpAddr::from([127, 0, 0, 1])])
    }
}

/// Permits the initial mock server hop while delegating every other destination (including
/// redirect targets) to `ServerStrictPolicy`, proving per-hop SSRF re-evaluation.
struct FirstHopOnlyStrictPolicy {
    allowed_first_port: u16,
    strict: ServerStrictPolicy,
}

impl FirstHopOnlyStrictPolicy {
    fn new(allowed_first_port: u16) -> Self {
        Self {
            allowed_first_port,
            strict: ServerStrictPolicy::with_resolver(Arc::new(StaticLoopbackResolver)),
        }
    }
}

#[async_trait::async_trait]
impl OutboundPolicy for FirstHopOnlyStrictPolicy {
    async fn check_url(
        &self,
        url: &url::Url,
        ctx: &OutboundContext,
    ) -> Result<(), OutboundBlockedError> {
        if url.port() == Some(self.allowed_first_port) {
            return Ok(());
        }
        self.strict.check_url(url, ctx).await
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
    examples: Vec<ExampleStub>,
) -> ApiSpec {
    ApiSpec {
        protocol,
        directory_path: String::new(),
        method: method.to_owned(),
        path: path.to_owned(),
        match_type,
        priority: 0,
        name: format!("{method} {path}"),
        description: String::new(),
        sort_order: 0,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples,
    }
}

fn base_project(
    code: &str,
    environments: Vec<EnvironmentSpec>,
    apis: Vec<ApiSpec>,
    upstream_proxy: Option<UpstreamProxySpec>,
) -> SimMockProjectEnvelope {
    let mut global_headers = BTreeMap::new();
    global_headers.insert("X-SimMock-Suite".to_owned(), "multiproto-e2e".to_owned());

    SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_owned(),
        exported_at: "2026-12-04T00:00:00Z".to_owned(),
        project: ProjectMeta {
            code: code.to_owned(),
            name: format!("SimMock {code}"),
            description: String::new(),
            faker_locale: "zh_CN".to_owned(),
            base_path: String::new(),
            default_port: 0,
            global_headers,
            upstream_proxy,
        },
        directories: Vec::new(),
        environments,
        apis,
        bank: BankSpec::default(),
        scenarios: Vec::new(),
        load_plans: Vec::new(),
        assets_manifest: Vec::new(),
    }
}

fn local_env(slug: &str, is_default: bool, vars: Vec<(&str, &str)>) -> EnvironmentSpec {
    EnvironmentSpec {
        slug: slug.to_owned(),
        name: slug.to_owned(),
        scope: EnvironmentScope::Local,
        is_default,
        variables: vars
            .into_iter()
            .map(|(k, v)| EnvVariableSpec {
                key: k.to_owned(),
                default_value: Some(v.to_owned()),
                is_secret: false,
                description: String::new(),
            })
            .collect(),
    }
}

/// Spawns a sentinel TCP listener that only counts accepted connections without serving traffic.
async fn spawn_sentinel_listener() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sentinel loopback listener");
    let port = listener.local_addr().expect("sentinel local_addr").port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);

    let task = tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    (port, accepts, task)
}

fn drain_traffic_events(rx: &mut mpsc::Receiver<MockTrafficEvent>) -> Vec<MockTrafficEvent> {
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[tokio::test]
async fn single_port_five_protocols_bidirectional_e2e_and_telemetry() {
    let (sentinel_port, sentinel_accepts, sentinel_task) = spawn_sentinel_listener().await;

    // 1. HTTP APIs: template/Faker rendering, custom headers, normal 302 redirect, and SSRF 302 redirect.
    let mut http_order_stub = empty_stub(
        "create_order",
        200,
        r#"{"order_id":"${request.path_params.id}","env":"${env.GREETING}","customer":"${faker.name()}","vip":{"$if":"${request.body.vip}","$then":true,"$else":false}}"#,
    );
    http_order_stub
        .response_headers
        .insert("X-Order-Handler".to_owned(), "simmock-http".to_owned());
    let http_post_order = base_api(
        ProtocolKind::Http,
        "POST",
        "/api/orders/{id}",
        MatchType::Template,
        vec![http_order_stub],
    );

    let http_get_order = base_api(
        ProtocolKind::Http,
        "GET",
        "/api/orders/{id}",
        MatchType::Template,
        vec![empty_stub(
            "get_order",
            200,
            r#"{"order_id":"${request.path_params.id}","status":"redirected-ok"}"#,
        )],
    );

    let mut redirect_ok_stub = empty_stub("redirect_ok", 302, "");
    redirect_ok_stub
        .response_headers
        .insert("Location".to_owned(), "/api/orders/from-redirect".to_owned());
    let http_redirect_ok = base_api(
        ProtocolKind::Http,
        "GET",
        "/api/redirect-ok",
        MatchType::Exact,
        vec![redirect_ok_stub],
    );

    let mut redirect_ssrf_stub = empty_stub("redirect_ssrf", 302, "");
    redirect_ssrf_stub.response_headers.insert(
        "Location".to_owned(),
        format!("http://127.0.0.1:{sentinel_port}/internal-secret"),
    );
    let http_redirect_ssrf = base_api(
        ProtocolKind::Http,
        "GET",
        "/api/redirect-ssrf",
        MatchType::Exact,
        vec![redirect_ssrf_stub],
    );

    // 2. GraphQL API: Query with operationName + variables AND standard Introspection __schema.
    let mut gql_order_stub = empty_stub(
        "get_order_gql",
        200,
        r#"{"data":{"order":{"id":"${graphql.variables.id}","op":"${graphql.operationName}","owner":"${faker.name()}"}}}"#,
    );
    gql_order_stub.is_default = false;
    gql_order_stub
        .match_body
        .insert("operationName".to_owned(), json!("GetOrder"));
    gql_order_stub
        .match_body
        .insert("jsonpath:$.variables.id".to_owned(), json!("ord-900"));

    let introspection_payload = json!({
        "data": {
            "__schema": {
                "queryType": { "name": "Query" },
                "mutationType": { "name": "Mutation" },
                "subscriptionType": null,
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [{ "name": "order" }, { "name": "orders" }]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Order",
                        "fields": [{ "name": "id" }, { "name": "owner" }]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [{ "name": "cancelOrder" }]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "__Schema",
                        "fields": [{ "name": "types" }]
                    },
                    {
                        "kind": "OBJECT",
                        "name": "__Type",
                        "fields": [{ "name": "name" }]
                    }
                ]
            }
        }
    });
    let mut gql_introspect_stub = empty_stub(
        "introspection",
        200,
        &introspection_payload.to_string(),
    );
    gql_introspect_stub.is_default = false;
    gql_introspect_stub
        .match_body
        .insert("operationName".to_owned(), json!("IntrospectionQuery"));

    let graphql_api = base_api(
        ProtocolKind::Graphql,
        "POST",
        "/graphql",
        MatchType::Exact,
        vec![gql_order_stub, gql_introspect_stub],
    );

    // 3. SSE APIs: GET streaming (incremental delays + multi-line data + event/id),
    // POST streaming (JSON body template rendering), plus HTTP text/event-stream route for retry:.
    let mut sse_get_stub = empty_stub("sse_get_stream", 200, "");
    sse_get_stub.sse_events = Some(vec![
        SseEventSpec {
            event: "status".to_owned(),
            id: Some("evt-1".to_owned()),
            delay_ms: 0,
            data: "line-one\nline-two".to_owned(),
        },
        SseEventSpec {
            event: "progress".to_owned(),
            id: Some("evt-2".to_owned()),
            delay_ms: 80,
            data: "topic:${request.query.topic}".to_owned(),
        },
        SseEventSpec {
            event: "done".to_owned(),
            id: Some("evt-3".to_owned()),
            delay_ms: 20,
            data: "finished".to_owned(),
        },
    ]);
    let sse_get_api = base_api(
        ProtocolKind::Sse,
        "GET",
        "/events/stream",
        MatchType::Exact,
        vec![sse_get_stub],
    );

    let mut sse_post_stub = empty_stub("sse_post_stream", 200, "");
    sse_post_stub.sse_events = Some(vec![
        SseEventSpec {
            event: "delta".to_owned(),
            id: Some("p-1".to_owned()),
            delay_ms: 0,
            data: r#"{"prompt":"${request.body.prompt}","chunk":1}"#.to_owned(),
        },
        SseEventSpec {
            event: "complete".to_owned(),
            id: Some("p-2".to_owned()),
            delay_ms: 15,
            data: r#"{"model":"${request.body.model}","done":true}"#.to_owned(),
        },
    ]);
    let sse_post_api = base_api(
        ProtocolKind::Sse,
        "POST",
        "/events/stream",
        MatchType::Exact,
        vec![sse_post_stub],
    );

    let mut sse_retry_stub = empty_stub(
        "sse_retry_wire",
        200,
        "retry: 2500\nevent: notice\nid: r-1\ndata: alpha\ndata: beta\n\n",
    );
    sse_retry_stub.response_format = "text".to_owned();
    sse_retry_stub
        .response_headers
        .insert("content-type".to_owned(), "text/event-stream".to_owned());
    let sse_retry_http_api = base_api(
        ProtocolKind::Http,
        "GET",
        "/events/retry-wire",
        MatchType::Exact,
        vec![sse_retry_stub],
    );

    // 4. WebSocket API: subprotocol negotiation, on_connect, text/binary on_message (including
    // base64:-prefixed UTF-8 binary roundtrip safety), and interval_push.
    let mut ws_stub = empty_stub("ws_chat", 101, "");
    ws_stub
        .response_headers
        .insert("sec-websocket-protocol".to_owned(), "simmock.chat".to_owned());
    ws_stub.ws_rules = Some(WsRulesSpec {
        on_connect: vec![WsFrameSpec {
            frame_type: WsFrameType::Text,
            payload: "welcome:${env.GREETING}".to_owned(),
        }],
        on_message: vec![
            WsOnMessageRule {
                match_operator: MatchOperator::EqualTo,
                match_value: "ping-chat".to_owned(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Text,
                    payload: "pong:${message.payload}".to_owned(),
                }],
            },
            WsOnMessageRule {
                match_operator: MatchOperator::EqualTo,
                match_value: "plain-bin".to_owned(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Binary,
                    payload: "ack-plain-bin".to_owned(),
                }],
            },
            WsOnMessageRule {
                match_operator: MatchOperator::Matches,
                match_value: "^base64:".to_owned(),
                reply_delay_ms: 0,
                replies: vec![WsFrameSpec {
                    frame_type: WsFrameType::Binary,
                    payload: "${message.payload}".to_owned(),
                }],
            },
        ],
        interval_push: Some(WsIntervalPushSpec {
            enabled: true,
            interval_ms: 150,
            frame_type: WsFrameType::Text,
            payload: "tick:${env.GREETING}".to_owned(),
        }),
    });
    let ws_api = base_api(
        ProtocolKind::Websocket,
        "GET",
        "/ws/chat",
        MatchType::Exact,
        vec![ws_stub],
    );

    // 5. gRPC APIs (all 4 GrpcCallType modes hosted on the SAME port).
    let mut unary_stub = empty_stub(
        "unary_quote",
        200,
        r#"{"sku":"${request.body.sku}","note":"unary:${request.headers['x-tenant']}"}"#,
    );
    unary_stub
        .response_headers
        .insert("x-grpc-trace".to_owned(), "unary-ok".to_owned());
    let mut grpc_unary = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/demo.Commerce/GetQuote",
        MatchType::Exact,
        vec![unary_stub],
    );
    grpc_unary.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "commerce.proto".to_owned(),
        service: "demo.Commerce".to_owned(),
        method_name: "GetQuote".to_owned(),
        call_type: GrpcCallType::Unary,
        use_reflection: false,
    });

    let mut server_stream_stub = empty_stub(
        "server_stream_quotes",
        200,
        r#"[{"sku":"${request.body.sku}","note":"chunk-1"},{"sku":"${request.body.sku}","note":"chunk-2"}]"#,
    );
    server_stream_stub
        .response_headers
        .insert("x-grpc-mode".to_owned(), "server-stream".to_owned());
    let mut grpc_server_stream = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/demo.Commerce/StreamQuotes",
        MatchType::Exact,
        vec![server_stream_stub],
    );
    grpc_server_stream.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "commerce.proto".to_owned(),
        service: "demo.Commerce".to_owned(),
        method_name: "StreamQuotes".to_owned(),
        call_type: GrpcCallType::ServerStreaming,
        use_reflection: false,
    });

    let mut client_stream_stub = empty_stub(
        "client_stream_batch",
        200,
        r#"{"count":3,"summary":"first:${request.messages[0].sku}|last:${request.messages[2].sku}"}"#,
    );
    client_stream_stub
        .response_headers
        .insert("x-grpc-mode".to_owned(), "client-stream".to_owned());
    let mut grpc_client_stream = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/demo.Commerce/BatchQuotes",
        MatchType::Exact,
        vec![client_stream_stub],
    );
    grpc_client_stream.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "commerce.proto".to_owned(),
        service: "demo.Commerce".to_owned(),
        method_name: "BatchQuotes".to_owned(),
        call_type: GrpcCallType::ClientStreaming,
        use_reflection: false,
    });

    let mut bidi_stream_stub = empty_stub(
        "bidi_stream_chat",
        200,
        r#"{"sku":"${request.body.sku}","note":"bidi-${request.frame_index}"}"#,
    );
    bidi_stream_stub
        .response_headers
        .insert("x-grpc-mode".to_owned(), "bidi-stream".to_owned());
    let mut grpc_bidi_stream = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/demo.Commerce/ChatQuotes",
        MatchType::Exact,
        vec![bidi_stream_stub],
    );
    grpc_bidi_stream.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "commerce.proto".to_owned(),
        service: "demo.Commerce".to_owned(),
        method_name: "ChatQuotes".to_owned(),
        call_type: GrpcCallType::BidiStreaming,
        use_reflection: false,
    });

    let project = base_project(
        "five-proto-e2e",
        vec![local_env(
            "local-dev",
            true,
            vec![("GREETING", "hello-simmock")],
        )],
        vec![
            http_post_order,
            http_get_order,
            http_redirect_ok,
            http_redirect_ssrf,
            graphql_api,
            sse_get_api,
            sse_post_api,
            sse_retry_http_api,
            ws_api,
            grpc_unary,
            grpc_server_stream,
            grpc_client_stream,
            grpc_bidi_stream,
        ],
        None,
    );

    let mut proto_sources = BTreeMap::new();
    proto_sources.insert("commerce.proto".to_owned(), COMMERCE_PROTO.to_owned());

    let (traffic_tx, mut traffic_rx) = mpsc::channel::<MockTrafficEvent>(128);
    let server = MockServerHandle::start(
        MockServerConfig::new(project, Arc::new(DesktopLocalPolicy::new()))
            .with_proto_sources(proto_sources.clone())
            .with_traffic_tx(traffic_tx),
    )
    .await
    .expect("single-port five-protocol mock server starts");

    let port = server.port();
    let base_http = format!("http://127.0.0.1:{port}");
    let desktop_policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());

    // -----------------------------------------------------------------------
    // A. HTTP: DesktopLocalPolicy + RunnerStep allows local mock port, template/Faker,
    // custom headers, HttpTimingBreakdown, normal redirect, and ServerStrictPolicy SSRF blocks.
    // -----------------------------------------------------------------------
    let http_client = RunnerHttpClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    let mut order_req = RunnerHttpRequest::new("POST", format!("{base_http}/api/orders/ord-42"));
    order_req
        .headers
        .insert("Content-Type".to_owned(), "application/json".to_owned());
    order_req.body = Some(br#"{"vip":true}"#.to_vec());

    let order_resp = http_client
        .execute(order_req)
        .await
        .expect("RunnerStep targeting local mock port must be allowed");
    assert_eq!(order_resp.status, 200);
    assert_eq!(
        order_resp.headers.get("x-order-handler").map(String::as_str),
        Some("simmock-http")
    );
    assert_eq!(
        order_resp.headers.get("x-simmock-suite").map(String::as_str),
        Some("multiproto-e2e")
    );
    let order_json = order_resp.json().expect("HTTP order response is valid JSON");
    assert_eq!(order_json["order_id"], "ord-42");
    assert_eq!(order_json["env"], "hello-simmock");
    assert_eq!(order_json["vip"], true);
    assert!(
        order_json["customer"]
            .as_str()
            .is_some_and(|name| !name.trim().is_empty()),
        "faker.name() must render a non-empty customer name"
    );
    assert!(order_resp.timings.total_ms >= 0.0);
    assert!(order_resp.timings.dns_ms >= 0.0);
    assert!(order_resp.timings.tcp_ms >= 0.0);
    assert!(order_resp.timings.ttfb_ms >= 0.0);
    assert!(order_resp.timings.download_ms >= 0.0);
    assert_eq!(order_resp.timings.tls_ms, 0.0);

    // HTTP redirect following on the same port.
    let redir_resp = http_client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{base_http}/api/redirect-ok"),
        ))
        .await
        .expect("normal relative 302 redirect follows cleanly");
    assert_eq!(redir_resp.status, 200);
    assert_eq!(
        redir_resp.final_url,
        format!("{base_http}/api/orders/from-redirect")
    );
    assert_eq!(
        redir_resp.json(),
        Some(json!({"order_id": "from-redirect", "status": "redirected-ok"}))
    );

    // ServerStrictPolicy blocks direct 127.0.0.1 BEFORE dialing.
    let strict_http = RunnerHttpClient::new(
        Arc::new(ServerStrictPolicy::with_resolver(Arc::new(
            StaticLoopbackResolver,
        ))),
        OutboundCaller::RunnerStep,
    );
    let direct_block = strict_http
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{sentinel_port}/secret"),
        ))
        .await
        .expect_err("ServerStrictPolicy must block direct loopback request");
    assert_eq!(direct_block.code, "outbound.ssrf_blocked");
    assert_eq!(sentinel_accepts.load(Ordering::SeqCst), 0);

    // ServerStrictPolicy blocks 302 -> http://127.0.0.1:<sentinel_port>/internal-secret BEFORE dialing.
    let redirect_guard_client = RunnerHttpClient::new(
        Arc::new(FirstHopOnlyStrictPolicy::new(port)),
        OutboundCaller::RunnerStep,
    );
    let redirect_block = redirect_guard_client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{base_http}/api/redirect-ssrf"),
        ))
        .await
        .expect_err("302 redirect to loopback must be blocked before dialing");
    assert_eq!(redirect_block.code, "outbound.ssrf_blocked");
    assert_eq!(sentinel_accepts.load(Ordering::SeqCst), 0);

    // -----------------------------------------------------------------------
    // B. GraphQL + Introspection on the SAME port.
    // -----------------------------------------------------------------------
    let gql_client = GraphQlClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    let gql_resp = gql_client
        .execute(GraphQlClientRequest {
            url: format!("{base_http}/graphql"),
            query: "query GetOrder($id: ID!) { order(id: $id) { id owner } }".to_owned(),
            operation_name: Some("GetOrder".to_owned()),
            variables: Some(json!({ "id": "ord-900" })),
            headers: BTreeMap::new(),
            timeout_ms: Some(5_000),
        })
        .await
        .expect("GraphQL query succeeds");
    assert_eq!(gql_resp.status, 200);
    assert!(gql_resp.errors.is_empty());
    let gql_data = gql_resp.data.expect("GraphQL response has data");
    assert_eq!(gql_data["order"]["id"], "ord-900");
    assert_eq!(gql_data["order"]["op"], "GetOrder");
    assert!(gql_data["order"]["owner"]
        .as_str()
        .is_some_and(|owner| !owner.trim().is_empty()));

    let schema_summary = gql_client
        .introspect(&format!("{base_http}/graphql"), BTreeMap::new(), Some(5_000))
        .await
        .expect("GraphQL introspection succeeds");
    assert_eq!(schema_summary.query_type.as_deref(), Some("Query"));
    assert_eq!(schema_summary.mutation_type.as_deref(), Some("Mutation"));
    assert_eq!(schema_summary.subscription_type, None);
    let type_names: Vec<&str> = schema_summary
        .types
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(type_names, vec!["Query", "Order", "Mutation"]);
    assert!(
        schema_summary.types.iter().all(|t| !t.name.starts_with("__")),
        "GraphQlSchemaSummary must filter out __* built-in types"
    );

    // -----------------------------------------------------------------------
    // C. SSE (GET incremental + multi-line data + event/id, POST JSON body, and retry: wire).
    // -----------------------------------------------------------------------
    let sse_client = SseClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    let (sse_tx, mut sse_rx) = mpsc::channel::<SseReceivedEvent>(16);
    let sse_get_req = SseClientRequest {
        url: format!("{base_http}/events/stream?topic=orders"),
        method: "GET".to_owned(),
        headers: BTreeMap::new(),
        body: None,
        timeout_ms: Some(5_000),
        max_events: Some(10),
        ..SseClientRequest::default()
    };
    let sse_client_bg = sse_client.clone();
    let sse_task = tokio::spawn(async move {
        sse_client_bg
            .execute_streaming(sse_get_req, Some(sse_tx))
            .await
    });

    // Verify first SSE frame arrives incrementally BEFORE the delayed second/third frames finish.
    let first_live_event = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .expect("first SSE frame arrives before timeout")
        .expect("first SSE frame delivered on live channel");
    let first_arrived_at = Instant::now();
    assert_eq!(first_live_event.event.as_deref(), Some("status"));
    assert_eq!(first_live_event.id.as_deref(), Some("evt-1"));
    assert_eq!(first_live_event.data, "line-one\nline-two");

    let mut live_events = vec![first_live_event];
    while let Some(ev) = sse_rx.recv().await {
        live_events.push(ev);
    }
    let stream_finished_at = Instant::now();
    let sse_get_res = sse_task
        .await
        .expect("SSE streaming task joins cleanly")
        .expect("SSE GET stream succeeds");
    assert_eq!(sse_get_res.status, 200);
    assert!(!sse_get_res.timed_out);
    assert!(!sse_get_res.truncated_by_max_events);
    assert_eq!(live_events.len(), 3);
    assert_eq!(sse_get_res.events, live_events);
    assert_eq!(sse_get_res.events[1].event.as_deref(), Some("progress"));
    assert_eq!(sse_get_res.events[1].id.as_deref(), Some("evt-2"));
    assert_eq!(sse_get_res.events[1].data, "topic:orders");
    assert_eq!(sse_get_res.events[2].event.as_deref(), Some("done"));
    assert_eq!(sse_get_res.events[2].id.as_deref(), Some("evt-3"));
    assert_eq!(sse_get_res.events[2].data, "finished");
    assert!(
        stream_finished_at.duration_since(first_arrived_at) >= Duration::from_millis(40),
        "first SSE event must arrive incrementally before delayed trailing frames finish"
    );

    // SSE POST with JSON body template rendering.
    let (sse_post_tx, mut sse_post_rx) = mpsc::channel::<SseReceivedEvent>(8);
    let mut sse_post_headers = BTreeMap::new();
    sse_post_headers.insert("Content-Type".to_owned(), "application/json".to_owned());
    let sse_post_res = sse_client
        .execute_streaming(
            SseClientRequest {
                url: format!("{base_http}/events/stream"),
                method: "POST".to_owned(),
                headers: sse_post_headers,
                body: Some(br#"{"prompt":"summarize-orders","model":"sim-fast"}"#.to_vec()),
                timeout_ms: Some(5_000),
                max_events: Some(10),
                ..SseClientRequest::default()
            },
            Some(sse_post_tx),
        )
        .await
        .expect("SSE POST stream succeeds");
    let mut post_live = Vec::new();
    while let Some(ev) = sse_post_rx.recv().await {
        post_live.push(ev);
    }
    assert_eq!(sse_post_res.status, 200);
    assert_eq!(post_live, sse_post_res.events);
    assert_eq!(sse_post_res.events.len(), 2);
    assert_eq!(
        serde_json::from_str::<Value>(&sse_post_res.events[0].data).ok(),
        Some(json!({"prompt": "summarize-orders", "chunk": 1}))
    );
    assert_eq!(
        serde_json::from_str::<Value>(&sse_post_res.events[1].data).ok(),
        Some(json!({"model": "sim-fast", "done": true}))
    );

    // SSE wire retry: field + multi-line data + event/id through SseClient::execute_streaming.
    let (retry_tx, mut retry_rx) = mpsc::channel::<SseReceivedEvent>(4);
    let retry_res = sse_client
        .execute_streaming(
            SseClientRequest::new(format!("{base_http}/events/retry-wire")),
            Some(retry_tx),
        )
        .await
        .expect("SSE retry wire stream succeeds");
    let retry_live = retry_rx
        .recv()
        .await
        .expect("retry SSE event emitted on live channel");
    assert_eq!(retry_res.status, 200);
    assert_eq!(retry_res.events.len(), 1);
    assert_eq!(retry_live, retry_res.events[0]);
    assert_eq!(retry_live.event.as_deref(), Some("notice"));
    assert_eq!(retry_live.id.as_deref(), Some("r-1"));
    assert_eq!(retry_live.data, "alpha\nbeta");
    assert_eq!(retry_live.retry_ms, Some(2500));

    // -----------------------------------------------------------------------
    // D. WebSocket: subprotocol negotiation, on_connect, text + binary (including
    // base64:-prefixed UTF-8 binary roundtrip safety), interval_push via live channel, clean Close.
    // -----------------------------------------------------------------------
    let ws_client = WsClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    let prefixed_utf8_raw = b"base64:literal-utf8-binary-payload";
    let prefixed_utf8_encoded = format!("base64:{}", BASE64_STANDARD.encode(prefixed_utf8_raw));

    let (ws_tx, mut ws_rx) = mpsc::channel::<WsFrameMessage>(16);
    let ws_req = WsClientRequest {
        url: format!("ws://127.0.0.1:{port}/ws/chat"),
        headers: BTreeMap::new(),
        subprotocols: vec!["simmock.chat".to_owned(), "fallback.chat".to_owned()],
        outbound_frames: vec![
            WsFrameMessage {
                frame_type: "text".to_owned(),
                payload: "ping-chat".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: "plain-bin".to_owned(),
            },
            WsFrameMessage {
                frame_type: "binary".to_owned(),
                payload: prefixed_utf8_encoded.clone(),
            },
        ],
        // Expect: 1 on_connect + 3 on_message replies + 1 interval_push tick = 5 frames.
        expected_receive_count: Some(5),
        timeout_ms: Some(5_000),
    };

    let ws_res = ws_client
        .execute_with_channel(ws_req, Some(ws_tx))
        .await
        .expect("WebSocket full-duplex session succeeds");
    let mut ws_live_frames = Vec::new();
    while let Some(frame) = ws_rx.recv().await {
        ws_live_frames.push(frame);
    }

    assert_eq!(ws_res.status_code, 101);
    assert_eq!(
        ws_res.negotiated_subprotocol.as_deref(),
        Some("simmock.chat")
    );
    assert!(ws_res.closed_cleanly, "WebSocket session must close cleanly");
    assert!(!ws_res.timed_out);
    assert_eq!(ws_res.received_frames.len(), 5);
    assert_eq!(ws_live_frames, ws_res.received_frames);
    assert_eq!(ws_res.received_frames[0].frame_type, "text");
    assert_eq!(ws_res.received_frames[0].payload, "welcome:hello-simmock");
    assert!(
        ws_res
            .received_frames
            .iter()
            .any(|f| f.frame_type == "text" && f.payload == "pong:ping-chat"),
        "expected text on_message reply"
    );
    assert!(
        ws_res
            .received_frames
            .iter()
            .any(|f| f.frame_type == "binary" && f.payload == "ack-plain-bin"),
        "expected plain UTF-8 binary on_message reply"
    );
    let roundtrip_binary = ws_res
        .received_frames
        .iter()
        .find(|f| f.frame_type == "binary" && f.payload == prefixed_utf8_encoded)
        .expect("base64:-prefixed UTF-8 binary frame must roundtrip safely");
    let decoded_raw = BASE64_STANDARD
        .decode(
            roundtrip_binary
                .payload
                .strip_prefix("base64:")
                .expect("binary payload preserves base64: prefix"),
        )
        .expect("valid base64 roundtrip payload");
    assert_eq!(decoded_raw.as_slice(), prefixed_utf8_raw);
    assert!(
        ws_res
            .received_frames
            .iter()
            .any(|f| f.frame_type == "text" && f.payload == "tick:hello-simmock"),
        "expected interval_push heartbeat frame"
    );

    // -----------------------------------------------------------------------
    // E. gRPC: ALL 4 GrpcCallType modes + unmatched method NOT_FOUND on the SAME port.
    // -----------------------------------------------------------------------
    let registry = DynamicProtoRegistry::from_proto_sources(&["commerce.proto"], &proto_sources)
        .expect("compile commerce.proto purely in Rust");
    let grpc_client = GrpcClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    // 1) Unary
    let mut unary_meta = BTreeMap::new();
    unary_meta.insert("x-tenant".to_owned(), "acme".to_owned());
    let unary_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "demo.Commerce".to_owned(),
                method_name: "GetQuote".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: unary_meta,
                request_messages: vec![json!({"sku": "SKU-100", "quantity": 2})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC Unary succeeds");
    assert_eq!(unary_resp.http_status, 200);
    assert_eq!(unary_resp.grpc_status, 0);
    assert_eq!(unary_resp.grpc_status_name, "OK");
    assert_eq!(
        unary_resp.response_headers.get("x-grpc-trace").map(String::as_str),
        Some("unary-ok")
    );
    assert_eq!(
        unary_resp.response_messages,
        vec![json!({"sku": "SKU-100", "note": "unary:acme"})]
    );

    // 2) ServerStreaming
    let server_stream_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "demo.Commerce".to_owned(),
                method_name: "StreamQuotes".to_owned(),
                call_type: GrpcCallType::ServerStreaming,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"sku": "SKU-200", "quantity": 5})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC ServerStreaming succeeds");
    assert_eq!(server_stream_resp.grpc_status, 0);
    assert_eq!(server_stream_resp.grpc_status_name, "OK");
    assert_eq!(
        server_stream_resp
            .response_headers
            .get("x-grpc-mode")
            .map(String::as_str),
        Some("server-stream")
    );
    assert_eq!(
        server_stream_resp.response_messages,
        vec![
            json!({"sku": "SKU-200", "note": "chunk-1"}),
            json!({"sku": "SKU-200", "note": "chunk-2"}),
        ]
    );

    // 3) ClientStreaming
    let client_stream_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "demo.Commerce".to_owned(),
                method_name: "BatchQuotes".to_owned(),
                call_type: GrpcCallType::ClientStreaming,
                metadata: BTreeMap::new(),
                request_messages: vec![
                    json!({"sku": "A-1", "quantity": 1}),
                    json!({"sku": "B-2", "quantity": 2}),
                    json!({"sku": "C-3", "quantity": 3}),
                ],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC ClientStreaming succeeds");
    assert_eq!(client_stream_resp.grpc_status, 0);
    assert_eq!(client_stream_resp.grpc_status_name, "OK");
    assert_eq!(
        client_stream_resp
            .response_headers
            .get("x-grpc-mode")
            .map(String::as_str),
        Some("client-stream")
    );
    assert_eq!(
        client_stream_resp.response_messages,
        vec![json!({"count": 3, "summary": "first:A-1|last:C-3"})]
    );

    // 4) BidiStreaming
    let bidi_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "demo.Commerce".to_owned(),
                method_name: "ChatQuotes".to_owned(),
                call_type: GrpcCallType::BidiStreaming,
                metadata: BTreeMap::new(),
                request_messages: vec![
                    json!({"sku": "X-1", "quantity": 1}),
                    json!({"sku": "Y-2", "quantity": 4}),
                ],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC BidiStreaming succeeds");
    assert_eq!(bidi_resp.grpc_status, 0);
    assert_eq!(bidi_resp.grpc_status_name, "OK");
    assert_eq!(
        bidi_resp
            .response_headers
            .get("x-grpc-mode")
            .map(String::as_str),
        Some("bidi-stream")
    );
    assert_eq!(
        bidi_resp.response_messages,
        vec![
            json!({"sku": "X-1", "note": "bidi-0"}),
            json!({"sku": "Y-2", "note": "bidi-1"}),
        ]
    );

    // 5) Unmatched gRPC method -> grpc_status == 5 (NOT_FOUND) + percent-decoded grpc_message.
    let not_found_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base_http,
                service: "demo.Commerce".to_owned(),
                method_name: "UnregisteredMethod".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"sku": "MISSING", "quantity": 1})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("unmatched gRPC method returns HTTP/2 NOT_FOUND trailer");
    assert_eq!(not_found_resp.http_status, 200);
    assert_eq!(not_found_resp.grpc_status, 5);
    assert_eq!(not_found_resp.grpc_status_name, "NOT_FOUND");
    assert_eq!(
        not_found_resp.grpc_message.as_deref(),
        Some("gRPC method not found")
    );
    assert!(not_found_resp.response_messages.is_empty());

    // -----------------------------------------------------------------------
    // F. Traffic Telemetry: verify all 5 ProtocolKinds recorded with accurate metadata.
    // -----------------------------------------------------------------------
    let events = drain_traffic_events(&mut traffic_rx);
    assert!(
        events.iter().all(|ev| ev.port == port),
        "all telemetry events must carry the single-port listener port"
    );

    let seen_protocols: BTreeSet<String> = events
        .iter()
        .map(|ev| format!("{:?}", ev.protocol))
        .collect();
    for expected in ["Http", "Graphql", "Sse", "Websocket", "Grpc"] {
        assert!(
            seen_protocols.contains(expected),
            "missing MockTrafficEvent for protocol {expected}; seen={seen_protocols:?}"
        );
    }

    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Http
            && ev.match_source == MockMatchSource::Stub
            && ev.matched_api_key.as_deref() == Some("POST:/api/orders/{id}")
            && ev.status_code == 200
    }));
    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Graphql
            && ev.match_source == MockMatchSource::Stub
            && ev.matched_api_key.as_deref() == Some("POST:/graphql")
            && ev.status_code == 200
    }));
    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Sse
            && ev.match_source == MockMatchSource::Stub
            && ev.matched_api_key.as_deref() == Some("GET:/events/stream")
            && ev.status_code == 200
    }));
    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Sse
            && ev.match_source == MockMatchSource::Stub
            && ev.matched_api_key.as_deref() == Some("POST:/events/stream")
            && ev.status_code == 200
    }));
    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Websocket
            && ev.match_source == MockMatchSource::Stub
            && ev.matched_api_key.as_deref() == Some("GET:/ws/chat")
            && ev.status_code == 101
    }));
    for grpc_key in [
        "/demo.Commerce/GetQuote",
        "/demo.Commerce/StreamQuotes",
        "/demo.Commerce/BatchQuotes",
        "/demo.Commerce/ChatQuotes",
    ] {
        assert!(
            events.iter().any(|ev| {
                ev.protocol == ProtocolKind::Grpc
                    && ev.match_source == MockMatchSource::Stub
                    && ev.matched_api_key.as_deref() == Some(grpc_key)
                    && ev.status_code == 200
            }),
            "missing gRPC MockTrafficEvent for {grpc_key}"
        );
    }
    assert!(events.iter().any(|ev| {
        ev.protocol == ProtocolKind::Grpc
            && ev.match_source == MockMatchSource::Miss
            && ev.matched_api_key.is_none()
            && ev.path == "/demo.Commerce/UnregisteredMethod"
            && ev.status_code == 200
    }));

    sentinel_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn security_guards_ssrf_all_clients_self_loop_and_passthrough_recording() {
    // -----------------------------------------------------------------------
    // 1. ServerStrictPolicy blocks ALL 5 clients targeting 127.0.0.1 BEFORE TCP connect.
    // -----------------------------------------------------------------------
    let (sentinel_port, sentinel_accepts, sentinel_task) = spawn_sentinel_listener().await;
    let strict_policy: Arc<dyn OutboundPolicy> = Arc::new(ServerStrictPolicy::with_resolver(
        Arc::new(StaticLoopbackResolver),
    ));

    let http_err = RunnerHttpClient::new(Arc::clone(&strict_policy), OutboundCaller::RunnerStep)
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{sentinel_port}/http-secret"),
        ))
        .await
        .expect_err("RunnerHttpClient must block 127.0.0.1 under ServerStrictPolicy");
    assert_eq!(http_err.code, "outbound.ssrf_blocked");

    let gql_err = GraphQlClient::new(Arc::clone(&strict_policy), OutboundCaller::RunnerStep)
        .execute(GraphQlClientRequest {
            url: format!("http://127.0.0.1:{sentinel_port}/graphql"),
            query: "{ health }".to_owned(),
            ..GraphQlClientRequest::default()
        })
        .await
        .expect_err("GraphQlClient must block 127.0.0.1 under ServerStrictPolicy");
    assert_eq!(gql_err.code, "outbound.ssrf_blocked");

    let sse_err = SseClient::new(Arc::clone(&strict_policy), OutboundCaller::RunnerStep)
        .execute(SseClientRequest::new(format!(
            "http://127.0.0.1:{sentinel_port}/events"
        )))
        .await
        .expect_err("SseClient must block 127.0.0.1 under ServerStrictPolicy");
    assert_eq!(sse_err.code, "outbound.ssrf_blocked");

    let ws_err = WsClient::new(Arc::clone(&strict_policy), OutboundCaller::RunnerStep)
        .execute(WsClientRequest::new(format!(
            "ws://127.0.0.1:{sentinel_port}/ws"
        )))
        .await
        .expect_err("WsClient must block 127.0.0.1 under ServerStrictPolicy");
    assert_eq!(ws_err.code, "outbound.ssrf_blocked");

    let mut proto_sources = BTreeMap::new();
    proto_sources.insert("commerce.proto".to_owned(), COMMERCE_PROTO.to_owned());
    let registry = DynamicProtoRegistry::from_proto_sources(&["commerce.proto"], &proto_sources)
        .expect("compile proto for SSRF test");
    let grpc_err = GrpcClient::new(Arc::clone(&strict_policy), OutboundCaller::RunnerStep)
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: format!("http://127.0.0.1:{sentinel_port}"),
                service: "demo.Commerce".to_owned(),
                method_name: "GetQuote".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"sku": "SSRF", "quantity": 1})],
                timeout_ms: Some(2_000),
            },
        )
        .await
        .expect_err("GrpcClient must block 127.0.0.1 under ServerStrictPolicy");
    assert_eq!(grpc_err.code, "outbound.ssrf_blocked");

    assert_eq!(
        sentinel_accepts.load(Ordering::SeqCst),
        0,
        "ServerStrictPolicy must block all 5 clients before establishing any TCP socket"
    );
    sentinel_task.abort();

    // -----------------------------------------------------------------------
    // 2. Upstream proxy passthrough on Miss + record_on_miss (MockMatchSource::Proxy).
    // -----------------------------------------------------------------------
    let mut upstream_stub = empty_stub(
        "upstream_catalog",
        200,
        r#"{"source":"origin-upstream","page":"${request.query.page}"}"#,
    );
    upstream_stub
        .response_headers
        .insert("X-Upstream-Origin".to_owned(), "real-backend".to_owned());
    let upstream_project = base_project(
        "origin-upstream",
        vec![],
        vec![base_api(
            ProtocolKind::Http,
            "GET",
            "/upstream/items",
            MatchType::Exact,
            vec![upstream_stub],
        )],
        None,
    );
    let upstream = MockServerHandle::start(MockServerConfig::new(
        upstream_project,
        Arc::new(DesktopLocalPolicy::new()),
    ))
    .await
    .expect("upstream server starts");
    let upstream_base = format!("http://127.0.0.1:{}", upstream.port());

    let front_project = base_project(
        "front-proxy",
        vec![local_env(
            "upstream-env",
            true,
            vec![("BASE_URL", &upstream_base)],
        )],
        vec![],
        Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "upstream-env".to_owned(),
            record_on_miss: true,
        }),
    );

    let (front_traffic_tx, mut front_traffic_rx) = mpsc::channel::<MockTrafficEvent>(32);
    let front = MockServerHandle::start(
        MockServerConfig::new(front_project, Arc::new(DesktopLocalPolicy::new()))
            .with_traffic_tx(front_traffic_tx),
    )
    .await
    .expect("front proxy mock server starts");
    let front_port = front.port();
    let front_base = format!("http://127.0.0.1:{front_port}");

    let client = RunnerHttpClient::new(
        Arc::new(DesktopLocalPolicy::new()),
        OutboundCaller::RunnerStep,
    )
    .with_local_mock_port(front_port);

    let proxy_resp = client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{front_base}/upstream/items?page=2"),
        ))
        .await
        .expect("miss forwards to upstream server");
    assert_eq!(proxy_resp.status, 200);
    assert_eq!(
        proxy_resp
            .headers
            .get("x-upstream-origin")
            .map(String::as_str),
        Some("real-backend")
    );
    assert_eq!(
        proxy_resp.json(),
        Some(json!({"source": "origin-upstream", "page": "2"}))
    );

    let recorded = front.recorded_stubs().await;
    assert_eq!(recorded.len(), 1, "record_on_miss must capture proxied stub");
    assert_eq!(recorded[0].protocol, ProtocolKind::Http);
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(recorded[0].path, "/upstream/items");
    assert_eq!(recorded[0].api_key, "GET:/upstream/items");
    assert!(recorded[0].example.is_recorded);
    assert_eq!(recorded[0].example.status_code, 200);

    let proxy_events = drain_traffic_events(&mut front_traffic_rx);
    assert!(
        proxy_events.iter().any(|ev| {
            ev.port == front_port
                && ev.protocol == ProtocolKind::Http
                && ev.match_source == MockMatchSource::Proxy
                && ev.path == "/upstream/items"
                && ev.status_code == 200
        }),
        "proxied miss must emit MockMatchSource::Proxy telemetry"
    );

    // -----------------------------------------------------------------------
    // 3. DesktopLocalPolicy + MockPassthrough blocks X-SimMock-Hop >= 5, malformed hop,
    // and self-loop back to own local_mock_port (all returning 502).
    // -----------------------------------------------------------------------
    for bad_hop in ["5", "9", "invalid-hop", "-1", "99999999999999999999999999"] {
        let mut hop_req =
            RunnerHttpRequest::new("GET", format!("{front_base}/upstream/items?page=3"));
        hop_req
            .headers
            .insert("X-SimMock-Hop".to_owned(), bad_hop.to_owned());
        let hop_resp = client
            .execute(hop_req)
            .await
            .expect("hop guard returns 502 response");
        assert_eq!(
            hop_resp.status, 502,
            "X-SimMock-Hop `{bad_hop}` must be rejected with 502"
        );
        let body = hop_resp.json().expect("502 error body is valid JSON");
        let err_obj = body["error"].as_object().expect("error object");
        assert_eq!(err_obj.len(), 2, "error envelope must only contain code and message: {body}");
        assert_eq!(err_obj["code"], 502);
        assert!(
            err_obj["message"].as_str().is_some_and(|m| !m.trim().is_empty()),
            "error.message must be non-empty: {body}"
        );
        let err_code_hdr = hop_resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
            .map(|(_, v)| v.as_str());
        assert_eq!(
            err_code_hdr,
            Some("outbound.self_loop"),
            "X-SimMock-Hop `{bad_hop}` must fail closed with outbound.self_loop header"
        );
    }

    // Reconfigure front server's upstream BASE_URL to point back to its OWN local_mock_port.
    let self_loop_project = base_project(
        "front-proxy",
        vec![local_env(
            "upstream-env",
            true,
            vec![("BASE_URL", &front_base)],
        )],
        vec![],
        Some(UpstreamProxySpec {
            enabled: true,
            target_env_slug: "upstream-env".to_owned(),
            record_on_miss: false,
        }),
    );
    front
        .reload_project(self_loop_project, BTreeMap::new())
        .await
        .expect("reload front server with self-loop upstream URL");

    let self_loop_resp = client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{front_base}/miss/self-loop"),
        ))
        .await
        .expect("self-loop guard returns 502 response");
    assert_eq!(self_loop_resp.status, 502);
    let self_loop_json = self_loop_resp
        .json()
        .expect("self-loop 502 error body is valid JSON");
    let self_loop_err = self_loop_json["error"].as_object().expect("error object");
    assert_eq!(self_loop_err.len(), 2);
    assert_eq!(self_loop_err["code"], 502);
    assert!(self_loop_err["message"].as_str().is_some_and(|m| !m.trim().is_empty()));
    let self_loop_hdr = self_loop_resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
        .map(|(_, v)| v.as_str());
    assert_eq!(self_loop_hdr, Some("outbound.self_loop"));

    front.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn live_hot_reload_updates_http_and_grpc_without_rebinding_and_shuts_down_cleanly() {
    let initial_http = base_api(
        ProtocolKind::Http,
        "GET",
        "/api/config",
        MatchType::Exact,
        vec![empty_stub(
            "config_initial",
            200,
            r#"{"phase":"initial","enabled":false}"#,
        )],
    );
    let mut initial_grpc = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/hot.Greeter/Hello",
        MatchType::Exact,
        vec![empty_stub(
            "hello_initial",
            200,
            r#"{"greeting":"initial:${request.body.who}"}"#,
        )],
    );
    initial_grpc.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "greeter.proto".to_owned(),
        service: "hot.Greeter".to_owned(),
        method_name: "Hello".to_owned(),
        call_type: GrpcCallType::Unary,
        use_reflection: false,
    });

    let mut initial_protos = BTreeMap::new();
    initial_protos.insert(
        "greeter.proto".to_owned(),
        HOT_RELOAD_INITIAL_PROTO.to_owned(),
    );

    let initial_project = base_project(
        "hot-reload-e2e",
        vec![],
        vec![initial_http, initial_grpc],
        None,
    );
    let server = MockServerHandle::start(
        MockServerConfig::new(initial_project, Arc::new(DesktopLocalPolicy::new()))
            .with_proto_sources(initial_protos.clone()),
    )
    .await
    .expect("hot-reload mock server starts");

    let initial_port = server.port();
    let base_http = format!("http://127.0.0.1:{initial_port}");
    let desktop_policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let http_client = RunnerHttpClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(initial_port);
    let grpc_client = GrpcClient::new(Arc::clone(&desktop_policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(initial_port);

    let initial_registry =
        DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &initial_protos)
            .expect("compile initial greeter.proto");

    let http_before = http_client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{base_http}/api/config"),
        ))
        .await
        .expect("initial HTTP request succeeds");
    assert_eq!(http_before.status, 200);
    assert_eq!(
        http_before.json(),
        Some(json!({"phase": "initial", "enabled": false}))
    );

    let grpc_before = grpc_client
        .invoke(
            &initial_registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "hot.Greeter".to_owned(),
                method_name: "Hello".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"who": "alice"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("initial gRPC request succeeds");
    assert_eq!(grpc_before.grpc_status, 0);
    assert_eq!(
        grpc_before.response_messages,
        vec![json!({"greeting": "initial:alice"})]
    );

    // Hot-reload BOTH HTTP route and gRPC .proto schema + routes on the running port.
    let updated_http = base_api(
        ProtocolKind::Http,
        "GET",
        "/api/config",
        MatchType::Exact,
        vec![empty_stub(
            "config_reloaded",
            200,
            r#"{"phase":"reloaded","enabled":true}"#,
        )],
    );
    let mut updated_hello_grpc = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/hot.Greeter/Hello",
        MatchType::Exact,
        vec![empty_stub(
            "hello_reloaded",
            200,
            r#"{"greeting":"reloaded:${request.body.who}","badge":"live"}"#,
        )],
    );
    updated_hello_grpc.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "greeter.proto".to_owned(),
        service: "hot.Greeter".to_owned(),
        method_name: "Hello".to_owned(),
        call_type: GrpcCallType::Unary,
        use_reflection: false,
    });
    let mut updated_farewell_grpc = base_api(
        ProtocolKind::Grpc,
        "POST",
        "/hot.Greeter/Farewell",
        MatchType::Exact,
        vec![empty_stub(
            "farewell_reloaded",
            200,
            r#"{"greeting":"bye:${request.body.who}","badge":"new-rpc"}"#,
        )],
    );
    updated_farewell_grpc.grpc = Some(GrpcMethodSpec {
        proto_asset_key: "greeter.proto".to_owned(),
        service: "hot.Greeter".to_owned(),
        method_name: "Farewell".to_owned(),
        call_type: GrpcCallType::Unary,
        use_reflection: false,
    });

    let mut updated_protos = BTreeMap::new();
    updated_protos.insert(
        "greeter.proto".to_owned(),
        HOT_RELOAD_UPDATED_PROTO.to_owned(),
    );
    let updated_project = base_project(
        "hot-reload-e2e",
        vec![],
        vec![updated_http, updated_hello_grpc, updated_farewell_grpc],
        None,
    );

    server
        .reload_project(updated_project.clone(), updated_protos.clone())
        .await
        .expect("live hot-reload succeeds");
    assert_eq!(
        server.port(),
        initial_port,
        "reload_project must keep the exact same bound TCP port"
    );

    // Confirm invalid .proto reload fails atomically without disturbing the active reloaded snapshot.
    let mut broken_protos = BTreeMap::new();
    broken_protos.insert(
        "greeter.proto".to_owned(),
        "syntax = \"proto3\"; broken syntax {{{".to_owned(),
    );
    let broken_err = server
        .reload_project(updated_project, broken_protos)
        .await
        .expect_err("invalid .proto reload must return compile error");
    assert_eq!(broken_err.code, "runner.proto_compile_failed");
    assert_eq!(server.port(), initial_port);

    let http_after = http_client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{base_http}/api/config"),
        ))
        .await
        .expect("reloaded HTTP request succeeds immediately");
    assert_eq!(http_after.status, 200);
    assert_eq!(
        http_after.json(),
        Some(json!({"phase": "reloaded", "enabled": true}))
    );

    let updated_registry =
        DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &updated_protos)
            .expect("compile updated greeter.proto");

    let grpc_hello_after = grpc_client
        .invoke(
            &updated_registry,
            GrpcClientRequest {
                endpoint: base_http.clone(),
                service: "hot.Greeter".to_owned(),
                method_name: "Hello".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"who": "alice"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("reloaded gRPC Hello succeeds immediately");
    assert_eq!(grpc_hello_after.grpc_status, 0);
    assert_eq!(
        grpc_hello_after.response_messages,
        vec![json!({"greeting": "reloaded:alice", "badge": "live"})]
    );

    let grpc_farewell_after = grpc_client
        .invoke(
            &updated_registry,
            GrpcClientRequest {
                endpoint: base_http,
                service: "hot.Greeter".to_owned(),
                method_name: "Farewell".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::new(),
                request_messages: vec![json!({"who": "alice"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("newly added gRPC Farewell succeeds immediately after hot-reload");
    assert_eq!(grpc_farewell_after.grpc_status, 0);
    assert_eq!(
        grpc_farewell_after.response_messages,
        vec![json!({"greeting": "bye:alice", "badge": "new-rpc"})]
    );

    // Verify graceful shutdown completes promptly without hanging tasks.
    let shutdown_start = Instant::now();
    tokio::time::timeout(Duration::from_secs(2), server.shutdown())
        .await
        .expect("graceful shutdown must complete promptly with no hanging tasks");
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(2),
        "shutdown completed in {:?}",
        shutdown_start.elapsed()
    );
}

#[tokio::test]
async fn http_mock_renders_unified_request_context_fields() {
    let json_api = base_api(
        ProtocolKind::Http,
        "POST",
        "/ctx/json",
        MatchType::Exact,
        vec![empty_stub(
            "json_ctx",
            200,
            r#"{"sku":"${request.body.sku}","raw":"${request.raw_body}","ip":"${request.client_ip}","alias":"${req.body.sku}"}"#,
        )],
    );

    let form_api = base_api(
        ProtocolKind::Http,
        "POST",
        "/ctx/form",
        MatchType::Exact,
        vec![empty_stub(
            "form_ctx",
            200,
            r#"{"user":"${request.form.username}","role":"${request.form.role}","raw":"${request.raw_body}"}"#,
        )],
    );

    let text_api = base_api(
        ProtocolKind::Http,
        "POST",
        "/ctx/text",
        MatchType::Exact,
        vec![empty_stub(
            "text_ctx",
            200,
            r#"{"body":"${request.body}","raw":"${request.raw_body}","ip":"${request.client_ip}"}"#,
        )],
    );

    let project = base_project("ctx-e2e", vec![], vec![json_api, form_api, text_api], None);
    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let server = MockServerHandle::start(MockServerConfig::new(project, Arc::clone(&policy)))
        .await
        .expect("start mock server");

    let base = format!("http://127.0.0.1:{}", server.port());
    let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
        .with_local_mock_port(server.port());

    let mut json_req = RunnerHttpRequest::new("POST", format!("{base}/ctx/json"));
    json_req
        .headers
        .insert("Content-Type".to_owned(), "application/json".to_owned());
    json_req
        .headers
        .insert("X-Forwarded-For".to_owned(), "198.51.100.42, 10.0.0.1".to_owned());
    json_req.body = Some(br#"{"sku":"SKU-777"}"#.to_vec());
    let json_resp = client.execute(json_req).await.expect("json ctx request");
    assert_eq!(json_resp.status, 200);
    assert_eq!(
        json_resp.json(),
        Some(json!({
            "sku": "SKU-777",
            "raw": r#"{"sku":"SKU-777"}"#,
            "ip": "198.51.100.42",
            "alias": "SKU-777"
        }))
    );

    let mut form_req = RunnerHttpRequest::new("POST", format!("{base}/ctx/form"));
    form_req.headers.insert(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    );
    form_req.body = Some(b"username=alice&role=admin".to_vec());
    let form_resp = client.execute(form_req).await.expect("form ctx request");
    assert_eq!(form_resp.status, 200);
    assert_eq!(
        form_resp.json(),
        Some(json!({
            "user": "alice",
            "role": "admin",
            "raw": "username=alice&role=admin"
        }))
    );

    let mut text_req = RunnerHttpRequest::new("POST", format!("{base}/ctx/text"));
    text_req
        .headers
        .insert("Content-Type".to_owned(), "text/plain".to_owned());
    text_req.body = Some(b"plain-hello".to_vec());
    let text_resp = client.execute(text_req).await.expect("text ctx request");
    assert_eq!(text_resp.status, 200);
    let text_json = text_resp.json().expect("json response");
    assert_eq!(text_json["body"], json!("plain-hello"));
    assert_eq!(text_json["raw"], json!("plain-hello"));
    assert!(
        !text_json["ip"].as_str().unwrap_or("").is_empty(),
        "peer IP fallback must populate request.client_ip: {text_json}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn mock_errors_use_minimal_envelope_and_respect_timezone_headers() {
    let broken_api = base_api(
        ProtocolKind::Http,
        "GET",
        "/broken",
        MatchType::Exact,
        vec![empty_stub(
            "broken-tpl",
            200,
            r#"{"bad":"${template.missing_method.get()}"}"#,
        )],
    );
    let project = base_project(
        "tz-error-demo",
        vec![local_env("dev", true, vec![])],
        vec![broken_api],
        None,
    );
    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let server = MockServerHandle::start(MockServerConfig::new(project, Arc::clone(&policy)))
        .await
        .expect("start mock server");
    let base = format!("http://127.0.0.1:{}", server.port());
    let client = RunnerHttpClient::new(policy, OutboundCaller::RunnerStep)
        .with_local_mock_port(server.port());

    let cases = [
        ("X-Timezone", "Asia/Shanghai", "/missing-zh", 404u16, "mock.not_found", true),
        ("X-Timezone", "+08:00", "/missing-offset", 404u16, "mock.not_found", true),
        ("X-Timezone", "America/New_York", "/missing-en", 404u16, "mock.not_found", false),
        ("Time-Zone", "Asia/Singapore", "/missing-sg", 404u16, "mock.not_found", false),
        ("X-Timezone", "Asia/Shanghai", "/broken", 500u16, "template.undefined_variable", true),
        ("X-Timezone", "America/New_York", "/broken", 500u16, "template.undefined_variable", false),
    ];

    for (hdr_name, hdr_val, path, expected_status, expected_code, expect_zh) in cases {
        let mut req = RunnerHttpRequest::new("GET", format!("{base}{path}"));
        req.headers.insert(hdr_name.to_owned(), hdr_val.to_owned());
        let resp = client.execute(req).await.expect("execute request");
        assert_eq!(resp.status, expected_status, "path={path} {hdr_name}={hdr_val}");
        let body = resp.json().expect("error body JSON");
        let err_obj = body["error"].as_object().expect("error object");
        assert_eq!(err_obj.len(), 2, "unexpected keys in {body}");
        assert_eq!(err_obj["code"], json!(expected_status));
        let msg = err_obj["message"].as_str().expect("error.message string");
        assert!(!msg.trim().is_empty());
        let has_cjk = msg.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));
        assert_eq!(has_cjk, expect_zh, "path={path} {hdr_name}={hdr_val} msg={msg}");
        let err_hdr = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-simmock-error-code"))
            .map(|(_, v)| v.as_str());
        assert_eq!(err_hdr, Some(expected_code), "path={path} {hdr_name}={hdr_val}");
    }

    server.shutdown().await;
}

#[tokio::test]
async fn multi_project_gateway_hot_swaps_and_routes_http_and_grpc_metadata() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use simmock_runner::{MultiProjectMockGateway, ProjectRuntimeSnapshot, SecretProvider};
    use simmock_template::BilingualError;

    struct EmptySecrets;

    #[async_trait::async_trait]
    impl SecretProvider for EmptySecrets {
        async fn get_secret(&self, _key: &str) -> Result<Option<String>, BilingualError> {
            Ok(None)
        }
    }

    let policy = Arc::new(DesktopLocalPolicy::new());
    let secrets: Arc<dyn SecretProvider> = Arc::new(EmptySecrets);
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let gateway = MultiProjectMockGateway::start(bind_addr, policy.clone(), secrets)
        .await
        .expect("start multi-project gateway");
    let port = gateway.port();
    let base = format!("http://127.0.0.1:{port}");

    let mut proto_sources = BTreeMap::new();
    proto_sources.insert("greeter.proto".to_owned(), HOT_RELOAD_INITIAL_PROTO.to_owned());
    let registry = DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &proto_sources)
        .expect("compile greeter proto");

    let make_grpc_api = |msg: &str| ApiSpec {
        protocol: ProtocolKind::Grpc,
        directory_path: String::new(),
        method: "POST".to_owned(),
        path: "/hot.Greeter/Hello".to_owned(),
        match_type: MatchType::Exact,
        priority: 0,
        name: "Greeter.Hello".to_owned(),
        description: String::new(),
        sort_order: 0,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: Some(GrpcMethodSpec {
            proto_asset_key: "greeter.proto".to_owned(),
            service: "hot.Greeter".to_owned(),
            method_name: "Hello".to_owned(),
            call_type: GrpcCallType::Unary,
            use_reflection: false,
        }),
        assertions: Vec::new(),
        examples: vec![empty_stub(
            "hello",
            200,
            &format!(r#"{{"greeting":"{msg}:${{request.body.who}}"}}"#),
        )],
    };

    let proj_a_v1 = base_project(
        "alpha",
        vec![local_env("local", true, vec![("TAG", "env-alpha")])],
        vec![
            base_api(
                ProtocolKind::Http,
                "GET",
                "/ping",
                MatchType::Exact,
                vec![empty_stub(
                    "ping",
                    200,
                    r#"{"project":"alpha","rev":"first","env":"${env.TAG}"}"#,
                )],
            ),
            make_grpc_api("alpha-hi"),
        ],
        None,
    );
    let proj_b = base_project(
        "beta",
        vec![local_env("local", true, vec![("TAG", "env-beta")])],
        vec![
            base_api(
                ProtocolKind::Http,
                "GET",
                "/ping",
                MatchType::Exact,
                vec![empty_stub(
                    "ping",
                    200,
                    r#"{"project":"beta","env":"${env.TAG}"}"#,
                )],
            ),
            make_grpc_api("beta-hi"),
        ],
        None,
    );

    gateway
        .upsert_project(
            "alpha".to_owned(),
            "/api".to_owned(),
            ProjectRuntimeSnapshot::new(proj_a_v1).with_proto_sources(proto_sources.clone()),
        )
        .await
        .expect("mount alpha");
    gateway
        .upsert_project(
            "beta".to_owned(),
            "/svc".to_owned(),
            ProjectRuntimeSnapshot::new(proj_b).with_proto_sources(proto_sources.clone()),
        )
        .await
        .expect("mount beta");

    let http_client = RunnerHttpClient::new(policy.clone(), OutboundCaller::RunnerStep);
    let resp_a = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/alpha/api/ping")))
        .await
        .expect("GET alpha");
    assert_eq!(resp_a.status, 200);
    assert_eq!(
        resp_a.json(),
        Some(json!({"project": "alpha", "rev": "first", "env": "env-alpha"}))
    );

    let resp_b = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/beta/svc/ping")))
        .await
        .expect("GET beta");
    assert_eq!(resp_b.status, 200);
    assert_eq!(
        resp_b.json(),
        Some(json!({"project": "beta", "env": "env-beta"}))
    );

    // gRPC routing via `x-simmock-project` metadata header.
    let grpc_client = GrpcClient::new(policy.clone(), OutboundCaller::RunnerStep);
    let grpc_resp_a = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base.clone(),
                service: "hot.Greeter".to_owned(),
                method_name: "Hello".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::from([("x-simmock-project".to_owned(), "alpha".to_owned())]),
                request_messages: vec![json!({"who": "alice"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC alpha");
    assert_eq!(grpc_resp_a.grpc_status, 0);
    assert_eq!(
        grpc_resp_a.response_messages,
        vec![json!({"greeting": "alpha-hi:alice"})]
    );

    // Prefixed gRPC routing via `/mock/{project_code}/{base_path}/{pkg}.{Service}/{Method}`.
    let method_desc = registry
        .resolve_method("hot.Greeter", Some("Hello"))
        .expect("resolve Greeter.Hello");
    let proto_req = registry
        .encode_json_to_protobuf(&method_desc.input(), &json!({"who": "prefixed"}))
        .expect("encode protobuf");
    let mut prefixed_grpc_req = RunnerHttpRequest::new(
        "POST",
        format!("{base}/mock/alpha/api/hot.Greeter/Hello"),
    );
    prefixed_grpc_req
        .headers
        .insert("content-type".to_owned(), "application/grpc".to_owned());
    prefixed_grpc_req
        .headers
        .insert("te".to_owned(), "trailers".to_owned());
    prefixed_grpc_req.body = Some(simmock_runner::encode_grpc_frame(&proto_req));
    let prefixed_grpc_resp = http_client
        .execute(prefixed_grpc_req)
        .await
        .expect("prefixed gRPC alpha");
    assert_eq!(prefixed_grpc_resp.status, 200);
    let resp_frames = simmock_runner::decode_grpc_frames(&prefixed_grpc_resp.body)
        .expect("decode grpc response frames");
    assert_eq!(resp_frames.len(), 1);
    let decoded_reply = registry
        .decode_protobuf_to_json(&method_desc.output(), &resp_frames[0])
        .expect("decode protobuf reply");
    assert_eq!(decoded_reply, json!({"greeting": "alpha-hi:prefixed"}));

    // `application/grpc-web` must NOT be classified as native gRPC (routes as HTTP).
    let mut grpc_web_req =
        RunnerHttpRequest::new("GET", format!("{base}/mock/alpha/api/ping"));
    grpc_web_req
        .headers
        .insert("content-type".to_owned(), "application/grpc-web".to_owned());
    let grpc_web_resp = http_client
        .execute(grpc_web_req)
        .await
        .expect("grpc-web routed as HTTP");
    assert_eq!(grpc_web_resp.status, 200);
    assert_eq!(
        grpc_web_resp.json(),
        Some(json!({"project": "alpha", "rev": "first", "env": "env-alpha"}))
    );

    let grpc_resp_b = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base.clone(),
                service: "hot.Greeter".to_owned(),
                method_name: "Hello".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::from([("x-simmock-project".to_owned(), "beta".to_owned())]),
                request_messages: vec![json!({"who": "bob"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC beta");
    assert_eq!(grpc_resp_b.grpc_status, 0);
    assert_eq!(
        grpc_resp_b.response_messages,
        vec![json!({"greeting": "beta-hi:bob"})]
    );

    // Hot-swap project alpha while beta remains untouched.
    let proj_a_next = base_project(
        "alpha",
        vec![local_env("local", true, vec![("TAG", "env-alpha-next")])],
        vec![
            base_api(
                ProtocolKind::Http,
                "GET",
                "/ping",
                MatchType::Exact,
                vec![empty_stub(
                    "ping",
                    200,
                    r#"{"project":"alpha","rev":"second","env":"${env.TAG}"}"#,
                )],
            ),
            make_grpc_api("alpha-next"),
        ],
        None,
    );
    gateway
        .upsert_project(
            "alpha".to_owned(),
            "/next".to_owned(),
            ProjectRuntimeSnapshot::new(proj_a_next).with_proto_sources(proto_sources.clone()),
        )
        .await
        .expect("hot-swap alpha");

    let resp_a_next = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/alpha/next/ping")))
        .await
        .expect("GET alpha after swap");
    assert_eq!(resp_a_next.status, 200);
    assert_eq!(
        resp_a_next.json(),
        Some(json!({"project": "alpha", "rev": "second", "env": "env-alpha-next"}))
    );

    let resp_b_still = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/beta/svc/ping")))
        .await
        .expect("GET beta unaffected");
    assert_eq!(resp_b_still.status, 200);
    assert_eq!(
        resp_b_still.json(),
        Some(json!({"project": "beta", "env": "env-beta"}))
    );

    // Remove alpha: alpha returns 404 (and gRPC NOT_FOUND=5), beta keeps working cleanly.
    gateway.remove_project("alpha").await;

    let resp_a_removed = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/alpha/next/ping")))
        .await
        .expect("GET removed alpha");
    assert_eq!(resp_a_removed.status, 404);

    let grpc_resp_a_removed = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base.clone(),
                service: "hot.Greeter".to_owned(),
                method_name: "Hello".to_owned(),
                call_type: GrpcCallType::Unary,
                metadata: BTreeMap::from([("x-simmock-project".to_owned(), "alpha".to_owned())]),
                request_messages: vec![json!({"who": "alice"})],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("gRPC removed alpha");
    assert_eq!(grpc_resp_a_removed.grpc_status, 5);

    let resp_b_final = http_client
        .execute(RunnerHttpRequest::new("GET", format!("{base}/mock/beta/svc/ping")))
        .await
        .expect("GET beta after removing alpha");
    assert_eq!(resp_b_final.status, 200);
    assert_eq!(
        resp_b_final.json(),
        Some(json!({"project": "beta", "env": "env-beta"}))
    );

    gateway.shutdown().await;
}

struct NoopSecretProvider;

#[async_trait::async_trait]
impl simmock_runner::SecretProvider for NoopSecretProvider {
    async fn get_secret(
        &self,
        _key: &str,
    ) -> Result<Option<String>, simmock_template::BilingualError> {
        Ok(None)
    }
}

async fn start_hot_reload_gateway(
) -> (simmock_runner::MultiProjectGatewayHandle, Arc<dyn OutboundPolicy>) {
    use std::net::{Ipv4Addr, SocketAddr};
    use simmock_runner::MultiProjectMockGateway;

    let policy: Arc<dyn OutboundPolicy> = Arc::new(DesktopLocalPolicy::new());
    let secrets: Arc<dyn simmock_runner::SecretProvider> = Arc::new(NoopSecretProvider);
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let gateway = MultiProjectMockGateway::start(bind_addr, Arc::clone(&policy), secrets)
        .await
        .expect("start multi-project gateway for streaming hot-reload");
    (gateway, policy)
}

fn take_complete_grpc_frames(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while buf.len() - offset >= 5 {
        let compressed = buf[offset];
        assert_eq!(compressed, 0, "unexpected compressed gRPC frame flag={compressed}");
        let len = u32::from_be_bytes([
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
        ]) as usize;
        if buf.len() - offset - 5 < len {
            break;
        }
        offset += 5;
        frames.push(buf[offset..offset + len].to_vec());
        offset += len;
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    frames
}

async fn read_until_first_grpc_frame(
    body: &mut hyper::body::Incoming,
    buf: &mut Vec<u8>,
    frames: &mut Vec<Vec<u8>>,
    trailers_out: &mut Option<http::HeaderMap>,
) {
    use http_body_util::BodyExt as _;

    while frames.is_empty() {
        let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("first gRPC frame arrives before timeout")
            .expect("active gRPC stream yields frame before EOF")
            .expect("first gRPC frame has no transport error");
        match frame.into_data() {
            Ok(data) => {
                buf.extend_from_slice(&data);
                frames.extend(take_complete_grpc_frames(buf));
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    *trailers_out = Some(trailers);
                    break;
                }
            }
        }
    }
}

async fn drain_grpc_stream(
    body: &mut hyper::body::Incoming,
    buf: &mut Vec<u8>,
    frames: &mut Vec<Vec<u8>>,
    trailers_out: &mut Option<http::HeaderMap>,
) {
    use http_body_util::BodyExt as _;

    while let Some(frame_res) = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .expect("gRPC frame arrives before timeout")
    {
        let frame = frame_res.expect("gRPC frame has no transport error");
        match frame.into_data() {
            Ok(data) => {
                buf.extend_from_slice(&data);
                frames.extend(take_complete_grpc_frames(buf));
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    *trailers_out = Some(trailers);
                }
            }
        }
    }
}

#[tokio::test]
async fn sse_hot_reload_completes_active_stream_and_routes_new_requests_to_updated_snapshot() {
    use simmock_runner::ProjectRuntimeSnapshot;

    let (gateway, policy) = start_hot_reload_gateway().await;
    let port = gateway.port();
    let base = format!("http://127.0.0.1:{port}");

    let build_snapshot = |phase: &str, rev: u64, prefix: &str, delay_ms: u64| {
        let mut sse_stub = empty_stub(&format!("sse_{prefix}"), 200, "");
        sse_stub.sse_events = Some(vec![
            SseEventSpec {
                event: "start".to_owned(),
                id: Some(format!("{prefix}-1")),
                delay_ms: 0,
                data: format!("{prefix}-1:${{env.PHASE}}"),
            },
            SseEventSpec {
                event: "tick".to_owned(),
                id: Some(format!("{prefix}-2")),
                delay_ms,
                data: format!("{prefix}-2:${{env.PHASE}}"),
            },
            SseEventSpec {
                event: "done".to_owned(),
                id: Some(format!("{prefix}-3")),
                delay_ms,
                data: format!("{prefix}-3:${{env.PHASE}}"),
            },
        ]);

        let project = base_project(
            "alpha",
            vec![local_env("local", true, vec![("PHASE", phase)])],
            vec![
                base_api(
                    ProtocolKind::Http,
                    "GET",
                    "/config",
                    MatchType::Exact,
                    vec![empty_stub(
                        &format!("cfg_{prefix}"),
                        200,
                        &format!(r#"{{"phase":"${{env.PHASE}}","rev":{rev}}}"#),
                    )],
                ),
                base_api(
                    ProtocolKind::Sse,
                    "GET",
                    "/events/stream",
                    MatchType::Exact,
                    vec![sse_stub],
                ),
            ],
            None,
        );
        ProjectRuntimeSnapshot::new(project)
    };

    gateway
        .upsert_project(
            "alpha".to_owned(),
            "/api".to_owned(),
            build_snapshot("old", 1, "old", 140),
        )
        .await
        .expect("mount initial SSE project");

    let sse_client = SseClient::new(Arc::clone(&policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);
    let http_client = RunnerHttpClient::new(Arc::clone(&policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    // Launch the active SSE stream on the initial snapshot.
    let (old_tx, mut old_rx) = mpsc::channel::<SseReceivedEvent>(16);
    let old_sse_client = sse_client.clone();
    let old_sse_url = format!("{base}/mock/alpha/api/events/stream");
    let old_sse_task = tokio::spawn(async move {
        old_sse_client
            .execute_streaming(
                SseClientRequest {
                    url: old_sse_url,
                    method: "GET".to_owned(),
                    timeout_ms: Some(5_000),
                    max_events: Some(10),
                    ..SseClientRequest::default()
                },
                Some(old_tx),
            )
            .await
    });

    // Wait for frame 1 from the OLD snapshot while frames 2 and 3 are still pending.
    let first_old = tokio::time::timeout(Duration::from_secs(2), old_rx.recv())
        .await
        .expect("first old SSE frame arrives before timeout")
        .expect("first old SSE frame delivered");
    let first_arrived_at = Instant::now();
    assert_eq!(first_old.event.as_deref(), Some("start"));
    assert_eq!(first_old.id.as_deref(), Some("old-1"));
    assert_eq!(first_old.data, "old-1:old");

    // Hot-reload atomically while the old SSE stream is actively sleeping between frames.
    gateway
        .upsert_project(
            "alpha".to_owned(),
            "/api".to_owned(),
            build_snapshot("new", 2, "new", 120),
        )
        .await
        .expect("hot-reload SSE project during active stream");

    // Immediately verify new HTTP and SSE requests hit the UPDATED snapshot while the old stream finishes.
    let new_http_resp = http_client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("{base}/mock/alpha/api/config"),
        ))
        .await
        .expect("HTTP request after hot-reload succeeds");
    assert_eq!(new_http_resp.status, 200);
    assert_eq!(
        new_http_resp.json(),
        Some(json!({"phase": "new", "rev": 2}))
    );

    let (new_tx, mut new_rx) = mpsc::channel::<SseReceivedEvent>(16);
    let new_sse_client = sse_client.clone();
    let new_sse_url = format!("{base}/mock/alpha/api/events/stream");
    let new_sse_task = tokio::spawn(async move {
        new_sse_client
            .execute_streaming(
                SseClientRequest {
                    url: new_sse_url,
                    method: "GET".to_owned(),
                    timeout_ms: Some(5_000),
                    max_events: Some(10),
                    ..SseClientRequest::default()
                },
                Some(new_tx),
            )
            .await
    });

    let mut old_live = vec![first_old];
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), old_rx.recv())
        .await
        .expect("old SSE stream frame arrives without stall")
    {
        old_live.push(ev);
    }
    let old_finished_at = Instant::now();
    let old_res = old_sse_task
        .await
        .expect("old SSE task joins cleanly without panic")
        .expect("old SSE stream finishes without error");

    assert_eq!(old_res.status, 200);
    assert!(!old_res.timed_out);
    assert!(!old_res.truncated_by_max_events);
    assert_eq!(old_live, old_res.events);
    assert_eq!(old_res.events.len(), 3);
    assert_eq!(old_res.events[0].id.as_deref(), Some("old-1"));
    assert_eq!(old_res.events[0].data, "old-1:old");
    assert_eq!(old_res.events[1].id.as_deref(), Some("old-2"));
    assert_eq!(old_res.events[1].data, "old-2:old");
    assert_eq!(old_res.events[2].id.as_deref(), Some("old-3"));
    assert_eq!(old_res.events[2].data, "old-3:old");
    assert!(
        old_finished_at.duration_since(first_arrived_at) >= Duration::from_millis(180),
        "old SSE stream must have remained open across delayed frames during hot-reload"
    );

    let mut new_live = Vec::new();
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(3), new_rx.recv())
        .await
        .expect("new SSE stream frame arrives without stall")
    {
        new_live.push(ev);
    }
    let new_res = new_sse_task
        .await
        .expect("new SSE task joins cleanly without panic")
        .expect("new SSE stream finishes without error");

    assert_eq!(new_res.status, 200);
    assert!(!new_res.timed_out);
    assert!(!new_res.truncated_by_max_events);
    assert_eq!(new_live, new_res.events);
    assert_eq!(new_res.events.len(), 3);
    assert_eq!(new_res.events[0].id.as_deref(), Some("new-1"));
    assert_eq!(new_res.events[0].data, "new-1:new");
    assert_eq!(new_res.events[1].id.as_deref(), Some("new-2"));
    assert_eq!(new_res.events[1].data, "new-2:new");
    assert_eq!(new_res.events[2].id.as_deref(), Some("new-3"));
    assert_eq!(new_res.events[2].data, "new-3:new");

    tokio::time::timeout(Duration::from_secs(2), gateway.shutdown())
        .await
        .expect("SSE hot-reload gateway shuts down cleanly");
}

#[tokio::test]
async fn grpc_hot_reload_completes_active_stream_and_routes_new_requests_to_updated_snapshot() {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use simmock_runner::ProjectRuntimeSnapshot;
    use tokio::net::TcpStream;

    let (gateway, policy) = start_hot_reload_gateway().await;
    let port = gateway.port();
    let base = format!("http://127.0.0.1:{port}");

    let mut proto_sources = BTreeMap::new();
    proto_sources.insert("commerce.proto".to_owned(), COMMERCE_PROTO.to_owned());
    let registry = DynamicProtoRegistry::from_proto_sources(&["commerce.proto"], &proto_sources)
        .expect("compile commerce.proto for gRPC hot-reload test");
    let stream_method = registry
        .resolve_method("demo.Commerce", Some("StreamQuotes"))
        .expect("resolve StreamQuotes");
    let bidi_method = registry
        .resolve_method("demo.Commerce", Some("ChatQuotes"))
        .expect("resolve ChatQuotes");

    let build_snapshot = |phase: &str, prefix: &str| {
        let server_stream_stub = empty_stub(
            &format!("stream_{prefix}"),
            200,
            &format!(
                r#"[{{"sku":"${{request.body.sku}}","note":"{prefix}-1:${{env.PHASE}}"}},{{"sku":"${{request.body.sku}}","note":"{prefix}-2:${{env.PHASE}}"}},{{"sku":"${{request.body.sku}}","note":"{prefix}-3:${{env.PHASE}}"}}]"#
            ),
        );
        let mut server_stream_api = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Commerce/StreamQuotes",
            MatchType::Exact,
            vec![server_stream_stub],
        );
        server_stream_api.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "commerce.proto".to_owned(),
            service: "demo.Commerce".to_owned(),
            method_name: "StreamQuotes".to_owned(),
            call_type: GrpcCallType::ServerStreaming,
            use_reflection: false,
        });

        let bidi_stub = empty_stub(
            &format!("bidi_{prefix}"),
            200,
            &format!(
                r#"{{"sku":"${{request.body.sku}}","note":"{prefix}-bidi-${{request.frame_index}}:${{env.PHASE}}"}}"#
            ),
        );
        let mut bidi_api = base_api(
            ProtocolKind::Grpc,
            "POST",
            "/demo.Commerce/ChatQuotes",
            MatchType::Exact,
            vec![bidi_stub],
        );
        bidi_api.grpc = Some(GrpcMethodSpec {
            proto_asset_key: "commerce.proto".to_owned(),
            service: "demo.Commerce".to_owned(),
            method_name: "ChatQuotes".to_owned(),
            call_type: GrpcCallType::BidiStreaming,
            use_reflection: false,
        });

        let project = base_project(
            "alpha",
            vec![local_env("local", true, vec![("PHASE", phase)])],
            vec![server_stream_api, bidi_api],
            None,
        );
        ProjectRuntimeSnapshot::new(project).with_proto_sources(proto_sources.clone())
    };

    gateway
        .upsert_project("alpha".to_owned(), "/api".to_owned(), build_snapshot("old", "old"))
        .await
        .expect("mount initial gRPC project");

    let grpc_client = GrpcClient::new(Arc::clone(&policy), OutboundCaller::RunnerStep)
        .with_local_mock_port(port);

    // 1. Open a multiplexed HTTP/2 connection and establish active ServerStreaming + BidiStreaming calls.
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect h2c gateway");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tcp))
            .await
            .expect("h2c handshake");
    let h2_driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let build_stream_req = |sku: &str| {
        let proto = registry
            .encode_json_to_protobuf(&stream_method.input(), &json!({"sku": sku, "quantity": 1}))
            .expect("encode QuoteRequest");
        http::Request::builder()
            .method("POST")
            .uri(format!("{base}/demo.Commerce/StreamQuotes"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("x-simmock-project", "alpha")
            .body(Full::new(Bytes::from(simmock_runner::encode_grpc_frame(
                &proto,
            ))))
            .expect("build h2 StreamQuotes request")
    };
    let build_bidi_req = |skus: &[&str]| {
        let mut encoded = Vec::new();
        for (idx, sku) in skus.iter().enumerate() {
            let proto = registry
                .encode_json_to_protobuf(
                    &bidi_method.input(),
                    &json!({"sku": sku, "quantity": (idx + 1) as i64}),
                )
                .expect("encode bidi QuoteRequest");
            encoded.extend_from_slice(&simmock_runner::encode_grpc_frame(&proto));
        }
        http::Request::builder()
            .method("POST")
            .uri(format!("{base}/demo.Commerce/ChatQuotes"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("x-simmock-project", "alpha")
            .body(Full::new(Bytes::from(encoded)))
            .expect("build h2 ChatQuotes request")
    };

    let old_stream_resp = h2_sender
        .send_request(build_stream_req("SKU-LIVE"))
        .await
        .expect("send initial StreamQuotes");
    assert_eq!(old_stream_resp.status(), 200);
    assert_eq!(
        old_stream_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    let mut old_stream_body = old_stream_resp.into_body();
    let mut old_stream_buf = Vec::new();
    let mut old_stream_frames = Vec::new();
    let mut old_stream_trailers: Option<http::HeaderMap> = None;
    read_until_first_grpc_frame(
        &mut old_stream_body,
        &mut old_stream_buf,
        &mut old_stream_frames,
        &mut old_stream_trailers,
    )
    .await;
    assert!(
        !old_stream_frames.is_empty(),
        "expected at least one decoded StreamQuotes frame before hot-reload"
    );
    assert!(
        old_stream_trailers.is_none(),
        "StreamQuotes must still be open (trailers not yet received) when hot-reload triggers"
    );
    assert_eq!(
        registry
            .decode_protobuf_to_json(&stream_method.output(), &old_stream_frames[0])
            .expect("decode first StreamQuotes reply"),
        json!({"sku": "SKU-LIVE", "note": "old-1:old"})
    );

    let old_bidi_resp = h2_sender
        .send_request(build_bidi_req(&["BIDI-1", "BIDI-2"]))
        .await
        .expect("send initial ChatQuotes");
    assert_eq!(old_bidi_resp.status(), 200);
    let mut old_bidi_body = old_bidi_resp.into_body();
    let mut old_bidi_buf = Vec::new();
    let mut old_bidi_frames = Vec::new();
    let mut old_bidi_trailers: Option<http::HeaderMap> = None;
    read_until_first_grpc_frame(
        &mut old_bidi_body,
        &mut old_bidi_buf,
        &mut old_bidi_frames,
        &mut old_bidi_trailers,
    )
    .await;
    assert!(
        !old_bidi_frames.is_empty(),
        "expected at least one decoded ChatQuotes frame before hot-reload"
    );
    assert!(
        old_bidi_trailers.is_none(),
        "ChatQuotes must still be open (trailers not yet received) when hot-reload triggers"
    );
    assert_eq!(
        registry
            .decode_protobuf_to_json(&bidi_method.output(), &old_bidi_frames[0])
            .expect("decode first ChatQuotes reply"),
        json!({"sku": "BIDI-1", "note": "old-bidi-0:old"})
    );

    // 2. Atomically hot-reload alpha while BOTH StreamQuotes and ChatQuotes streams are open.
    gateway
        .upsert_project("alpha".to_owned(), "/api".to_owned(), build_snapshot("new", "new"))
        .await
        .expect("hot-reload gRPC project during active streams");

    // 3. Immediately issue a NEW StreamQuotes call on the SAME multiplexed HTTP/2 connection
    //    and a NEW ChatQuotes call via GrpcClient — both must hit the updated snapshot immediately.
    let new_stream_resp = h2_sender
        .send_request(build_stream_req("SKU-NEW"))
        .await
        .expect("send new StreamQuotes on same h2c connection");
    assert_eq!(new_stream_resp.status(), 200);
    let mut new_stream_body = new_stream_resp.into_body();
    let mut new_buf = Vec::new();
    let mut new_frames = Vec::new();
    let mut new_trailers: Option<http::HeaderMap> = None;
    drain_grpc_stream(
        &mut new_stream_body,
        &mut new_buf,
        &mut new_frames,
        &mut new_trailers,
    )
    .await;
    assert!(new_buf.is_empty(), "no trailing truncated bytes in new gRPC stream");
    assert_eq!(
        new_trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let new_decoded: Vec<Value> = new_frames
        .iter()
        .map(|f| {
            registry
                .decode_protobuf_to_json(&stream_method.output(), f)
                .expect("decode new gRPC frame")
        })
        .collect();
    assert_eq!(
        new_decoded,
        vec![
            json!({"sku": "SKU-NEW", "note": "new-1:new"}),
            json!({"sku": "SKU-NEW", "note": "new-2:new"}),
            json!({"sku": "SKU-NEW", "note": "new-3:new"}),
        ]
    );

    let new_bidi_resp = grpc_client
        .invoke(
            &registry,
            GrpcClientRequest {
                endpoint: base.clone(),
                service: "demo.Commerce".to_owned(),
                method_name: "ChatQuotes".to_owned(),
                call_type: GrpcCallType::BidiStreaming,
                metadata: BTreeMap::from([("x-simmock-project".to_owned(), "alpha".to_owned())]),
                request_messages: vec![
                    json!({"sku": "NEW-1", "quantity": 1}),
                    json!({"sku": "NEW-2", "quantity": 2}),
                ],
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("new gRPC BidiStreaming succeeds immediately after hot-reload");
    assert_eq!(new_bidi_resp.grpc_status, 0);
    assert_eq!(
        new_bidi_resp.response_messages,
        vec![
            json!({"sku": "NEW-1", "note": "new-bidi-0:new"}),
            json!({"sku": "NEW-2", "note": "new-bidi-1:new"}),
        ]
    );

    // 4. Drain the remaining frames & trailers of both initial open streams.
    drain_grpc_stream(
        &mut old_stream_body,
        &mut old_stream_buf,
        &mut old_stream_frames,
        &mut old_stream_trailers,
    )
    .await;
    assert!(
        old_stream_buf.is_empty(),
        "no trailing truncated bytes in old StreamQuotes stream"
    );
    assert_eq!(
        old_stream_trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let old_stream_decoded: Vec<Value> = old_stream_frames
        .iter()
        .map(|f| {
            registry
                .decode_protobuf_to_json(&stream_method.output(), f)
                .expect("decode old StreamQuotes frame")
        })
        .collect();
    assert_eq!(
        old_stream_decoded,
        vec![
            json!({"sku": "SKU-LIVE", "note": "old-1:old"}),
            json!({"sku": "SKU-LIVE", "note": "old-2:old"}),
            json!({"sku": "SKU-LIVE", "note": "old-3:old"}),
        ]
    );

    drain_grpc_stream(
        &mut old_bidi_body,
        &mut old_bidi_buf,
        &mut old_bidi_frames,
        &mut old_bidi_trailers,
    )
    .await;
    assert!(
        old_bidi_buf.is_empty(),
        "no trailing truncated bytes in old ChatQuotes stream"
    );
    assert_eq!(
        old_bidi_trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let old_bidi_decoded: Vec<Value> = old_bidi_frames
        .iter()
        .map(|f| {
            registry
                .decode_protobuf_to_json(&bidi_method.output(), f)
                .expect("decode old ChatQuotes frame")
        })
        .collect();
    assert_eq!(
        old_bidi_decoded,
        vec![
            json!({"sku": "BIDI-1", "note": "old-bidi-0:old"}),
            json!({"sku": "BIDI-2", "note": "old-bidi-1:old"}),
        ]
    );

    drop(h2_sender);
    let _ = tokio::time::timeout(Duration::from_secs(2), h2_driver).await;
    tokio::time::timeout(Duration::from_secs(2), gateway.shutdown())
        .await
        .expect("gRPC hot-reload gateway shuts down cleanly");
}
