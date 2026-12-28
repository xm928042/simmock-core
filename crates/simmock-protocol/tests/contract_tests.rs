use std::collections::BTreeMap;

use simmock_protocol::{
    bank_datasource_canonical_sha256, bank_set_canonical_sha256, canonical_sha256,
    compute_personal_sync_plan, compute_project_sync_plan, contains_pem_private_key_in_json,
    contains_pem_private_key_in_str, contains_smp_or_smu_token_in_json,
    contains_smp_or_smu_token_in_str, has_non_templated_bearer_literal, is_sensitive_request_key,
    project_canonical_sha256, render_project_schema_json, render_typescript_contracts,
    sanitize_personal_space_for_sync, strip_auth_scheme_prefixes, strip_template_placeholders,
    validate_bank_set_slug, validate_load_report, validate_personal_space_json_secrets,
    validate_personal_space_secrets, validate_project_json_secrets, validate_project_secrets,
    BankHttpConfigSpec, BankOperationSpec, BankOperationType, BankSpec, BankVariableSetSpec,
    BankVariableSpec, CaptureRuleSpec, DataSourceSpec, DataSourceType, EnvVariableSpec,
    EnvironmentScope, EnvironmentSpec, ExtractRuleSpec, LoadReportEnvelope, PersonalSpaceEnvelope,
    ProtocolKind, RequestAuthKind, RequestAuthSpec, SavedRequestSpec, ScenarioStepKind,
    ScenarioStepSpec, SimMockProjectEnvelope, SyncAction, SyncConflictStatus, SyncEntityKind,
    WsFrameType, WsIntervalPushSpec, BANK_SET_RESERVED_SLUGS,
};

const FULL_PROJECT_JSON: &str = r#"{
  "format": "simmock-project",
  "exported_at": "2026-12-04T04:00:00Z",
  "project": {
    "code": "checkout-core",
    "name": "Checkout Core Services",
    "description": "Multi-protocol API, programmable mock, and load workspace",
    "faker_locale": "zh_CN",
    "base_path": "",
    "default_port": 9001,
    "global_headers": {
      "X-Service": "checkout-core"
    },
    "upstream_proxy": {
      "enabled": false,
      "target_env_slug": "staging-local",
      "record_on_miss": false
    }
  },
  "directories": [
    "/orders",
    "/streams",
    "/realtime",
    "/grpc/payment"
  ],
  "environments": [
    {
      "slug": "local-mock",
      "name": "Local Mock",
      "scope": "local",
      "is_default": true,
      "variables": [
        {
          "key": "BASE_URL",
          "default_value": "http://127.0.0.1:9001",
          "is_secret": false,
          "description": "Local multi-protocol mock endpoint"
        },
        {
          "key": "API_SECRET",
          "default_value": null,
          "is_secret": true,
          "description": "Stored in OS keychain"
        }
      ]
    },
    {
      "slug": "staging-server",
      "name": "Staging (Team Server)",
      "scope": "server",
      "is_default": false,
      "variables": [
        {
          "key": "BASE_URL",
          "default_value": "https://staging-api.example.internal",
          "is_secret": false,
          "description": "Shared staging upstream managed on Server"
        },
        {
          "key": "API_SECRET",
          "default_value": null,
          "is_secret": true,
          "description": "Managed in Server encrypted vault"
        }
      ]
    }
  ],
  "apis": [
    {
      "protocol": "http",
      "directory_path": "/orders",
      "method": "POST",
      "path": "/orders",
      "match_type": "exact",
      "priority": 10,
      "name": "Create Order",
      "description": "Create order with Chinese id card checksum faker",
      "sort_order": 1,
      "pre_steps": [],
      "post_steps": [],
      "assertions": [
        {
          "target": "status",
          "operator": "equalTo",
          "expected": 201
        },
        {
          "target": "jsonpath:$.order_no",
          "operator": "exists",
          "expected": true
        }
      ],
      "examples": [
        {
          "name": "created",
          "match_headers": {},
          "match_query": {},
          "match_body": {},
          "match_mode": "all",
          "match_path_params": {},
          "pre_steps": [],
          "status_code": 201,
          "response_headers": {
            "Content-Type": "application/json"
          },
          "response_body": "{\"order_no\":\"${uuid_short()}\",\"buyer\":\"${faker.name()}\",\"id_card\":\"${faker.id_card_cn()}\"}",
          "response_format": "json",
          "response_delay": 15,
          "delay_strategy": "fixed",
          "delay_min": 0,
          "delay_max": 0,
          "asset_delivery": "inline",
          "is_recorded": false,
          "sort_order": 0,
          "is_default": true
        }
      ]
    },
    {
      "protocol": "sse",
      "directory_path": "/streams",
      "method": "GET",
      "path": "/streams/order-events",
      "match_type": "exact",
      "priority": 5,
      "name": "Order Event Stream (SSE)",
      "description": "Mock SSE event frames",
      "sort_order": 2,
      "pre_steps": [],
      "post_steps": [],
      "assertions": [
        {
          "target": "sse.event_count",
          "operator": "equalTo",
          "expected": 2
        }
      ],
      "examples": [
        {
          "name": "stream-ok",
          "match_headers": {},
          "match_query": {},
          "match_body": {},
          "match_mode": "all",
          "match_path_params": {},
          "pre_steps": [],
          "status_code": 200,
          "response_headers": {
            "Content-Type": "text/event-stream"
          },
          "response_body": "",
          "response_format": "text",
          "response_delay": 0,
          "delay_strategy": "fixed",
          "delay_min": 0,
          "delay_max": 0,
          "asset_delivery": "inline",
          "is_recorded": false,
          "sort_order": 0,
          "is_default": true,
          "sse_events": [
            {
              "event": "progress",
              "id": "1",
              "delay_ms": 50,
              "data": "{\"step\":\"paid\"}"
            },
            {
              "event": "done",
              "id": "2",
              "delay_ms": 100,
              "data": "{\"step\":\"completed\",\"trace\":\"${uuid_short()}\"}"
            }
          ]
        }
      ]
    },
    {
      "protocol": "websocket",
      "directory_path": "/realtime",
      "method": "GET",
      "path": "/ws/ticker",
      "match_type": "exact",
      "priority": 5,
      "name": "Realtime Order Ticker (WS)",
      "description": "Bidirectional WebSocket debug and mock rules",
      "sort_order": 3,
      "pre_steps": [],
      "post_steps": [],
      "assertions": [],
      "examples": [
        {
          "name": "ws-default",
          "match_headers": {},
          "match_query": {},
          "match_body": {},
          "match_mode": "all",
          "match_path_params": {},
          "pre_steps": [],
          "status_code": 101,
          "response_headers": {},
          "response_body": "",
          "response_format": "json",
          "response_delay": 0,
          "delay_strategy": "fixed",
          "delay_min": 0,
          "delay_max": 0,
          "asset_delivery": "inline",
          "is_recorded": false,
          "sort_order": 0,
          "is_default": true,
          "ws_rules": {
            "on_connect": [
              {
                "frame_type": "text",
                "payload": "{\"type\":\"connected\",\"ts\":${now_ms()}}"
              }
            ],
            "on_message": [
              {
                "match_operator": "contains",
                "match_value": "ping",
                "reply_delay_ms": 5,
                "replies": [
                  {
                    "frame_type": "text",
                    "payload": "{\"type\":\"pong\"}"
                  }
                ]
              }
            ],
            "interval_push": {
              "enabled": false,
              "interval_ms": 1000,
              "payload": "{\"type\":\"heartbeat\"}"
            }
          }
        }
      ]
    },
    {
      "protocol": "grpc",
      "directory_path": "/grpc/payment",
      "method": "POST",
      "path": "/payment.PaymentService/Authorize",
      "match_type": "exact",
      "priority": 5,
      "name": "Authorize Payment (gRPC)",
      "description": "Unary gRPC debug, load, and dynamic mock",
      "sort_order": 4,
      "pre_steps": [],
      "post_steps": [],
      "grpc": {
        "proto_asset_key": "proto-payment",
        "service": "payment.PaymentService",
        "method_name": "Authorize",
        "call_type": "unary",
        "use_reflection": true
      },
      "assertions": [
        {
          "target": "grpc_status",
          "operator": "equalTo",
          "expected": "OK"
        }
      ],
      "examples": [
        {
          "name": "authorized",
          "match_headers": {},
          "match_query": {},
          "match_body": {},
          "match_mode": "all",
          "match_path_params": {},
          "pre_steps": [],
          "status_code": 200,
          "response_headers": {},
          "response_body": "{\"authorized\":true,\"tx_id\":\"${uuid()}\"}",
          "response_format": "json",
          "response_delay": 0,
          "delay_strategy": "fixed",
          "delay_min": 0,
          "delay_max": 0,
          "asset_delivery": "inline",
          "is_recorded": false,
          "sort_order": 0,
          "is_default": true
        }
      ]
    }
  ],
  "bank": {
    "datasources": [
      {
        "key": "ds-orders-mysql",
        "name": "Orders Read Replica",
        "scope": "local",
        "managed_by_server": false,
        "db_type": "mysql",
        "host": "127.0.0.1",
        "port": 3306,
        "database_name": "orders_db",
        "username": "ro_user",
        "secret_ref": "keychain://simmock/checkout-core/ds-orders-mysql",
        "is_enabled": true
      },
      {
        "key": "ds-corp-preset-redis",
        "name": "Shared QA Redis (Preset)",
        "scope": "server",
        "managed_by_server": true,
        "db_type": "redis",
        "host": "<server-managed>",
        "port": null,
        "database_name": "0",
        "username": "",
        "secret_ref": "server-preset://corp-qa-redis",
        "is_enabled": true
      }
    ],
    "sets": [
      {
        "slug": "global",
        "name": "Global",
        "description": "Built-in global variable set",
        "is_builtin": true,
        "variables": [
          {
            "key": "global-currency",
            "name": "currency",
            "value": "CNY",
            "is_secret": false,
            "source": "manual"
          }
        ],
        "operations": [
          {
            "key": "op-seed-redis-fixture",
            "name": "Check Redis Order Lock",
            "op_type": "redis_cmd",
            "datasource_key": "ds-corp-preset-redis",
            "redis_command": "GET",
            "redis_args": [
              "order:lock:${vars.scenario.order_no}"
            ],
            "timeout_ms": 1000,
            "is_write": false,
            "capture_rules": []
          },
          {
            "key": "op-verify-order-row",
            "name": "Verify Order In MySQL",
            "op_type": "db_query",
            "datasource_key": "ds-orders-mysql",
            "sql_text": "SELECT status, amount FROM t_orders WHERE order_no = ${vars.scenario.order_no} LIMIT 1",
            "timeout_ms": 3000,
            "max_rows": 10,
            "is_write": false,
            "capture_rules": [
              {
                "var": "db_status",
                "path": "$[0].status"
              }
            ]
          }
        ]
      }
    ]
  },
  "scenarios": [
    {
      "id": "scn-checkout-e2e",
      "name": "Checkout End-to-End Flow",
      "description": "3-phase scenario shared by functional CI and high-QPS load testing",
      "variables": {
        "currency": "CNY"
      },
      "setup_steps": [
        {
          "id": "setup-check-redis",
          "kind": "bank_op",
          "operation_key": "op-seed-redis-fixture",
          "assertions": []
        }
      ],
      "main_steps": [
        {
          "id": "step-create-order",
          "kind": "api_call",
          "api_key": "POST:/orders",
          "override_body": "{\"sku\":\"${csv.sku}\",\"qty\":1,\"currency\":\"${vars.scenario.currency}\"}",
          "extract": [
            {
              "var": "order_no",
              "source": "jsonpath",
              "expr": "$.order_no"
            }
          ],
          "assertions": [
            {
              "target": "status",
              "operator": "equalTo",
              "expected": 201
            }
          ]
        }
      ],
      "teardown_steps": [
        {
          "id": "teardown-verify-db",
          "kind": "bank_op",
          "operation_key": "op-verify-order-row",
          "assertions": [
            {
              "target": "vars.db_status",
              "operator": "equalTo",
              "expected": "CREATED"
            }
          ]
        }
      ]
    }
  ],
  "load_plans": [
    {
      "id": "plan-checkout-10k",
      "name": "Checkout Peak 10K RPS",
      "scenario_id": "scn-checkout-e2e",
      "target_env_slug": "staging-server",
      "profile": {
        "mode": "ramping",
        "max_vus": 1000,
        "stages": [
          {
            "duration_sec": 30,
            "target_rps": 2000
          },
          {
            "duration_sec": 120,
            "target_rps": 10000
          },
          {
            "duration_sec": 30,
            "target_rps": 0
          }
        ]
      },
      "datasets": [
        {
          "name": "csv",
          "asset_key": "dataset-skus-csv",
          "sharing_mode": "sequential",
          "has_header": true
        }
      ],
      "sla_rules": [
        {
          "metric": "p99_ms",
          "operator": "lte",
          "threshold": 150.0,
          "abort_on_breach": false
        },
        {
          "metric": "error_rate",
          "operator": "lte",
          "threshold": 0.005,
          "abort_on_breach": true
        }
      ],
      "push_report_to_server": true
    }
  ],
  "assets_manifest": [
    {
      "asset_key": "proto-payment",
      "kind": "proto",
      "relative_path": "protos/payment.proto",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size_bytes": 1024,
      "mime_type": "text/plain"
    },
    {
      "asset_key": "dataset-skus-csv",
      "kind": "dataset_csv",
      "relative_path": "datasets/skus.csv",
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      "size_bytes": 4096,
      "mime_type": "text/csv"
    }
  ]
}"#;

const LOAD_REPORT_JSON: &str = r#"{
  "format": "simmock-load-report",
  "report_id": "rep-20261204-001",
  "project_code": "checkout-core",
  "plan_id": "plan-checkout-10k",
  "scenario_id": "scn-checkout-e2e",
  "source": "desktop",
  "started_at": "2026-12-04T04:00:00Z",
  "ended_at": "2026-12-04T04:03:00Z",
  "summary": {
    "total_requests": 1440000,
    "success_requests": 1439280,
    "failed_requests": 720,
    "avg_rps": 8000.0,
    "peak_rps": 10042.5,
    "latency_ms": {
      "min": 0.4,
      "avg": 18.2,
      "p50": 14.0,
      "p90": 42.1,
      "p95": 65.8,
      "p99": 124.3,
      "p999": 288.0,
      "max": 612.4
    },
    "error_breakdown": {
      "http_5xx": 510,
      "timeout": 210
    }
  },
  "sla_passed": true,
  "sla_results": [],
  "timeseries_1s": [],
  "hdr_histogram_b64": "<DeflateCompressedHdrHistogram>"
}"#;

#[test]
fn roundtrip_full_multiproto_project() {
    let project: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize full project");
    validate_project_secrets(&project).expect("valid secret-free project");

    assert_eq!(project.environments[0].scope, EnvironmentScope::Local);
    assert_eq!(project.environments[1].scope, EnvironmentScope::Server);
    assert!(project.bank.datasources[1].managed_by_server);
    assert_eq!(project.apis.len(), 4);
    assert_eq!(project.scenarios[0].setup_steps.len(), 1);
    assert_eq!(project.scenarios[0].main_steps.len(), 1);
    assert_eq!(project.scenarios[0].teardown_steps.len(), 1);
    assert_eq!(project.load_plans.len(), 1);
    assert_eq!(project.assets_manifest.len(), 2);

    let reserialized = serde_json::to_string(&project).expect("serialize project");
    let roundtripped: SimMockProjectEnvelope =
        serde_json::from_str(&reserialized).expect("re-deserialize project");
    assert_eq!(project, roundtripped);

    let expected_value: serde_json::Value =
        serde_json::from_str(FULL_PROJECT_JSON).expect("parse original json");
    let actual_value: serde_json::Value =
        serde_json::to_value(&project).expect("convert project to json value");
    assert_eq!(actual_value, expected_value);
}

#[test]
fn roundtrip_load_report_envelope() {
    let report: LoadReportEnvelope =
        serde_json::from_str(LOAD_REPORT_JSON).expect("deserialize load report");
    validate_load_report(&report).expect("valid load report format");

    let expected_value: serde_json::Value =
        serde_json::from_str(LOAD_REPORT_JSON).expect("parse original load report");
    let actual_value: serde_json::Value =
        serde_json::to_value(&report).expect("convert load report to json value");
    assert_eq!(actual_value, expected_value);
}

#[test]
fn reject_missing_or_invalid_environment_scope() {
    let missing_scope = r#"{
      "slug": "local-mock",
      "name": "Local Mock",
      "is_default": true,
      "variables": []
    }"#;
    assert!(serde_json::from_str::<EnvironmentSpec>(missing_scope).is_err());

    let invalid_scope = r#"{
      "slug": "prod-env",
      "name": "Prod",
      "scope": "prod",
      "is_default": false,
      "variables": []
    }"#;
    assert!(serde_json::from_str::<EnvironmentSpec>(invalid_scope).is_err());
}

#[test]
fn reject_secret_with_plaintext_default_including_empty_string() {
    let mut project: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");

    project.environments[0].variables.push(EnvVariableSpec {
        key: "EMPTY_SECRET".to_string(),
        default_value: Some(String::new()),
        is_secret: true,
        description: "Empty string must still be rejected".to_string(),
    });
    let err_empty = validate_project_secrets(&project).expect_err("empty secret default must fail");
    assert_eq!(err_empty.code, "protocol.secret_plaintext_forbidden");

    project.environments[0].variables.pop();
    project.environments[0].variables.push(EnvVariableSpec {
        key: "LEAKED_SECRET".to_string(),
        default_value: Some("topsecret".to_string()),
        is_secret: true,
        description: "Plaintext secret must be rejected".to_string(),
    });
    let err_non_empty =
        validate_project_secrets(&project).expect_err("plaintext secret default must fail");
    assert_eq!(err_non_empty.code, "protocol.secret_plaintext_forbidden");
}

#[test]
fn reject_invalid_project_format() {
    let mut project: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");
    project.format = "wrong-format".to_string();
    let err = validate_project_secrets(&project).expect_err("invalid format must fail");
    assert_eq!(err.code, "protocol.invalid_format");
}

#[test]
fn reject_bank_secret_with_plaintext_value_and_invalid_datasource_scope() {
    let mut project: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");
    project.bank.sets[0].variables.push(BankVariableSpec {
        key: "bank-secret".to_string(),
        name: "api_key".to_string(),
        value: Some(String::new()),
        is_secret: true,
        source: "manual".to_string(),
        description: None,
    });
    let err = validate_project_secrets(&project).expect_err("bank secret with value must fail");
    assert_eq!(err.code, "protocol.secret_plaintext_forbidden");

    let missing_ds_scope = r#"{
      "key": "ds-1",
      "name": "Local DB",
      "db_type": "sqlite",
      "port": null
    }"#;
    assert!(serde_json::from_str::<DataSourceSpec>(missing_ds_scope).is_err());
}

#[test]
fn reject_invalid_load_report_format_and_generate_schemas() {
    let mut report: LoadReportEnvelope =
        serde_json::from_str(LOAD_REPORT_JSON).expect("deserialize load report");
    report.format = "simmock-load-report-invalid".to_string();
    let err = validate_load_report(&report).expect_err("invalid load report format must fail");
    assert_eq!(err.code, "protocol.invalid_format");

    let project_schema = schemars::schema_for!(SimMockProjectEnvelope);
    let report_schema = schemars::schema_for!(LoadReportEnvelope);
    let project_schema_json = serde_json::to_value(&project_schema).expect("serialize project schema");
    let report_schema_json = serde_json::to_value(&report_schema).expect("serialize report schema");
    assert_eq!(project_schema_json["title"], "SimMockProjectEnvelope");
    assert_eq!(report_schema_json["title"], "LoadReportEnvelope");
}

#[test]
fn roundtrip_set_var_scenario_step() {
    let raw_step = r#"{
      "id": "step-set-trace",
      "kind": "set_var",
      "var_name": "trace_id",
      "value": "${uuid_short()}",
      "assertions": []
    }"#;

    let step: ScenarioStepSpec = serde_json::from_str(raw_step).expect("deserialize set_var step");
    assert_eq!(step.kind, ScenarioStepKind::SetVar);
    assert_eq!(step.var_name.as_deref(), Some("trace_id"));
    assert_eq!(
        step.value,
        Some(serde_json::Value::String("${uuid_short()}".to_string()))
    );

    let expected_value: serde_json::Value =
        serde_json::from_str(raw_step).expect("parse expected step json");
    let actual_value: serde_json::Value =
        serde_json::to_value(&step).expect("serialize step to json value");
    assert_eq!(actual_value, expected_value);
}

#[test]
fn canonical_hash_ignores_key_order_whitespace_and_exported_at() {
    let project_a: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize project A");

    let scrambled_json = r#"{"assets_manifest":[{"mime_type":"text/plain","size_bytes":1024,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","relative_path":"protos/payment.proto","kind":"proto","asset_key":"proto-payment"},{"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","asset_key":"dataset-skus-csv","kind":"dataset_csv","mime_type":"text/csv","relative_path":"datasets/skus.csv","size_bytes":4096}],"exported_at":"2099-01-01T00:00:00Z","format":"simmock-project","project":{"default_port":9001,"faker_locale":"zh_CN","name":"Checkout Core Services","code":"checkout-core","description":"Multi-protocol API, programmable mock, and load workspace","base_path":"","global_headers":{"X-Service":"checkout-core"},"upstream_proxy":{"record_on_miss":false,"target_env_slug":"staging-local","enabled":false}},"environments":[]}"#;

    let mut project_b: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize project B");
    project_b.exported_at = "2099-01-01T12:34:56Z".to_string();

    let hash_a = project_canonical_sha256(&project_a).expect("canonical hash A");
    let hash_b = project_canonical_sha256(&project_b).expect("canonical hash B");

    assert_eq!(hash_a.len(), 64);
    assert!(hash_a.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert_eq!(hash_a, hash_b);

    let obj_one: serde_json::Value =
        serde_json::from_str(r#"{"b": 1, "nested": {"z": true, "a": [3, 2, 1]}, "a": "x"}"#)
            .expect("parse obj one");
    let obj_two: serde_json::Value = serde_json::from_str(
        "{\n  \"a\": \"x\",\n  \"nested\": {\n    \"a\": [3, 2, 1],\n    \"z\": true\n  },\n  \"b\": 1\n}",
    )
    .expect("parse obj two");
    assert_eq!(
        canonical_sha256(&obj_one).expect("hash obj one"),
        canonical_sha256(&obj_two).expect("hash obj two")
    );

    let scrambled_project: SimMockProjectEnvelope =
        serde_json::from_str(scrambled_json).expect("deserialize scrambled project");
    let mut trimmed_project_a = project_a;
    trimmed_project_a.directories.clear();
    trimmed_project_a.environments.clear();
    trimmed_project_a.apis.clear();
    trimmed_project_a.bank = Default::default();
    trimmed_project_a.scenarios.clear();
    trimmed_project_a.load_plans.clear();
    assert_eq!(
        project_canonical_sha256(&trimmed_project_a).expect("hash trimmed A"),
        project_canonical_sha256(&scrambled_project).expect("hash scrambled")
    );
}

#[test]
fn generated_schema_and_ts_contracts_have_no_drift() {
    let expected_schema = render_project_schema_json();
    let committed_schema = include_str!("../../../schemas/simmock-project.schema.json");
    assert_eq!(
        committed_schema, expected_schema,
        "Schema drift detected. Run: cargo run -p simmock-protocol --bin gen-contracts"
    );

    let expected_ts = render_typescript_contracts();
    let committed_ts = include_str!("../../../schemas/generated/contracts.ts");
    assert_eq!(
        committed_ts, expected_ts,
        "TypeScript contract drift detected. Run: cargo run -p simmock-protocol --bin gen-contracts"
    );
}

#[test]
fn reject_datasource_plaintext_credential_keys_and_unsafe_secret_ref() {
    let mut project: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");
    project.bank.datasources.push(DataSourceSpec {
        key: "ds-env-vault".to_string(),
        name: "Env & Vault Ref".to_string(),
        scope: EnvironmentScope::Local,
        managed_by_server: false,
        db_type: DataSourceType::Postgres,
        host: "127.0.0.1".to_string(),
        port: Some(5432),
        database_name: "orders".to_string(),
        username: "app".to_string(),
        secret_ref: Some("env://SIMMOCK_PG_PASS".to_string()),
        is_enabled: true,
    });
    project.bank.datasources.push(DataSourceSpec {
        key: "ds-vault-ref".to_string(),
        name: "Vault Ref".to_string(),
        scope: EnvironmentScope::Server,
        managed_by_server: false,
        db_type: DataSourceType::Mysql,
        host: "db.internal".to_string(),
        port: Some(3306),
        database_name: "orders".to_string(),
        username: "app".to_string(),
        secret_ref: Some("vault://secret/data/simmock/mysql".to_string()),
        is_enabled: true,
    });
    validate_project_secrets(&project)
        .expect("recognized schemes keychain://, server-preset://, env://, vault:// must pass");

    let mut raw_value: serde_json::Value =
        serde_json::from_str(FULL_PROJECT_JSON).expect("parse baseline json");
    validate_project_json_secrets(&raw_value).expect("baseline json has no forbidden ds fields");

    raw_value["bank"]["datasources"][0]
        .as_object_mut()
        .expect("datasource object")
        .insert(
            "password".to_string(),
            serde_json::Value::String("s3cr3t".to_string()),
        );
    let json_err = validate_project_json_secrets(&raw_value)
        .expect_err("datasources[].password must be rejected");
    assert_eq!(json_err.code, "protocol.secret_plaintext_forbidden");
    assert!(json_err.en.contains("ds-orders-mysql"));
    assert!(json_err.en.contains("password"));

    let mut case_variant_json: serde_json::Value =
        serde_json::from_str(FULL_PROJECT_JSON).expect("parse baseline json");
    case_variant_json["bank"]["datasources"][0]
        .as_object_mut()
        .expect("datasource object")
        .insert(
            "CONNECTION_STRING".to_string(),
            serde_json::Value::String(String::new()),
        );
    let dsn_err = validate_project_json_secrets(&case_variant_json)
        .expect_err("case-insensitive forbidden key must be rejected");
    assert_eq!(dsn_err.code, "protocol.secret_plaintext_forbidden");

    let bad_refs = [
        "   ",
        "mysql://root:s3cr3t@127.0.0.1:3306/orders",
        "keychain://user:pass@simmock/ds",
        "my-raw-pass",
        "keychain://   ",
    ];
    for bad_ref in bad_refs {
        let mut bad_project = project.clone();
        bad_project.bank.datasources[0].secret_ref = Some(bad_ref.to_string());
        let err = validate_project_secrets(&bad_project)
            .expect_err(&format!("secret_ref `{bad_ref}` should be rejected"));
        assert_eq!(
            err.code, "protocol.secret_plaintext_forbidden",
            "wrong error code for `{bad_ref}`"
        );
    }
}

#[test]
fn nullable_option_fields_default_to_none_and_serialize_as_null() {
    let omitted_fields_json = r#"{
      "format": "simmock-project",
      "exported_at": "2026-12-04T06:00:00Z",
      "project": {
        "code": "omitted-nulls",
        "name": "Omitted Nullables",
        "faker_locale": "zh_CN",
        "default_port": 9001
      },
      "environments": [
        {
          "slug": "local-dev",
          "name": "Local Dev",
          "scope": "local",
          "is_default": true,
          "variables": [
            {
              "key": "API_SECRET",
              "is_secret": true
            }
          ]
        }
      ],
      "bank": {
        "datasources": [
          {
            "key": "ds-sqlite",
            "name": "Local SQLite",
            "scope": "local",
            "db_type": "sqlite",
            "database_name": "./local.db"
          }
        ],
        "sets": [
          {
            "slug": "global",
            "name": "Global",
            "is_builtin": true,
            "variables": [
              {
                "key": "bank-secret",
                "name": "token",
                "is_secret": true
              }
            ]
          }
        ]
      }
    }"#;

    let project: SimMockProjectEnvelope =
        serde_json::from_str(omitted_fields_json).expect("omitted nullable fields must deserialize");
    assert_eq!(project.environments[0].variables[0].default_value, None);
    assert_eq!(project.bank.datasources[0].port, None);
    assert_eq!(project.bank.sets[0].variables[0].value, None);
    validate_project_secrets(&project).expect("secret-free project with None defaults must pass");

    let serialized = serde_json::to_value(&project).expect("serialize project to JSON value");
    let env_var = serialized["environments"][0]["variables"][0]
        .as_object()
        .expect("env var object");
    assert_eq!(
        env_var.get("default_value"),
        Some(&serde_json::Value::Null)
    );

    let ds = serialized["bank"]["datasources"][0]
        .as_object()
        .expect("datasource object");
    assert_eq!(ds.get("port"), Some(&serde_json::Value::Null));

    let bank_var = serialized["bank"]["sets"][0]["variables"][0]
        .as_object()
        .expect("bank var object");
    assert_eq!(bank_var.get("value"), Some(&serde_json::Value::Null));
}

#[test]
fn roundtrip_load_report_with_populated_sla_and_timeseries() {
    let populated_report_json = r#"{
      "format": "simmock-load-report",
      "report_id": "rep-20261204-populated",
      "project_code": "checkout-core",
      "plan_id": "plan-checkout-10k",
      "scenario_id": "scn-checkout-e2e",
      "source": "cli",
      "started_at": "2026-12-04T04:00:00Z",
      "ended_at": "2026-12-04T04:00:02Z",
      "summary": {
        "total_requests": 12000,
        "success_requests": 11988,
        "failed_requests": 12,
        "avg_rps": 6000.0,
        "peak_rps": 6400.0,
        "latency_ms": {
          "min": 0.5,
          "avg": 12.4,
          "p50": 10.0,
          "p90": 28.0,
          "p95": 44.5,
          "p99": 98.2,
          "p999": 180.0,
          "max": 320.5
        },
        "error_breakdown": {
          "timeout": 12
        }
      },
      "sla_passed": true,
      "sla_results": [
        {
          "metric": "p99_ms",
          "operator": "lte",
          "threshold": 150.0,
          "actual": 98.2,
          "passed": true
        },
        {
          "metric": "error_rate",
          "operator": "lt",
          "threshold": 0.01,
          "actual": 0.001,
          "passed": true
        }
      ],
      "timeseries_1s": [
        {
          "second": 1,
          "rps": 5600.0,
          "active_vus": 250,
          "errors": 4,
          "p99_ms": 84.1
        },
        {
          "second": 2,
          "rps": 6400.0,
          "active_vus": 300,
          "errors": 8,
          "p99_ms": 98.2
        }
      ],
      "hdr_histogram_b64": "<DeflateCompressedHdrHistogram>"
    }"#;

    let report: LoadReportEnvelope =
        serde_json::from_str(populated_report_json).expect("deserialize populated load report");
    validate_load_report(&report).expect("valid load report format");
    assert_eq!(report.sla_results.len(), 2);
    assert_eq!(report.timeseries_1s.len(), 2);
    assert_eq!(report.sla_results[0].metric, "p99_ms");
    assert_eq!(report.timeseries_1s[1].active_vus, 300);

    let reserialized = serde_json::to_string(&report).expect("serialize populated load report");
    let roundtripped: LoadReportEnvelope =
        serde_json::from_str(&reserialized).expect("re-deserialize populated load report");
    assert_eq!(report, roundtripped);

    let expected_value: serde_json::Value =
        serde_json::from_str(populated_report_json).expect("parse original populated report");
    let actual_value: serde_json::Value =
        serde_json::to_value(&report).expect("convert populated report to json value");
    assert_eq!(actual_value, expected_value);
}

#[test]
fn ws_interval_push_frame_type_defaults_to_text_and_supports_binary() {
    let legacy_json = r#"{"enabled":true,"interval_ms":500,"payload":"tick"}"#;
    let legacy: WsIntervalPushSpec =
        serde_json::from_str(legacy_json).expect("deserialize legacy interval_push");
    assert_eq!(legacy.frame_type, WsFrameType::Text);
    assert_eq!(legacy.payload, "tick");

    let binary_json = r#"{"enabled":true,"interval_ms":500,"frame_type":"binary","payload":"base64:AQID"}"#;
    let binary: WsIntervalPushSpec =
        serde_json::from_str(binary_json).expect("deserialize binary interval_push");
    assert_eq!(binary.frame_type, WsFrameType::Binary);
    let roundtrip = serde_json::to_string(&binary).expect("serialize binary interval_push");
    let decoded: WsIntervalPushSpec =
        serde_json::from_str(&roundtrip).expect("roundtrip binary interval_push");
    assert_eq!(decoded, binary);
}

#[test]
fn validate_bank_set_slug_accepts_valid_and_rejects_reserved_or_malformed() {
    assert_eq!(
        BANK_SET_RESERVED_SLUGS,
        &["env", "scenario", "interface", "api", "mock", "auth", "request", "req"]
    );

    for valid in ["global", "test", "uat_auth", "_private", "set_2"] {
        validate_bank_set_slug(valid)
            .unwrap_or_else(|err| panic!("expected slug `{valid}` to pass: {err}"));
    }

    for invalid in [
        "",
        "my-set",
        "1abc",
        "Global",
        "has space",
        "env",
        "scenario",
        "interface",
        "api",
        "mock",
        "auth",
        "request",
        "req",
    ] {
        let err = validate_bank_set_slug(invalid)
            .expect_err(&format!("expected slug `{invalid}` to be rejected"));
        assert!(!err.zh.is_empty() && !err.en.is_empty());
    }
}

#[test]
fn bank_http_call_capture_extract_and_set_var_target_set_roundtrip() {
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), "Bearer ${env.API_TOKEN}".to_string());
    let op = BankOperationSpec {
        key: "op-login".to_string(),
        name: "Login".to_string(),
        op_type: BankOperationType::HttpCall,
        datasource_key: String::new(),
        sql_text: None,
        redis_command: None,
        redis_args: None,
        http_config: Some(BankHttpConfigSpec {
            method: "POST".to_string(),
            url: "https://auth.example.com/token".to_string(),
            query: BTreeMap::new(),
            headers,
            body_format: None,
            body: Some(r#"{"grant":"client_credentials"}"#.to_string()),
            form_data: Vec::new(),
            urlencoded: BTreeMap::new(),
            timeout_ms: Some(2500),
            follow_redirects: false,
        }),
        timeout_ms: 3000,
        max_rows: None,
        is_write: true,
        capture_rules: vec![CaptureRuleSpec {
            var: "access_token".to_string(),
            path: "$.data.header".to_string(),
            regex: Some(r"^Bearer\s+(\S+)$".to_string()),
            target_set_slug: Some("uat_auth".to_string()),
        }],
    };
    let op_json = serde_json::to_string(&op).expect("serialize HttpCall op");
    assert!(op_json.contains(r#""op_type":"http_call""#));
    let op_back: BankOperationSpec = serde_json::from_str(&op_json).expect("deserialize HttpCall op");
    assert_eq!(op_back, op);

    let extract = ExtractRuleSpec {
        var: "order_id".to_string(),
        source: "jsonpath".to_string(),
        expr: "$.id".to_string(),
        target_set_slug: Some("test".to_string()),
    };
    let extract_back: ExtractRuleSpec =
        serde_json::from_str(&serde_json::to_string(&extract).unwrap()).unwrap();
    assert_eq!(extract_back, extract);

    let step = ScenarioStepSpec {
        id: "st-set-uat".to_string(),
        kind: ScenarioStepKind::SetVar,
        api_key: None,
        operation_key: None,
        operation_set_slug: None,
        override_body: None,
        var_name: Some("token".to_string()),
        value: Some(serde_json::json!("${uuid()}")),
        target_set_slug: Some("uat_auth".to_string()),
        delay_ms: None,
        extract: vec![extract],
        assertions: Vec::new(),
    };
    let step_back: ScenarioStepSpec =
        serde_json::from_str(&serde_json::to_string(&step).unwrap()).unwrap();
    assert_eq!(step_back, step);
}

fn sample_personal_space() -> PersonalSpaceEnvelope {
    PersonalSpaceEnvelope {
        requests: vec![SavedRequestSpec {
            id: "req-1".to_string(),
            folder_path: "/auth".to_string(),
            protocol: ProtocolKind::Http,
            method: "POST".to_string(),
            url: "${env.BASE_URL}/upload".to_string(),
            name: "Upload File".to_string(),
            description: String::new(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body_mode: "binary".to_string(),
            body: None,
            binary_file_path: Some("/Users/dev/secret-local.bin".to_string()),
            graphql_query: None,
            graphql_variables: None,
            grpc_message_json: None,
            grpc_metadata: BTreeMap::new(),
            ws_send_text: None,
            multipart_fields: Vec::new(),
            path_params: BTreeMap::new(),
            extract_rules: Vec::new(),
            settings: None,
            auth: RequestAuthSpec {
                kind: RequestAuthKind::Bearer,
                token: Some("${env.API_TOKEN}".to_string()),
                ..RequestAuthSpec::default()
            },
            pre_steps: Vec::new(),
            post_steps: Vec::new(),
            assertions: Vec::new(),
            sort_order: 0,
        }],
        environments: vec![EnvironmentSpec {
            slug: "personal-dev".to_string(),
            name: "Personal Dev".to_string(),
            scope: EnvironmentScope::Local,
            is_default: true,
            variables: vec![EnvVariableSpec {
                key: "API_TOKEN".to_string(),
                default_value: None,
                is_secret: true,
                description: String::new(),
            }],
        }],
        bank: BankSpec {
            datasources: vec![DataSourceSpec {
                key: "ds-local".to_string(),
                name: "Local DB".to_string(),
                scope: EnvironmentScope::Local,
                managed_by_server: false,
                db_type: DataSourceType::Sqlite,
                host: String::new(),
                port: None,
                database_name: "./dev.db".to_string(),
                username: String::new(),
                secret_ref: Some("keychain://simmock/personal/ds-local".to_string()),
                is_enabled: true,
            }],
            sets: vec![BankVariableSetSpec {
                slug: "global".to_string(),
                name: "Global".to_string(),
                description: String::new(),
                is_builtin: true,
                variables: vec![BankVariableSpec {
                    key: "token".to_string(),
                    name: "token".to_string(),
                    value: None,
                    is_secret: true,
                    source: "manual".to_string(),
                    description: None,
                }],
                operations: Vec::new(),
            }],
        },
        updated_at: "2026-12-26T00:00:00Z".to_string(),
    }
}

#[test]
fn personal_space_secret_validation_and_sanitization() {
    let mut space = sample_personal_space();
    validate_personal_space_secrets(&space).expect("valid template ref auth must pass");

    space.requests[0].auth = RequestAuthSpec {
        kind: RequestAuthKind::Bearer,
        token: Some("eyJhbGciOiJIUzI1NiJ9.raw".to_string()),
        ..RequestAuthSpec::default()
    };
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );

    space.requests[0].auth = RequestAuthSpec {
        kind: RequestAuthKind::Basic,
        username: Some("alice".to_string()),
        password: Some("hunter2".to_string()),
        ..RequestAuthSpec::default()
    };
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );

    space.requests[0].auth = RequestAuthSpec {
        kind: RequestAuthKind::ApiKey,
        api_key_name: Some("X-API-Key".to_string()),
        api_key_value: Some("sk-live-12345".to_string()),
        api_key_in: Some("header".to_string()),
        ..RequestAuthSpec::default()
    };
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );

    // Mixed plaintext + template must also be rejected
    space.requests[0].auth.api_key_value = Some("sk-${env.API_TOKEN}".to_string());
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );

    // Valid vars template ref passes (both 2-segment global set and legacy flat ident)
    space.requests[0].auth.api_key_value = Some("${vars.global.token}".to_string());
    validate_personal_space_secrets(&space).expect("vars template ref must pass");
    space.requests[0].auth.api_key_value = Some("${vars.token}".to_string());
    validate_personal_space_secrets(&space).expect("legacy flat vars template ref must pass");

    // Reserved/uppercase/malformed set slugs in auth template refs must be rejected
    for bad_ref in [
        "${vars.interface.token}",
        "${vars.env.token}",
        "${vars.auth.token}",
        "${vars.UPPER.token}",
        "${vars.my-set.token}",
    ] {
        space.requests[0].auth.api_key_value = Some(bad_ref.to_string());
        let err = validate_personal_space_secrets(&space)
            .expect_err(&format!("auth ref `{bad_ref}` must be rejected"));
        assert_eq!(err.code, "protocol.invalid_bank_set_slug", "ref={bad_ref}");
    }
    space.requests[0].auth.api_key_value = Some("${vars.global.token}".to_string());

    // Plaintext secret env/bank values rejected
    space.environments[0].variables[0].default_value = Some("leaked".to_string());
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );
    space.environments[0].variables[0].default_value = None;
    space.bank.sets[0].variables[0].value = Some("leaked".to_string());
    assert_eq!(
        validate_personal_space_secrets(&space).unwrap_err().code,
        "protocol.secret_plaintext_forbidden"
    );
    space.bank.sets[0].variables[0].value = None;

    // Sanitize clears binary_file_path
    assert!(space.requests[0].binary_file_path.is_some());
    sanitize_personal_space_for_sync(&mut space);
    assert_eq!(space.requests[0].binary_file_path, None);
}

#[test]
fn validate_builtin_global_invariant_and_target_set_slugs() {
    let base: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");

    // 1. global with is_builtin = false must fail
    let mut non_builtin_global = base.clone();
    non_builtin_global.bank.sets[0].is_builtin = false;
    let err = validate_project_secrets(&non_builtin_global)
        .expect_err("global with is_builtin=false must be rejected");
    assert_eq!(err.code, "protocol.invalid_bank_set_builtin");
    assert!(!err.zh.is_empty() && !err.en.is_empty());

    // 2. custom slug with is_builtin = true must fail
    let mut custom_builtin = base.clone();
    custom_builtin.bank.sets.push(BankVariableSetSpec {
        slug: "uat_auth".to_string(),
        name: "UAT Auth".to_string(),
        description: String::new(),
        is_builtin: true,
        variables: Vec::new(),
        operations: Vec::new(),
    });
    let err = validate_project_secrets(&custom_builtin)
        .expect_err("custom slug with is_builtin=true must be rejected");
    assert_eq!(err.code, "protocol.invalid_bank_set_builtin");

    // 3. Invalid/reserved target_set_slug on CaptureRuleSpec, ExtractRuleSpec, and ScenarioStepSpec
    for bad_slug in ["interface", "env", "my-set"] {
        let mut bad_capture = base.clone();
        bad_capture.bank.sets[0].operations[1].capture_rules[0].target_set_slug =
            Some(bad_slug.to_string());
        assert_eq!(
            validate_project_secrets(&bad_capture).unwrap_err().code,
            "protocol.invalid_bank_set_slug",
            "capture target_set_slug={bad_slug}"
        );

        let mut bad_step = base.clone();
        bad_step.scenarios[0].main_steps[0].target_set_slug = Some(bad_slug.to_string());
        assert_eq!(
            validate_project_secrets(&bad_step).unwrap_err().code,
            "protocol.invalid_bank_set_slug",
            "scenario step target_set_slug={bad_slug}"
        );

        let mut bad_extract = base.clone();
        bad_extract.scenarios[0].main_steps[0].extract[0].target_set_slug =
            Some(bad_slug.to_string());
        assert_eq!(
            validate_project_secrets(&bad_extract).unwrap_err().code,
            "protocol.invalid_bank_set_slug",
            "scenario extract target_set_slug={bad_slug}"
        );

        let mut bad_api_step = base.clone();
        bad_api_step.apis[0].examples[0].pre_steps.push(ScenarioStepSpec {
            id: "ex-pre".to_string(),
            kind: ScenarioStepKind::SetVar,
            api_key: None,
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: Some("k".to_string()),
            value: Some(serde_json::json!("v")),
            target_set_slug: Some(bad_slug.to_string()),
            delay_ms: None,
            extract: Vec::new(),
            assertions: Vec::new(),
        });
        assert_eq!(
            validate_project_secrets(&bad_api_step).unwrap_err().code,
            "protocol.invalid_bank_set_slug",
            "example pre_step target_set_slug={bad_slug}"
        );

        let mut bad_personal = sample_personal_space();
        bad_personal.requests[0].post_steps.push(ScenarioStepSpec {
            id: "req-post".to_string(),
            kind: ScenarioStepKind::ApiCall,
            api_key: None,
            operation_key: None,
            operation_set_slug: None,
            override_body: None,
            var_name: None,
            value: None,
            target_set_slug: None,
            delay_ms: None,
            extract: vec![ExtractRuleSpec {
                var: "tok".to_string(),
                source: "jsonpath".to_string(),
                expr: "$.tok".to_string(),
                target_set_slug: Some(bad_slug.to_string()),
            }],
            assertions: Vec::new(),
        });
        assert_eq!(
            validate_personal_space_secrets(&bad_personal)
                .unwrap_err()
                .code,
            "protocol.invalid_bank_set_slug",
            "personal extract target_set_slug={bad_slug}"
        );
    }
}

#[test]
fn sync_plan_splits_bank_datasource_and_bank_set_and_diffs_personal_space() {
    let base: SimMockProjectEnvelope =
        serde_json::from_str(FULL_PROJECT_JSON).expect("deserialize baseline project");
    let mut base_hashes = BTreeMap::new();
    for ds in &base.bank.datasources {
        base_hashes.insert(
            format!("bank_ds:{}", ds.key),
            bank_datasource_canonical_sha256(ds).unwrap(),
        );
    }
    for set in &base.bank.sets {
        base_hashes.insert(
            format!("bank_set:{}", set.slug),
            bank_set_canonical_sha256(set).unwrap(),
        );
    }

    let mut local = base.clone();
    local.bank.sets.push(BankVariableSetSpec {
        slug: "uat_auth".to_string(),
        name: "UAT Auth".to_string(),
        description: String::new(),
        is_builtin: false,
        variables: Vec::new(),
        operations: Vec::new(),
    });
    let mut remote = base.clone();
    remote.bank.datasources[0].name = "Orders Read Replica Updated".to_string();

    let plan = compute_project_sync_plan(&base_hashes, &local, &remote, false).unwrap();
    let ds_local = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_ds:ds-orders-mysql")
        .unwrap();
    assert_eq!(ds_local.kind, SyncEntityKind::BankDatasource);
    assert_eq!(ds_local.status, SyncConflictStatus::RemoteModified);
    assert_eq!(ds_local.action, SyncAction::Pull);
    assert!(!ds_local.readonly_server_managed);

    let ds_preset = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_ds:ds-corp-preset-redis")
        .unwrap();
    assert_eq!(ds_preset.kind, SyncEntityKind::BankDatasource);
    assert_eq!(ds_preset.status, SyncConflictStatus::Unchanged);
    assert!(ds_preset.readonly_server_managed);

    let global_set = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_set:global")
        .unwrap();
    assert_eq!(global_set.kind, SyncEntityKind::BankSet);
    assert_eq!(global_set.status, SyncConflictStatus::Unchanged);
    assert!(!global_set.readonly_server_managed);

    let uat_set = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_set:uat_auth")
        .unwrap();
    assert_eq!(uat_set.kind, SyncEntityKind::BankSet);
    assert_eq!(uat_set.status, SyncConflictStatus::LocalModified);
    assert_eq!(uat_set.action, SyncAction::Push);

    // Personal space sync plan ignores local binary_file_path differences
    let p_base = sample_personal_space();
    let mut p_remote = p_base.clone();
    p_remote.requests[0].binary_file_path = Some("C:\\other\\path.bin".to_string());
    p_remote.bank.sets.push(BankVariableSetSpec {
        slug: "test".to_string(),
        name: "Test".to_string(),
        description: String::new(),
        is_builtin: false,
        variables: Vec::new(),
        operations: Vec::new(),
    });
    let p_plan = compute_personal_sync_plan(&BTreeMap::new(), &p_base, &p_remote).unwrap();
    let req_item = p_plan
        .items
        .iter()
        .find(|i| i.entity_key == "request:req-1")
        .unwrap();
    assert_eq!(req_item.kind, SyncEntityKind::Request);
    assert_eq!(req_item.status, SyncConflictStatus::Converged);
    assert_eq!(
        p_plan
            .items
            .iter()
            .find(|i| i.entity_key == "bank_set:test")
            .unwrap()
            .action,
        SyncAction::Pull
    );
}

#[test]
fn personal_secret_scanners_detect_bypasses_and_stay_linear() {
    use serde_json::json;
    use std::time::{Duration, Instant};

    // Individual scanner unit checks
    assert!(is_sensitive_request_key("Authorization"));
    assert!(is_sensitive_request_key(" X-API-KEY "));
    assert!(is_sensitive_request_key("x-custom-secret"));
    assert!(is_sensitive_request_key("proxy-authorization"));
    assert!(!is_sensitive_request_key("Content-Type"));
    assert!(!is_sensitive_request_key("   "));

    assert_eq!(
        strip_auth_scheme_prefixes("  Bearer Basic  sk_live_abc  "),
        "sk_live_abc"
    );
    assert_eq!(strip_auth_scheme_prefixes("Digest   "), "");
    assert_eq!(strip_auth_scheme_prefixes("Token  ${env.T}"), "${env.T}");

    let smp_44 = format!("smp_{}", "a".repeat(40));
    let smu_44 = format!("smu_{}", "9".repeat(40));
    assert!(contains_smp_or_smu_token_in_str(&smp_44));
    assert!(contains_smp_or_smu_token_in_str(&format!("前缀{smu_44}")));
    assert!(!contains_smp_or_smu_token_in_str("smp_12"));
    assert!(!contains_smp_or_smu_token_in_str("smp_abcd1234"));
    assert!(!contains_smp_or_smu_token_in_str("smp_tokens"));
    assert!(!contains_smp_or_smu_token_in_str("smp_client_stats"));
    assert!(!contains_smp_or_smu_token_in_str(&format!("x{smp_44}")));
    let mut nested_key_map = serde_json::Map::new();
    nested_key_map.insert(smp_44.clone(), json!("ok"));
    assert!(contains_smp_or_smu_token_in_json(&json!({
        "nested": [serde_json::Value::Object(nested_key_map)]
    })));

    assert!(contains_pem_private_key_in_str(
        "-----begin rsa private key-----"
    ));
    assert!(!contains_pem_private_key_in_str("-----BEGIN PUBLIC KEY-----"));
    assert!(contains_pem_private_key_in_json(&json!({
        "X-Header------BEGIN PRIVATE KEY-----MII_HDR": "v"
    })));

    // Template stripping edge cases + UTF-8 safety
    assert_eq!(
        strip_template_placeholders("Bearer ${env.API_TOKEN}"),
        "Bearer "
    );
    assert_eq!(strip_template_placeholders("${vars.auth.key}"), "");
    assert_eq!(strip_template_placeholders("{{ vars.auth.key }}"), "");
    assert_eq!(
        strip_template_placeholders("Bearer ${secrets.prod.token}"),
        "Bearer "
    );
    assert_eq!(strip_template_placeholders("${${vars.x}"), "${");
    assert_eq!(strip_template_placeholders("中文${vars.x}结束"), "中文结束");
    assert_eq!(
        strip_template_placeholders("Bearer {{ 'sk_live_12345' }}"),
        "Bearer {{ 'sk_live_12345' }}"
    );
    assert_eq!(
        strip_template_placeholders("Bearer ${sk_live_REAL_SECRET}"),
        "Bearer ${sk_live_REAL_SECRET}"
    );
    assert_eq!(
        strip_template_placeholders("${env.API_KEY:sk_live_fallback}"),
        "${env.API_KEY:sk_live_fallback}"
    );

    // Bearer literal scanner catches unquoted, template-wrapped, and bare-quoted tokens
    for bad in [
        "Bearer sk_live_123",
        "Bearer {{ 'sk_live_12345' }}",
        "Bearer ${sk_live_REAL_SECRET}",
        "Bearer 'sk_live_quoted'",
        r#"Bearer "sk_live_dquoted""#,
        "中文 bearer 'sk_live_utf8'",
    ] {
        assert!(
            has_non_templated_bearer_literal(bad),
            "expected bearer literal detection for: {bad}"
        );
    }
    for ok in [
        "Bearer ${env.API_TOKEN}",
        "Bearer ${vars.auth.key}",
        "Bearer {{ vars.auth.key }}",
        "Bearer '${env.API_TOKEN}'",
        r#"Bearer "${vars.auth.key}""#,
        "Bearer ''",
        r#"Bearer """#,
        "mybearer sk_not_bearer",
    ] {
        assert!(
            !has_non_templated_bearer_literal(ok),
            "unexpected bearer false positive for: {ok}"
        );
    }

    // Linear O(n) scan on ~1 MiB unclosed prefixes
    let dollar_payload = format!("{}{}", "${".repeat(500_000), "}");
    let start = Instant::now();
    assert_eq!(strip_template_placeholders(&dollar_payload), dollar_payload);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "unclosed `${{` scan exceeded 5s"
    );

    let brace_payload = format!("{}{}", "{{".repeat(500_000), "}}");
    let start = Instant::now();
    assert_eq!(strip_template_placeholders(&brace_payload), brace_payload);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "unclosed `{{{{` scan exceeded 5s"
    );

    // End-to-end validate_personal_space_json_secrets bypasses (no secret echo!)
    let reject_cases = [
        (
            "Bearer Jinja string literal",
            "sk_live_REAL_SECRET",
            json!({ "requests": [{ "id": "r1", "headers": { "Authorization": "Bearer {{ 'sk_live_REAL_SECRET' }}" } }] }),
        ),
        (
            "X-Api-Key Jinja string literal",
            "secret123",
            json!({ "requests": [{ "id": "r2", "headers": { "X-Api-Key": "{{ 'secret123' }}" } }] }),
        ),
        (
            "Authorization unsafe dollar expr",
            "sk_live_REAL_SECRET",
            json!({ "requests": [{ "id": "r3", "headers": { "Authorization": "Bearer ${sk_live_REAL_SECRET}" } }] }),
        ),
        (
            "X-Api-Key fallback expr",
            "sk_live_fallback",
            json!({ "requests": [{ "id": "r4", "headers": { "X-Api-Key": "${env.API_KEY:sk_live_fallback}" } }] }),
        ),
        (
            "Bearer single-quoted literal",
            "sk_live_quoted",
            json!({ "requests": [{ "id": "r5", "headers": { "X-Custom": "Bearer 'sk_live_quoted'" } }] }),
        ),
        (
            "Bearer double-quoted literal",
            "sk_live_dquoted",
            json!({ "requests": [{ "id": "r6", "body_text": r#"{"a":"Bearer \"sk_live_dquoted\""}"# }] }),
        ),
        (
            "PEM in header key",
            "MII_KEY_IN_HEADER",
            json!({ "requests": [{ "id": "r7", "headers": { "X-----BEGIN PRIVATE KEY-----MII_KEY_IN_HEADER": "x" } }] }),
        ),
        (
            "PEM in datasource name with forbidden password field",
            "MII_DS_PEM",
            json!({ "bank": { "datasources": [{ "name": "-----BEGIN PRIVATE KEY-----MII_DS_PEM", "password": "pw" }] } }),
        ),
        (
            "smp token in datasource key with forbidden field",
            "smp_ds_secret_9999",
            json!({ "bank": { "datasources": [{ "key": "smp_ds_secret_9999", "password": "pw" }] } }),
        ),
        (
            "smu token in request id",
            "smu_req_secret_8888",
            json!({ "requests": [{ "id": "smu_req_secret_8888", "headers": { "Authorization": "raw" } }] }),
        ),
        (
            "non-secret env var containing Bearer literal",
            "sk_live_env_bearer",
            json!({ "environments": [{ "slug": "dev", "variables": [{ "key": "AUTH", "is_secret": false, "default_value": "Bearer sk_live_env_bearer" }] }] }),
        ),
        (
            "non-secret bank var containing Bearer literal",
            "sk_live_bank_bearer",
            json!({ "bank": { "sets": [{ "slug": "global", "variables": [{ "key": "AUTH", "is_secret": false, "value": "Bearer sk_live_bank_bearer" }] }] } }),
        ),
        (
            "array header with plaintext value",
            "sk_live_arr_hdr",
            json!({ "requests": [{ "id": "r8", "headers": [{ "key": "X-Custom", "is_secret": true, "value": "sk_live_arr_hdr" }] }] }),
        ),
        (
            "pre_steps nested Bearer literal",
            "sk_live_step_999",
            json!({ "requests": [{ "id": "r9", "pre_steps": [{ "id": "s1", "value": "Bearer 'sk_live_step_999'" }] }] }),
        ),
        (
            "graphql_variables Bearer literal",
            "sk_live_gql_111",
            json!({ "requests": [{ "id": "r10", "graphql_variables": "{\"t\":\"Bearer sk_live_gql_111\"}" }] }),
        ),
        (
            "grpc_metadata sensitive key",
            "sk_live_grpc_222",
            json!({ "requests": [{ "id": "r11", "grpc_metadata": [{ "key": "authorization", "value": "sk_live_grpc_222" }] }] }),
        ),
    ];

    for (label, secret, payload) in reject_cases {
        let err = validate_personal_space_json_secrets(&payload)
            .expect_err(&format!("expected rejection for {label}"));
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden", "{label}");
        assert!(
            !err.zh.contains(secret) && !err.en.contains(secret),
            "{label}: error leaked secret `{secret}`: {err:?}"
        );
    }

    // Valid personal space JSON with safe templates and null secret entries passes
    let valid_payload = json!({
        "environments": [{
            "slug": "dev",
            "variables": [
                { "key": "API_TOKEN", "is_secret": true, "default_value": null },
                { "key": "AUTH_HDR", "is_secret": false, "default_value": "Bearer ${env.API_TOKEN}" }
            ]
        }],
        "bank": {
            "datasources": [{ "key": "pg_main", "name": "Main PG", "secret_ref": "keychain://pg_main" }],
            "sets": [{
                "slug": "global",
                "variables": [
                    { "key": "TOK", "is_secret": true, "value": null },
                    { "key": "HDR", "is_secret": false, "value": "Bearer {{ vars.TOK }}" }
                ]
            }]
        },
        "requests": [{
            "id": "r-ok",
            "headers": [
                { "key": "Authorization", "value": "Bearer ${env.API_TOKEN}", "is_secret": false },
                { "key": "X-Api-Key", "value": "${vars.auth.key}", "is_secret": false },
                { "key": "X-Alt-Key", "value": "{{ vars.auth.key }}", "is_secret": false },
                { "key": "X-Secret-Null", "value": null, "is_secret": true }
            ],
            "grpc_metadata": { "authorization": "Bearer ${env.GRPC_TOKEN}" },
            "query": { "api_key": "${env.QUERY_KEY}" },
            "params": [{ "key": "token", "value": null, "is_secret": true }],
            "url": "https://example.com/api",
            "body_text": r#"{"auth":"Bearer ${env.API_TOKEN}"}"#,
            "pre_steps": [{ "id": "p1", "value": "Bearer {{ vars.auth.key }}" }],
            "post_steps": []
        }]
    });
    validate_personal_space_json_secrets(&valid_payload)
        .expect("valid templated personal space JSON must pass");
}

#[test]
fn w05_bank_symbol_validation_project_code_and_builtin_global() {
    let g = simmock_protocol::builtin_global_set_spec();
    assert_eq!(g.slug, "global");
    assert_eq!(g.name, "Global");
    assert_eq!(g.description, "Built-in global variable set");
    assert!(g.is_builtin);
    assert!(g.variables.is_empty());
    assert!(g.operations.is_empty());

    for ok in ["orders", "a1", "my_proj-01", "99bottles"] {
        simmock_protocol::validate_project_code(ok)
            .unwrap_or_else(|err| panic!("valid code {ok} failed: {err:?}"));
    }
    for bad in [
        "a",
        "BadCase",
        "-lead",
        "_lead",
        "a?b",
        "a#b",
        "a%20b",
        "a.b",
        "..",
        "api",
        "mock",
        "desktop-auth",
        "personal",
        "sync",
        "ws",
        "graphql",
        "metrics",
    ] {
        let err = simmock_protocol::validate_project_code(bad)
            .err()
            .unwrap_or_else(|| panic!("expected rejection for project code {bad}"));
        assert_eq!(err.code, simmock_protocol::ERR_INVALID_PROJECT_CODE);
    }

    let mk_var = |key: &str, name: &str| BankVariableSpec {
        key: key.to_owned(),
        name: name.to_owned(),
        value: Some("v".to_owned()),
        is_secret: false,
        source: "manual".to_owned(),
        description: None,
    };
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

    // Invalid symbols (Chinese, hyphen, leading digit, >64 chars)
    for bad_sym in ["中文变量", "my-var", "1abc", "a b", &"x".repeat(65)] {
        let bank = BankSpec {
            datasources: Vec::new(),
            sets: vec![BankVariableSetSpec {
                slug: "global".to_owned(),
                name: "Global".to_owned(),
                description: String::new(),
                is_builtin: true,
                variables: vec![mk_var("k1", bad_sym)],
                operations: Vec::new(),
            }],
        };
        let err = simmock_protocol::validate_bank_spec(&bank).expect_err("bad symbol must fail");
        assert_eq!(err.code, simmock_protocol::ERR_INVALID_BANK_VAR_SYMBOL);
    }

    // Duplicate var key and duplicate var symbol in same set fail
    let dup_key_bank = BankSpec {
        datasources: Vec::new(),
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: vec![mk_var("dup", "a"), mk_var("dup", "b")],
            operations: Vec::new(),
        }],
    };
    assert_eq!(
        simmock_protocol::validate_bank_spec(&dup_key_bank).unwrap_err().code,
        simmock_protocol::ERR_DUPLICATE_BANK_VAR
    );

    let dup_sym_bank = BankSpec {
        datasources: Vec::new(),
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: vec![mk_var("k1", "same"), mk_var("k2", "same")],
            operations: Vec::new(),
        }],
    };
    assert_eq!(
        simmock_protocol::validate_bank_spec(&dup_sym_bank).unwrap_err().code,
        simmock_protocol::ERR_DUPLICATE_BANK_VAR
    );

    // Same-set duplicate op.key rejected; cross-set duplicate op.key allowed
    let dup_op_same_set = BankSpec {
        datasources: Vec::new(),
        sets: vec![BankVariableSetSpec {
            slug: "global".to_owned(),
            name: "Global".to_owned(),
            description: String::new(),
            is_builtin: true,
            variables: Vec::new(),
            operations: vec![mk_op("login"), mk_op("login")],
        }],
    };
    assert_eq!(
        simmock_protocol::validate_bank_spec(&dup_op_same_set).unwrap_err().code,
        simmock_protocol::ERR_DUPLICATE_BANK_OP
    );

    let dup_op_cross_set = BankSpec {
        datasources: Vec::new(),
        sets: vec![
            BankVariableSetSpec {
                slug: "set_a".to_owned(),
                name: "Set A".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: Vec::new(),
                operations: vec![mk_op("login")],
            },
            BankVariableSetSpec {
                slug: "set_b".to_owned(),
                name: "Set B".to_owned(),
                description: String::new(),
                is_builtin: false,
                variables: Vec::new(),
                operations: vec![mk_op("login")],
            },
        ],
    };
    simmock_protocol::validate_bank_spec(&dup_op_cross_set)
        .expect("cross-set duplicate op key must be allowed");
}

#[test]
fn w09_native_import_migrates_legacy_bank_and_ignores_legacy_sync_prefix() {
    use simmock_protocol::{
        export_native_json, import_curl, import_native_json, ImportOptions, ImportWarningSeverity,
    };
    let legacy_project_json = serde_json::json!({
        "format": "simmock-project",
        "exported_at": "2026-12-28T00:00:00Z",
        "project": {
            "code": "legacy-mig",
            "name": "Legacy Mig",
            "description": "",
            "faker_locale": "zh_CN",
            "base_path": "",
            "default_port": 9000,
            "global_headers": {}
        },
        "directories": [],
        "environments": [],
        "apis": [{
            "protocol": "http",
            "directory_path": "/",
            "method": "POST",
            "path": "/login",
            "match_type": "exact",
            "priority": 0,
            "name": "Login",
            "description": "",
            "sort_order": 0,
            "pre_steps": [],
            "post_steps": [],
            "assertions": [],
            "examples": [{
                "name": "ok",
                "match_headers": {},
                "match_query": {},
                "match_body": {},
                "match_mode": "all",
                "match_path_params": {},
                "pre_steps": [],
                "status_code": 200,
                "response_headers": {},
                "response_body": "{\"tok\":\"${vars.api_tok}\",\"other\":\"${vars.api_token}\"}",
                "response_format": "json",
                "response_delay": 0,
                "delay_strategy": "fixed",
                "delay_min": 0,
                "delay_max": 0,
                "asset_delivery": "inline",
                "is_recorded": false,
                "sort_order": 0,
                "is_default": true
            }]
        }],
        "bank": {
            "datasources": [],
            "variables": [
                { "key": "api_tok", "name": "api_tok", "value": "v1", "scope": "api", "api_key": "POST:/login" },
                { "key": "cn_var", "name": "订单号", "value": "1001", "scope": "global" }
            ],
            "operations": []
        },
        "scenarios": [],
        "load_plans": [],
        "assets_manifest": []
    })
    .to_string();

    let report = import_native_json(&legacy_project_json).expect("legacy native import succeeds");
    assert!(report
        .diagnostics
        .iter()
        .any(|d| d.severity == ImportWarningSeverity::Warning && d.code == "protocol.legacy_bank_migrated"));
    let body = &report.project.apis[0].examples[0].response_body;
    assert!(body.contains("${vars.api_") && body.contains(".api_tok}"), "body={body}");
    assert!(body.contains("${vars.api_token}"), "partial prefix must not be rewritten: {body}");
    simmock_protocol::validate_bank_spec(&report.project.bank).expect("migrated bank valid");

    // Re-importing the already migrated project must emit zero migration warnings (idempotent).
    let reexported = export_native_json(&report.project, false).expect("export migrated project");
    let report2 = import_native_json(&reexported).expect("re-import migrated project");
    assert!(report2.diagnostics.is_empty());

    // Legacy `bank:` base_hashes keys are safely ignored without error.
    let mut base_hashes = BTreeMap::new();
    base_hashes.insert("bank:global".to_owned(), "deadbeef".to_owned());
    let plan = compute_project_sync_plan(&base_hashes, &report.project, &report.project, true)
        .expect("legacy bank: prefix in base_hashes must be ignored");
    assert!(!plan.items.iter().any(|i| i.entity_key.starts_with("bank:")));

    // Importers produce valid `bank.sets`.
    let curl_report = import_curl(
        "curl -X GET https://example.com/hello",
        &ImportOptions::default(),
    )
    .expect("import curl");
    simmock_protocol::validate_bank_spec(&curl_report.project.bank).expect("curl bank valid");
}
