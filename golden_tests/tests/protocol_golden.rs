use std::collections::{BTreeMap, BTreeSet};

use golden_tests::{assert_no_version_markers, load_fixture_array};
use serde_json::{json, Value};
use simmock_matcher::{MatchMode, MatchType};
use simmock_protocol::codegen::contains_forbidden_version_token;
use simmock_protocol::{
    api_canonical_sha256, bank_datasource_canonical_sha256, bank_set_canonical_sha256,
    canonical_sha256, classify_three_way, compute_personal_sync_plan, compute_project_sync_plan,
    detect_import_format, environment_canonical_sha256, export_api_to_curl, export_native_json,
    export_openapi_json, export_openapi_yaml, export_postman_collection, export_proto,
    import_auto, import_curl, import_har, import_native_json, import_openapi,
    import_postman_collection, import_postman_environment, import_proto,
    load_plan_canonical_sha256, parse_curl, plan_personal_three_way_actions,
    project_canonical_sha256, saved_request_canonical_sha256, scenario_canonical_sha256,
    validate_project_secrets, ApiSpec, AssetKind, BankHttpConfigSpec, BankHttpFormFieldSpec,
    BankOperationSpec, BankOperationType, BankSpec, BankVariableSetSpec, BankVariableSpec,
    CaptureRuleSpec, DataSourceSpec, DataSourceType, EnvVariableSpec, EnvironmentScope,
    EnvironmentSpec, GrpcCallType, ImportFormat, ImportOptions, ImportWarningSeverity,
    LoadPlanSpec, LoadProfileMode, LoadProfileSpec, PersonalMergeAction, PersonalMergeInput,
    PersonalSpaceEnvelope, ProjectMeta, ProtocolKind, RequestAuthKind, RequestAuthSpec,
    SavedRequestSpec, ScenarioSpec, SimMockProjectEnvelope, SyncAction, SyncConflictStatus,
    SyncEntityKind, PROJECT_FORMAT,
};
use simmock_template::BilingualError;

fn assert_bilingual_error(case_id: &str, err: &BilingualError, expected_code: &str) {
    assert_eq!(
        err.code, expected_code,
        "{case_id}: error code mismatch (got `{}`, expected `{expected_code}`)",
        err.code
    );
    assert!(
        !err.zh.trim().is_empty() && !err.en.trim().is_empty(),
        "{case_id}: bilingual error `{}` must have non-empty zh and en messages",
        err.code
    );
}

fn assert_hex_sha256(label: &str, digest: &str) {
    assert_eq!(
        digest.len(),
        64,
        "{label}: canonical SHA-256 must be 64 hex characters, got `{digest}`"
    );
    assert!(
        digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{label}: canonical SHA-256 must be lowercase hex, got `{digest}`"
    );
}

fn assert_project_invariants(label: &str, project: &SimMockProjectEnvelope) -> String {
    assert_eq!(project.format, PROJECT_FORMAT, "{label}: project format mismatch");
    validate_project_secrets(project)
        .unwrap_or_else(|err| panic!("{label}: validate_project_secrets failed: {err}"));

    let hash_first = project_canonical_sha256(project)
        .unwrap_or_else(|err| panic!("{label}: project_canonical_sha256 failed: {err}"));
    assert_hex_sha256(label, &hash_first);

    let hash_second = project_canonical_sha256(project)
        .unwrap_or_else(|err| panic!("{label}: repeat project_canonical_sha256 failed: {err}"));
    assert_eq!(
        hash_first, hash_second,
        "{label}: project_canonical_sha256 must be deterministic"
    );

    let exported = export_native_json(project, false)
        .unwrap_or_else(|err| panic!("{label}: export_native_json failed: {err}"));
    let reimported = import_native_json(&exported)
        .unwrap_or_else(|err| panic!("{label}: re-import of native export failed: {err}"));
    assert_eq!(
        reimported.project, *project,
        "{label}: native export/import roundtrip altered project"
    );

    let hash_roundtrip = project_canonical_sha256(&reimported.project)
        .unwrap_or_else(|err| panic!("{label}: roundtrip canonical hash failed: {err}"));
    assert_eq!(
        hash_first, hash_roundtrip,
        "{label}: canonical SHA-256 drifted across native roundtrip"
    );

    hash_first
}

#[test]
fn protocol_contracts_golden_suite_executes_every_case() {
    let source = include_str!("protocol_golden.rs");
    assert_eq!(
        contains_forbidden_version_token(source),
        None,
        "protocol_golden.rs must not contain forbidden version tokens"
    );

    let (raw, cases) = load_fixture_array("protocol_contracts.json");
    assert_no_version_markers("protocol_contracts.json", &raw);
    assert_eq!(
        cases.len(),
        12,
        "expected 12 golden cases in protocol_contracts.json"
    );

    let mut executed = 0usize;
    for case in &cases {
        let case_id = case["id"].as_str().expect("case id");
        let expected_valid = case["expected_valid"]
            .as_bool()
            .unwrap_or_else(|| panic!("{case_id}: missing boolean `expected_valid`"));
        let input_json = serde_json::to_string(&case["input"])
            .unwrap_or_else(|err| panic!("{case_id}: failed to serialize input: {err}"));

        if expected_valid {
            let report = import_native_json(&input_json)
                .unwrap_or_else(|err| panic!("{case_id}: import_native_json failed: {err}"));
            assert_eq!(report.format, ImportFormat::Native);

            let hash_initial = assert_project_invariants(case_id, &report.project);

            if let Some(equivalent_val) = case.get("equivalent_input") {
                let eq_json = serde_json::to_string(equivalent_val)
                    .unwrap_or_else(|err| panic!("{case_id}: failed to serialize equivalent_input: {err}"));
                let eq_report = import_native_json(&eq_json).unwrap_or_else(|err| {
                    panic!("{case_id}: equivalent_input import_native_json failed: {err}")
                });
                let eq_hash = assert_project_invariants(
                    &format!("{case_id}:equivalent"),
                    &eq_report.project,
                );
                assert_eq!(
                    hash_initial, eq_hash,
                    "{case_id}: canonical SHA-256 must be invariant across key order and exported_at"
                );
            }

            if let Some(expected_scopes) =
                case.get("expected_env_scopes").and_then(Value::as_array)
            {
                let actual_scopes: Vec<&str> = report
                    .project
                    .environments
                    .iter()
                    .map(|e| match e.scope {
                        EnvironmentScope::Local => "local",
                        EnvironmentScope::Server => "server",
                    })
                    .collect();
                let expected: Vec<&str> = expected_scopes
                    .iter()
                    .map(|v| v.as_str().expect("scope string"))
                    .collect();
                assert_eq!(actual_scopes, expected, "{case_id}: env scopes mismatch");
            }
        } else {
            let kind = case["kind"]
                .as_str()
                .unwrap_or_else(|| panic!("{case_id}: negative case missing `kind`"));
            let err = import_native_json(&input_json)
                .expect_err(&format!("{case_id} ({kind}) must fail import_native_json"));

            match kind {
                "secret_leak" | "invalid_format" => {
                    let expected_code = case["expected_error"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{case_id}: missing `expected_error`"));
                    assert_bilingual_error(case_id, &err, expected_code);
                }
                "deserialization_error" => {
                    assert_bilingual_error(case_id, &err, "protocol.invalid_project_payload");
                }
                other => panic!("{case_id}: unknown negative contract kind `{other}`"),
            }
        }

        executed += 1;
    }

    assert_eq!(executed, 12, "0 golden cases in protocol_contracts.json may be skipped");
}

fn sync_sample_api(method: &str, path: &str, name: &str) -> ApiSpec {
    ApiSpec {
        protocol: ProtocolKind::Http,
        directory_path: "/orders".to_string(),
        method: method.to_string(),
        path: path.to_string(),
        match_type: MatchType::Exact,
        priority: 10,
        name: name.to_string(),
        description: String::new(),
        sort_order: 0,
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        grpc: None,
        assertions: Vec::new(),
        examples: Vec::new(),
    }
}

fn sync_sample_env(slug: &str, scope: EnvironmentScope, base_url: &str) -> EnvironmentSpec {
    EnvironmentSpec {
        slug: slug.to_string(),
        name: slug.to_string(),
        scope,
        is_default: scope == EnvironmentScope::Local,
        variables: vec![EnvVariableSpec {
            key: "BASE_URL".to_string(),
            default_value: Some(base_url.to_string()),
            is_secret: false,
            description: String::new(),
        }],
    }
}

fn sync_base_project() -> SimMockProjectEnvelope {
    SimMockProjectEnvelope {
        format: PROJECT_FORMAT.to_string(),
        exported_at: "2026-12-04T00:00:00Z".to_string(),
        project: ProjectMeta {
            code: "sync-golden".to_string(),
            name: "Sync Golden".to_string(),
            description: String::new(),
            faker_locale: "zh_CN".to_string(),
            base_path: String::new(),
            default_port: 9000,
            global_headers: BTreeMap::new(),
            upstream_proxy: None,
        },
        directories: vec!["/orders".to_string()],
        environments: vec![
            sync_sample_env("local-dev", EnvironmentScope::Local, "http://127.0.0.1:9000"),
            sync_sample_env("staging", EnvironmentScope::Server, "https://staging.example.com"),
        ],
        apis: vec![
            sync_sample_api("GET", "/unchanged", "Unchanged"),
            sync_sample_api("POST", "/local-only-edit", "Local Edit"),
            sync_sample_api("PUT", "/remote-only-edit", "Remote Edit"),
            sync_sample_api("PATCH", "/converged-edit", "Converged Edit"),
            sync_sample_api("DELETE", "/conflicted-edit", "Conflicted Edit"),
        ],
        bank: BankSpec {
            datasources: vec![DataSourceSpec {
                key: "ds-preset-pg".to_string(),
                name: "Shared QA PG".to_string(),
                scope: EnvironmentScope::Server,
                managed_by_server: true,
                db_type: DataSourceType::Postgres,
                host: "<server-managed>".to_string(),
                port: None,
                database_name: "qa_orders".to_string(),
                username: String::new(),
                secret_ref: Some("server-preset://qa-pg".to_string()),
                is_enabled: true,
            }],
            sets: vec![BankVariableSetSpec {
                slug: "global".to_string(),
                name: "Global".to_string(),
                description: String::new(),
                is_builtin: true,
                variables: Vec::new(),
                operations: Vec::new(),
            }],
        },
        scenarios: vec![ScenarioSpec {
            id: "scn-order".to_string(),
            name: "Order Flow".to_string(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: Vec::new(),
            teardown_steps: Vec::new(),
        }],
        load_plans: vec![LoadPlanSpec {
            id: "plan-base".to_string(),
            name: "Base Plan".to_string(),
            scenario_id: "scn-order".to_string(),
            target_env_slug: "staging".to_string(),
            profile: LoadProfileSpec {
                mode: LoadProfileMode::FixedVu,
                max_vus: 10,
                target_rps: None,
                duration_sec: Some(5),
                stages: Vec::new(),
            },
            datasets: Vec::new(),
            sla_rules: Vec::new(),
            push_report_to_server: false,
        }],
        assets_manifest: Vec::new(),
    }
}

#[test]
fn three_way_sync_matrix_and_dual_track_scoping_golden() {
    // 1. Assert all 5 rows of classify_three_way
    assert_eq!(
        classify_three_way(Some("b0"), Some("b0"), Some("b0")),
        (SyncConflictStatus::Unchanged, SyncAction::Skip)
    );
    assert_eq!(
        classify_three_way(Some("b0"), Some("l1"), Some("b0")),
        (SyncConflictStatus::LocalModified, SyncAction::Push)
    );
    assert_eq!(
        classify_three_way(Some("b0"), Some("b0"), Some("r1")),
        (SyncConflictStatus::RemoteModified, SyncAction::Pull)
    );
    assert_eq!(
        classify_three_way(Some("b0"), Some("c1"), Some("c1")),
        (SyncConflictStatus::Converged, SyncAction::UpdateBase)
    );
    assert_eq!(
        classify_three_way(Some("b0"), Some("l1"), Some("r1")),
        (SyncConflictStatus::Conflict, SyncAction::ResolveConflict)
    );

    // Creation / deletion edge pairs
    assert_eq!(
        classify_three_way(None, None, None),
        (SyncConflictStatus::Unchanged, SyncAction::Skip)
    );
    assert_eq!(
        classify_three_way(None, Some("l1"), None),
        (SyncConflictStatus::LocalModified, SyncAction::Push)
    );
    assert_eq!(
        classify_three_way(None, None, Some("r1")),
        (SyncConflictStatus::RemoteModified, SyncAction::Pull)
    );
    assert_eq!(
        classify_three_way(None, Some("c1"), Some("c1")),
        (SyncConflictStatus::Converged, SyncAction::UpdateBase)
    );
    assert_eq!(
        classify_three_way(Some("b0"), Some("l1"), None),
        (SyncConflictStatus::Conflict, SyncAction::ResolveConflict)
    );

    // 2. Dual-track compute_project_sync_plan
    let base = sync_base_project();
    let mut base_hashes = BTreeMap::new();
    base_hashes.insert("dir:/orders".to_string(), canonical_sha256(&"/orders").unwrap());
    base_hashes.insert(
        "env:local-dev".to_string(),
        environment_canonical_sha256(&base.environments[0]).unwrap(),
    );
    base_hashes.insert(
        "env:staging".to_string(),
        environment_canonical_sha256(&base.environments[1]).unwrap(),
    );
    base_hashes.insert(
        "bank_ds:ds-preset-pg".to_string(),
        bank_datasource_canonical_sha256(&base.bank.datasources[0]).unwrap(),
    );
    base_hashes.insert(
        "bank_set:global".to_string(),
        bank_set_canonical_sha256(&base.bank.sets[0]).unwrap(),
    );
    for api in &base.apis {
        let key = format!("api:http:{}:{}", api.method, api.path);
        base_hashes.insert(key, api_canonical_sha256(api).unwrap());
    }
    base_hashes.insert(
        "scenario:scn-order".to_string(),
        scenario_canonical_sha256(&base.scenarios[0]).unwrap(),
    );
    base_hashes.insert(
        "load_plan:plan-base".to_string(),
        load_plan_canonical_sha256(&base.load_plans[0]).unwrap(),
    );

    let mut local = base.clone();
    let mut remote = base.clone();

    local.environments[0].variables[0].default_value = Some("http://127.0.0.1:9999".to_string());
    remote.environments[1].variables[0].default_value =
        Some("https://staging-next.example.com".to_string());

    local.apis[1].name = "Local Edit Updated".to_string();
    remote.apis[2].name = "Remote Edit Updated".to_string();
    local.apis[3].name = "Converged Updated".to_string();
    remote.apis[3].name = "Converged Updated".to_string();
    local.apis[4].name = "Conflict Local".to_string();
    remote.apis[4].name = "Conflict Remote".to_string();

    let plan = compute_project_sync_plan(&base_hashes, &local, &remote, false)
        .expect("compute_project_sync_plan must succeed");

    assert_eq!(plan.skipped_local_envs, vec!["local-dev".to_string()]);
    assert!(
        !plan.items.iter().any(|i| i.entity_key == "env:local-dev"),
        "EnvironmentScope::Local must be excluded when include_local_envs == false"
    );

    let find_item = |key: &str| {
        plan.items
            .iter()
            .find(|item| item.entity_key == key)
            .unwrap_or_else(|| panic!("missing sync item `{key}`"))
    };

    let staging_env = find_item("env:staging");
    assert_eq!(staging_env.kind, SyncEntityKind::Environment);
    assert_eq!(staging_env.status, SyncConflictStatus::RemoteModified);
    assert_eq!(staging_env.action, SyncAction::Pull);

    let bank_ds_item = find_item("bank_ds:ds-preset-pg");
    assert_eq!(bank_ds_item.kind, SyncEntityKind::BankDatasource);
    assert!(bank_ds_item.readonly_server_managed);
    assert_eq!(bank_ds_item.status, SyncConflictStatus::Unchanged);
    assert_eq!(bank_ds_item.action, SyncAction::Skip);

    let bank_set_item = find_item("bank_set:global");
    assert_eq!(bank_set_item.kind, SyncEntityKind::BankSet);
    assert!(!bank_set_item.readonly_server_managed);
    assert_eq!(bank_set_item.status, SyncConflictStatus::Unchanged);
    assert_eq!(bank_set_item.action, SyncAction::Skip);

    assert_eq!(
        (
            find_item("api:http:GET:/unchanged").status,
            find_item("api:http:GET:/unchanged").action
        ),
        (SyncConflictStatus::Unchanged, SyncAction::Skip)
    );
    assert_eq!(
        (
            find_item("api:http:POST:/local-only-edit").status,
            find_item("api:http:POST:/local-only-edit").action
        ),
        (SyncConflictStatus::LocalModified, SyncAction::Push)
    );
    assert_eq!(
        (
            find_item("api:http:PUT:/remote-only-edit").status,
            find_item("api:http:PUT:/remote-only-edit").action
        ),
        (SyncConflictStatus::RemoteModified, SyncAction::Pull)
    );
    assert_eq!(
        (
            find_item("api:http:PATCH:/converged-edit").status,
            find_item("api:http:PATCH:/converged-edit").action
        ),
        (SyncConflictStatus::Converged, SyncAction::UpdateBase)
    );
    let conflict_item = find_item("api:http:DELETE:/conflicted-edit");
    assert_eq!(conflict_item.status, SyncConflictStatus::Conflict);
    assert_eq!(conflict_item.action, SyncAction::ResolveConflict);
    assert_ne!(conflict_item.local_hash, conflict_item.remote_hash);

    assert_eq!(plan.unchanged_count, 6);
    assert_eq!(plan.push_count, 1);
    assert_eq!(plan.pull_count, 2);
    assert_eq!(plan.converged_count, 1);
    assert_eq!(plan.conflict_count, 1);

    // Local env included only when explicitly opted in
    let plan_with_local = compute_project_sync_plan(&base_hashes, &local, &remote, true)
        .expect("sync plan with include_local_envs=true must succeed");
    assert!(plan_with_local.skipped_local_envs.is_empty());
    let local_env_item = plan_with_local
        .items
        .iter()
        .find(|i| i.entity_key == "env:local-dev")
        .expect("local env must appear when include_local_envs == true");
    assert_eq!(local_env_item.status, SyncConflictStatus::LocalModified);
    assert_eq!(local_env_item.action, SyncAction::Push);

    // Scope collision between local and server must refuse silent overwrite
    let mut collision_remote = remote;
    collision_remote.environments[0].scope = EnvironmentScope::Server;
    let scope_err = compute_project_sync_plan(&base_hashes, &local, &collision_remote, false)
        .expect_err("scope mismatch must fail without silent overwrite");
    assert_bilingual_error("env_scope_collision", &scope_err, "protocol.env_scope_collision");
}

#[test]
fn postman_collection_and_environment_converter_golden() {
    let collection_json = json!({
        "info": {
            "name": "Commerce Suite",
            "description": "Orders and GraphQL",
            "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
        },
        "variable": [
            { "key": "baseUrl", "value": "https://sandbox.example.com", "type": "string" },
            { "key": "service_secret", "value": "pm-top-secret-999", "type": "secret" }
        ],
        "event": [
            {
                "listen": "prerequest",
                "script": {
                    "type": "text/javascript",
                    "exec": ["pm.environment.set('traceId', 'trace-123');"]
                }
            }
        ],
        "item": [
            {
                "name": "Orders",
                "item": [
                    {
                        "name": "Admin",
                        "item": [
                            {
                                "name": "Fetch Order",
                                "event": [
                                    {
                                        "listen": "test",
                                        "script": {
                                            "type": "text/javascript",
                                            "exec": [
                                                "pm.test('status 200', function () {",
                                                "  pm.response.to.have.status(200);",
                                                "});"
                                            ]
                                        }
                                    }
                                ],
                                "request": {
                                    "method": "GET",
                                    "url": {
                                        "raw": "{{baseUrl}}/orders/:orderId",
                                        "host": ["{{baseUrl}}"],
                                        "path": ["orders", ":orderId"],
                                        "variable": [{ "key": "orderId", "value": "ord-1" }]
                                    }
                                },
                                "response": [
                                    {
                                        "name": "Order Found",
                                        "code": 200,
                                        "header": [{ "key": "Content-Type", "value": "application/json" }],
                                        "body": "{\"orderId\":\"ord-1\",\"paid\":true}",
                                        "_postman_previewlanguage": "json"
                                    }
                                ]
                            }
                        ]
                    }
                ]
            },
            {
                "name": "Orders GraphQL",
                "request": {
                    "method": "POST",
                    "url": "https://sandbox.example.com/graphql",
                    "body": {
                        "mode": "graphql",
                        "graphql": {
                            "query": "query GetOrder($id: ID!) { order(id: $id) { id } }",
                            "variables": "{\"id\":\"1\"}"
                        }
                    }
                },
                "response": []
            }
        ]
    });

    let report = import_postman_collection(
        &serde_json::to_string(&collection_json).expect("serialize postman collection"),
        &ImportOptions::default(),
    )
    .expect("postman collection import must succeed");

    assert_eq!(report.format, ImportFormat::PostmanCollection);
    assert_project_invariants("postman_import", &report.project);

    assert_eq!(
        report.project.directories,
        vec!["/Orders".to_string(), "/Orders/Admin".to_string()]
    );

    let fetch_order = report
        .project
        .apis
        .iter()
        .find(|api| api.name == "Fetch Order")
        .expect("Fetch Order endpoint");
    assert_eq!(fetch_order.directory_path, "/Orders/Admin");
    assert_eq!(fetch_order.path, "/orders/{orderId}");
    assert_eq!(fetch_order.match_type, MatchType::Template);
    assert_eq!(fetch_order.examples.len(), 1);
    assert_eq!(fetch_order.examples[0].status_code, 200);

    let graphql_api = report
        .project
        .apis
        .iter()
        .find(|api| api.name == "Orders GraphQL")
        .expect("Orders GraphQL endpoint");
    assert_eq!(graphql_api.protocol, ProtocolKind::Graphql);
    assert_eq!(graphql_api.path, "/graphql");

    assert_eq!(report.skipped_scripts.len(), 2);
    assert_eq!(report.stats.skipped_scripts, 2);
    assert!(report
        .skipped_scripts
        .iter()
        .any(|s| s.event == "prerequest" && s.script.contains("pm.environment.set")));
    assert!(report
        .skipped_scripts
        .iter()
        .any(|s| s.event == "test" && s.script.contains("pm.test")));
    assert!(report
        .skipped_scripts
        .iter()
        .all(|s| !s.suggestion_zh.trim().is_empty() && !s.suggestion_en.trim().is_empty()));
    assert!(report.diagnostics.iter().any(|d| {
        d.severity == ImportWarningSeverity::Warning && d.code == "protocol.postman_script_skipped"
    }));

    let col_secret = report.project.environments[0]
        .variables
        .iter()
        .find(|v| v.key == "service_secret")
        .expect("service_secret variable");
    assert!(col_secret.is_secret);
    assert_eq!(col_secret.default_value, None);
    assert!(report.diagnostics.iter().any(|d| {
        d.severity == ImportWarningSeverity::Warning && d.code == "protocol.secret_neutralized"
    }));

    // Postman Environment import with secret neutralization
    let env_json = json!({
        "name": "Prod Mirror",
        "values": [
            { "key": "baseUrl", "value": "https://prod.example.com", "type": "default", "enabled": true },
            { "key": "api_token", "value": "tok-plain-123", "type": "secret", "enabled": true },
            { "key": "db_password", "value": "pw-plain-456", "type": "default", "enabled": true }
        ]
    });
    let (parsed_env, env_diags) = import_postman_environment(
        &serde_json::to_string(&env_json).expect("serialize env"),
        EnvironmentScope::Server,
    )
    .expect("import_postman_environment must succeed");
    assert_eq!(parsed_env.scope, EnvironmentScope::Server);
    for key in ["api_token", "db_password"] {
        let var = parsed_env
            .variables
            .iter()
            .find(|v| v.key == key)
            .expect("secret env var");
        assert!(var.is_secret);
        assert_eq!(var.default_value, None);
    }
    assert!(env_diags
        .iter()
        .any(|d| d.code == "protocol.secret_neutralized"));

    // Export Postman Collection and roundtrip without leaking secrets
    let exported_col = export_postman_collection(&report.project)
        .expect("export_postman_collection must succeed");
    assert!(!exported_col.contains("pm-top-secret-999"));
    let exported_val: Value =
        serde_json::from_str(&exported_col).expect("exported postman must be valid json");
    assert_eq!(
        exported_val["info"]["schema"].as_str(),
        Some("https://schema.getpostman.com/json/collection/latest/collection.json")
    );
    let reimported = import_postman_collection(&exported_col, &ImportOptions::default())
        .expect("re-importing exported postman collection must succeed");
    assert_project_invariants("postman_roundtrip", &reimported.project);
    assert_eq!(reimported.project.apis.len(), report.project.apis.len());
}

#[test]
fn openapi_and_swagger_converter_golden() {
    // 1. OpenAPI 3.0 YAML with cyclic $ref and x-mock-* fidelity
    let openapi_yaml = r##"
openapi: "3.0.3"
info:
  title: Checkout Gateway
  description: OpenAPI YAML with cyclic ref and mock extensions
  version: "1.0.0"
servers:
  - url: https://checkout.example.com/api
paths:
  /tree:
    get:
      tags:
        - tree
      responses:
        "200":
          description: Cyclic tree node
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/TreeNode"
  /orders/{orderId}:
    post:
      tags:
        - orders
      summary: Submit Order
      x-mock-match-type: contains
      x-mock-priority: 77
      x-mock-delay: 85
      x-mock-examples:
        - name: express-hit
          status_code: 201
          match_headers:
            X-Mode: express
          match_mode: any
          response_headers:
            X-Mock: "true"
          response_body:
            accepted: true
          response_format: json
          response_delay: 20
          is_default: true
      responses:
        "201":
          description: Created
        "422":
          description: Validation error
          content:
            application/json:
              example:
                error: invalid_payload
components:
  schemas:
    TreeNode:
      type: object
      properties:
        label:
          type: string
        next:
          $ref: "#/components/schemas/TreeNode"
"##;

    let yaml_report =
        import_openapi(openapi_yaml, &ImportOptions::default()).expect("OpenAPI YAML import");
    assert_eq!(yaml_report.format, ImportFormat::OpenApi);
    assert_project_invariants("openapi_yaml_import", &yaml_report.project);
    assert!(
        yaml_report
            .diagnostics
            .iter()
            .any(|d| d.code == "protocol.openapi_ref_cycle_or_depth"),
        "cyclic $ref must be guarded and emit diagnostic"
    );

    let submit_api = yaml_report
        .project
        .apis
        .iter()
        .find(|a| a.path == "/orders/{orderId}" && a.method == "POST")
        .expect("POST /orders/{orderId}");
    assert_eq!(submit_api.match_type, MatchType::Contains);
    assert_eq!(submit_api.priority, 77);
    assert_eq!(submit_api.examples[0].name, "express-hit");
    assert_eq!(submit_api.examples[0].match_mode, MatchMode::Any);
    assert_eq!(submit_api.examples[0].response_delay, 20);
    assert_eq!(submit_api.examples[1].status_code, 422);
    assert_eq!(submit_api.examples[1].response_delay, 85);

    // Export OpenAPI JSON and YAML and roundtrip both
    let exported_json =
        export_openapi_json(&yaml_report.project).expect("export_openapi_json must succeed");
    let exported_yaml =
        export_openapi_yaml(&yaml_report.project).expect("export_openapi_yaml must succeed");

    for (label, exported) in [
        ("openapi_json_roundtrip", exported_json),
        ("openapi_yaml_roundtrip", exported_yaml),
    ] {
        let reimported = import_openapi(&exported, &ImportOptions::default())
            .unwrap_or_else(|err| panic!("{label}: re-import failed: {err}"));
        assert_project_invariants(label, &reimported.project);
        let roundtrip_submit = reimported
            .project
            .apis
            .iter()
            .find(|a| a.path == "/orders/{orderId}" && a.method == "POST")
            .expect("roundtripped POST /orders/{orderId}");
        assert_eq!(roundtrip_submit.match_type, MatchType::Contains);
        assert_eq!(roundtrip_submit.priority, 77);
        assert_eq!(roundtrip_submit.examples[0].response_delay, 20);
    }

    // 2. OpenAPI 3.0 JSON
    let openapi_json = json!({
        "openapi": "3.0.3",
        "info": { "title": "Inventory JSON", "version": "1.0.0" },
        "paths": {
            "/inventory/{sku}": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Stock item",
                            "content": {
                                "application/json": {
                                    "example": { "sku": "SKU-1", "qty": 42 }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
    .to_string();
    let json_report =
        import_openapi(&openapi_json, &ImportOptions::default()).expect("OpenAPI JSON import");
    assert_project_invariants("openapi_json_import", &json_report.project);
    assert_eq!(json_report.project.apis[0].match_type, MatchType::Template);

    // 3. Swagger 2.0 JSON
    let swagger_json = json!({
        "swagger": "2.0",
        "info": { "title": "Legacy Billing", "version": "1.0.0" },
        "host": "billing.example.com",
        "schemes": ["https"],
        "basePath": "/billing",
        "produces": ["application/json"],
        "paths": {
            "/invoices": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Invoices",
                            "schema": { "$ref": "#/definitions/Invoice" }
                        }
                    }
                }
            }
        },
        "definitions": {
            "Invoice": {
                "type": "object",
                "properties": {
                    "invoice_no": { "type": "string" },
                    "total_cents": { "type": "integer" }
                }
            }
        }
    })
    .to_string();
    let swagger_report =
        import_openapi(&swagger_json, &ImportOptions::default()).expect("Swagger 2.0 import");
    assert_project_invariants("swagger_import", &swagger_report.project);
    assert_eq!(
        swagger_report.project.environments[0].variables[0]
            .default_value
            .as_deref(),
        Some("https://billing.example.com/billing")
    );
}

#[test]
fn curl_converter_golden() {
    // 1. POSIX quoting ($'...', line continuations, escaped quotes) + -u user:secret masking
    let post_cmd = concat!(
        "curl -X POST \\\n",
        "  -u alice:supersecret-pw \\\n",
        "  -H $'X-Ansi: line1\\t\\x41' \\\n",
        "  -H 'Content-Type: application/json' \\\n",
        "  -d '{\"customer\":\"O'\\''Reilly\"}' \\\n",
        "  'https://api.example.com/orders/create?dry=true'"
    );

    let parsed_post = parse_curl(post_cmd).expect("parse_curl must parse POSIX quoting");
    assert_eq!(parsed_post.method, "POST");
    assert_eq!(parsed_post.path, "/orders/create");
    assert_eq!(parsed_post.query.get("dry").map(String::as_str), Some("true"));
    assert_eq!(
        parsed_post.headers.get("X-Ansi").map(String::as_str),
        Some("line1\tA")
    );
    assert_eq!(
        parsed_post.headers.get("Authorization").map(String::as_str),
        Some("Basic ${vars.BASIC_AUTH}")
    );
    assert!(!serde_json::to_string(&parsed_post)
        .unwrap()
        .contains("supersecret-pw"));

    let post_report = import_curl(post_cmd, &ImportOptions::default())
        .expect("import_curl must succeed with neutralized -u credentials");
    assert_eq!(post_report.format, ImportFormat::Curl);
    assert_project_invariants("curl_post_import", &post_report.project);
    assert!(post_report.diagnostics.iter().any(|d| {
        d.severity == ImportWarningSeverity::Warning && d.code == "protocol.secret_neutralized"
    }));
    let exported_native = export_native_json(&post_report.project, false).unwrap();
    assert!(!exported_native.contains("supersecret-pw"));

    // 2. -G query expansion
    let get_cmd = concat!(
        "curl -G \\\n",
        "  --data-urlencode 'q=hello world' \\\n",
        "  --data-urlencode 'tag=a&b' \\\n",
        "  'https://api.example.com/orders/search'"
    );
    let parsed_get = parse_curl(get_cmd).expect("parse_curl -G must succeed");
    assert_eq!(parsed_get.method, "GET");
    assert_eq!(parsed_get.body_text, None);
    assert_eq!(
        parsed_get.query.get("q").map(String::as_str),
        Some("hello world")
    );
    assert_eq!(parsed_get.query.get("tag").map(String::as_str), Some("a&b"));

    let get_report =
        import_curl(get_cmd, &ImportOptions::default()).expect("import_curl -G must succeed");
    assert_project_invariants("curl_get_import", &get_report.project);

    // 3. export_api_to_curl roundtrip
    let exported_curl =
        export_api_to_curl(&post_report.project.apis[0], "https://api.example.com");
    assert!(!exported_curl.contains("supersecret-pw"));
    let reparsed = parse_curl(&exported_curl).expect("exported cURL must reparse cleanly");
    assert_eq!(reparsed.method, "POST");
    assert_eq!(reparsed.path, "/orders/create");
    assert_eq!(reparsed.query.get("dry").map(String::as_str), Some("true"));
    assert_eq!(
        reparsed.body_text.as_deref(),
        Some(r#"{"customer":"O'Reilly"}"#)
    );
}

#[test]
fn har_converter_golden() {
    let har_json = json!({
        "log": {
            "entries": [
                {
                    "request": { "method": "GET", "url": "https://app.example.com/static/app.js" },
                    "response": { "status": 200, "content": { "mimeType": "application/javascript", "text": "console.log(1)" } }
                },
                {
                    "request": { "method": "GET", "url": "https://app.example.com/static/site.css" },
                    "response": { "status": 200, "content": { "mimeType": "text/css", "text": "body{}" } }
                },
                {
                    "request": { "method": "GET", "url": "https://app.example.com/img/banner.png" },
                    "response": { "status": 200, "content": { "mimeType": "image/png", "text": "" } }
                },
                {
                    "request": { "method": "GET", "url": "https://app.example.com/fonts/font.woff2" },
                    "response": { "status": 200, "content": { "mimeType": "font/woff2", "text": "" } }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/orders/detail?id=1",
                        "queryString": [{ "name": "id", "value": "1" }],
                        "headers": [
                            { "name": "Authorization", "value": "Bearer har-secret-token" },
                            { "name": "Cookie", "value": "sid=secret-cookie" },
                            { "name": "X-Trace", "value": "tr-1" }
                        ]
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            { "name": "Set-Cookie", "value": "sid=new-secret; HttpOnly" },
                            { "name": "Content-Type", "value": "application/json" }
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "encoding": "base64",
                            "text": "eyJvayI6dHJ1ZX0="
                        }
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/orders/detail?id=99",
                        "queryString": [{ "name": "id", "value": "99" }],
                        "headers": []
                    },
                    "response": {
                        "status": 404,
                        "headers": [{ "name": "Content-Type", "value": "application/json" }],
                        "content": {
                            "mimeType": "application/json",
                            "text": "{\"error\":\"not_found\"}"
                        }
                    }
                }
            ]
        }
    })
    .to_string();

    let report = import_har(&har_json, &ImportOptions::default()).expect("HAR import must succeed");
    assert_eq!(report.format, ImportFormat::Har);
    assert_project_invariants("har_import", &report.project);

    assert_eq!(report.stats.skipped_items, 4);
    assert_eq!(report.stats.apis, 1);
    assert_eq!(report.stats.examples, 2);

    let api = &report.project.apis[0];
    assert_eq!(api.method, "GET");
    assert_eq!(api.path, "/orders/detail");
    assert!(api.examples.iter().all(|ex| ex.is_recorded));
    assert_eq!(api.examples[0].response_body, r#"{"ok":true}"#);
    assert_eq!(api.examples[0].response_format, "json");
    assert!(!api.examples[0].match_headers.contains_key("Authorization"));
    assert!(!api.examples[0].match_headers.contains_key("Cookie"));
    assert_eq!(
        api.examples[0].match_headers.get("X-Trace"),
        Some(&json!("tr-1"))
    );
    assert!(!api.examples[0].response_headers.contains_key("Set-Cookie"));
    assert_eq!(api.examples[1].status_code, 404);

    assert!(
        report
            .diagnostics
            .iter()
            .filter(|d| {
                d.severity == ImportWarningSeverity::Warning
                    && d.code == "protocol.secret_neutralized"
            })
            .count()
            >= 3
    );

    let native = export_native_json(&report.project, false).unwrap();
    assert!(!native.contains("har-secret-token"));
    assert!(!native.contains("secret-cookie"));
    assert!(!native.contains("new-secret"));
}

#[test]
fn proto_converter_golden() {
    let proto_src = r#"
syntax = "proto3";
package payments.ledger;

enum LedgerState {
  LEDGER_STATE_UNSPECIFIED = 0;
  LEDGER_STATE_SETTLED = 1;
}

message EntryRequest {
  string account_id = 1;
  int64 amount_cents = 2;
}

message EntryReply {
  string receipt_id = 1;
  LedgerState state = 2;
  bool settled = 3;
}

service LedgerService {
  rpc PostEntry (EntryRequest) returns (EntryReply);
  rpc TailEntries (EntryRequest) returns (stream EntryReply);
  rpc BatchEntries (stream EntryRequest) returns (EntryReply);
  rpc StreamLedger (stream EntryRequest) returns (stream EntryReply);
}
"#;

    let report = import_proto(proto_src, &ImportOptions::default()).expect("proto import");
    assert_eq!(report.format, ImportFormat::Proto);
    assert_project_invariants("proto_import", &report.project);

    assert_eq!(report.project.assets_manifest.len(), 1);
    let asset = &report.project.assets_manifest[0];
    assert_eq!(asset.kind, AssetKind::Proto);
    assert_hex_sha256("proto_asset_manifest", &asset.sha256);
    assert_eq!(asset.size_bytes, proto_src.len() as u64);

    let call_types: Vec<(&str, GrpcCallType)> = report
        .project
        .apis
        .iter()
        .map(|api| {
            assert_eq!(api.protocol, ProtocolKind::Grpc);
            let grpc = api.grpc.as_ref().expect("grpc spec");
            assert_eq!(grpc.proto_asset_key, asset.asset_key);
            (grpc.method_name.as_str(), grpc.call_type)
        })
        .collect();
    assert_eq!(
        call_types,
        vec![
            ("PostEntry", GrpcCallType::Unary),
            ("TailEntries", GrpcCallType::ServerStreaming),
            ("BatchEntries", GrpcCallType::ClientStreaming),
            ("StreamLedger", GrpcCallType::BidiStreaming),
        ]
    );

    let stub = &report.project.apis[0].examples[0];
    assert_eq!(stub.response_format, "json");
    let synthesized: Value =
        serde_json::from_str(&stub.response_body).expect("synthesized JSON stub");
    assert!(synthesized["receipt_id"].is_string());
    assert_eq!(synthesized["state"], json!("LEDGER_STATE_UNSPECIFIED"));
    assert!(synthesized["settled"].is_boolean());

    let exported_proto = export_proto(&report.project).expect("export_proto must succeed");
    let reimported = import_proto(&exported_proto, &ImportOptions::default())
        .expect("re-importing exported .proto must succeed");
    assert_project_invariants("proto_roundtrip", &reimported.project);
    let roundtrip_types: Vec<GrpcCallType> = reimported
        .project
        .apis
        .iter()
        .map(|api| api.grpc.as_ref().unwrap().call_type)
        .collect();
    assert_eq!(
        roundtrip_types,
        vec![
            GrpcCallType::Unary,
            GrpcCallType::ServerStreaming,
            GrpcCallType::ClientStreaming,
            GrpcCallType::BidiStreaming,
        ]
    );
}

#[test]
fn import_auto_all_six_formats_and_jmx_rejection_golden() {
    let opts = ImportOptions::default();

    let native_json = export_native_json(&sync_base_project(), false).unwrap();
    let postman_json = json!({
        "info": {
            "name": "Auto Postman",
            "schema": "https://schema.getpostman.com/json/collection/latest/collection.json"
        },
        "item": [{
            "name": "Ping",
            "request": { "method": "GET", "url": "https://api.example.com/ping" }
        }]
    })
    .to_string();
    let openapi_yaml = "openapi: 3.0.3\ninfo:\n  title: Auto OpenAPI\npaths:\n  /ping:\n    get:\n      responses:\n        '200':\n          description: ok\n";
    let curl_cmd = "curl https://api.example.com/ping";
    let har_json = json!({
        "log": {
            "entries": [{
                "request": { "method": "GET", "url": "https://api.example.com/ping", "headers": [] },
                "response": { "status": 200, "headers": [], "content": { "mimeType": "application/json", "text": "{}" } }
            }]
        }
    })
    .to_string();
    let proto_src = "syntax = \"proto3\";\npackage auto.ping;\nmessage PingReq {}\nservice PingService { rpc Ping (PingReq) returns (PingReq); }\n";
    let websocat_cmd = "websocat 'ws://localhost:5173/ws/ping'";

    let samples: [(&str, &str, ImportFormat); 7] = [
        ("native", &native_json, ImportFormat::Native),
        ("postman", &postman_json, ImportFormat::PostmanCollection),
        ("openapi", openapi_yaml, ImportFormat::OpenApi),
        ("curl", curl_cmd, ImportFormat::Curl),
        ("har", &har_json, ImportFormat::Har),
        ("proto", proto_src, ImportFormat::Proto),
        ("websocat", websocat_cmd, ImportFormat::Websocat),
    ];

    for (label, payload, expected_format) in samples {
        let detected = detect_import_format(payload)
            .unwrap_or_else(|err| panic!("{label}: detect_import_format failed: {err}"));
        assert_eq!(detected, expected_format, "{label}: detected format mismatch");

        let report = import_auto(payload, &opts)
            .unwrap_or_else(|err| panic!("{label}: import_auto failed: {err}"));
        assert_eq!(report.format, expected_format, "{label}: import_auto format mismatch");
        assert_project_invariants(&format!("import_auto:{label}"), &report.project);
    }

    let jmx_payload = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<jmeterTestPlan properties=\"5.0\"><hashTree/></jmeterTestPlan>";
    assert_bilingual_error(
        "jmx_detect",
        &detect_import_format(jmx_payload).expect_err("detect_import_format must reject JMX"),
        "protocol.unsupported_format_jmx",
    );
    assert_bilingual_error(
        "jmx_import_auto",
        &import_auto(jmx_payload, &opts).expect_err("import_auto must reject JMX"),
        "protocol.unsupported_format_jmx",
    );
    assert_bilingual_error(
        "jmx_import_native",
        &import_native_json(jmx_payload).expect_err("import_native_json must reject JMX"),
        "protocol.unsupported_format_jmx",
    );
}

#[test]
fn http_call_extended_and_personal_space_roundtrip_golden() {
    let op = BankOperationSpec {
        key: "fetch_session_token".to_owned(),
        name: "Fetch Session Token".to_owned(),
        op_type: BankOperationType::HttpCall,
        datasource_key: String::new(),
        sql_text: None,
        redis_command: None,
        redis_args: None,
        http_config: Some(BankHttpConfigSpec {
            method: "POST".to_owned(),
            url: "${env.AUTH_BASE}/oauth/token".to_owned(),
            query: BTreeMap::from([
                ("scope".to_owned(), "read write".to_owned()),
                ("tenant".to_owned(), "acme".to_owned()),
            ]),
            headers: BTreeMap::from([
                ("X-Client".to_owned(), "simmock-core".to_owned()),
                ("Accept".to_owned(), "application/json".to_owned()),
            ]),
            body_format: Some("urlencoded".to_owned()),
            body: Some("{\"fallback\":true}".to_owned()),
            form_data: vec![BankHttpFormFieldSpec {
                key: "note".to_owned(),
                value: "golden".to_owned(),
                enabled: true,
                is_file: false,
                file_path: None,
            }],
            urlencoded: BTreeMap::from([
                ("grant_type".to_owned(), "client_credentials".to_owned()),
                ("audience".to_owned(), "orders".to_owned()),
            ]),
            timeout_ms: Some(15_000),
            follow_redirects: true,
        }),
        timeout_ms: 15_000,
        max_rows: None,
        is_write: false,
        capture_rules: vec![CaptureRuleSpec {
            var: "token".to_owned(),
            path: "$.access_token".to_owned(),
            regex: Some(r"^(tok_[a-z0-9]+)$".to_owned()),
            target_set_slug: Some("uat".to_owned()),
        }],
    };

    let op_json = serde_json::to_string(&op).expect("serialize extended BankOperationSpec");
    let op_val: Value = serde_json::from_str(&op_json).expect("parse serialized op JSON");
    assert_eq!(op_val["http_config"]["query"]["tenant"], json!("acme"));
    assert_eq!(op_val["http_config"]["body_format"], json!("urlencoded"));
    assert_eq!(op_val["http_config"]["form_data"][0]["key"], json!("note"));
    assert_eq!(
        op_val["http_config"]["urlencoded"]["grant_type"],
        json!("client_credentials")
    );
    assert_eq!(op_val["http_config"]["timeout_ms"], json!(15_000));
    assert_eq!(op_val["http_config"]["follow_redirects"], json!(true));
    let op_roundtrip: BankOperationSpec =
        serde_json::from_str(&op_json).expect("deserialize extended BankOperationSpec");
    assert_eq!(op_roundtrip, op, "extended HttpCall roundtrip must preserve every field");

    let saved_req = SavedRequestSpec {
        id: "req-multi-proto".to_owned(),
        folder_path: "/protocols".to_owned(),
        protocol: ProtocolKind::Graphql,
        method: "POST".to_owned(),
        url: "${env.API_BASE}/graphql".to_owned(),
        name: "Multi-Protocol Request".to_owned(),
        description: "Preserves non-HTTP fields across personal space sync".to_owned(),
        headers: BTreeMap::from([("Content-Type".to_owned(), "application/json".to_owned())]),
        query: BTreeMap::from([("trace".to_owned(), "enabled".to_owned())]),
        body_mode: "graphql".to_owned(),
        body: Some("{\"query\":\"{ ping }\"}".to_owned()),
        binary_file_path: Some("/local/device/sample.bin".to_owned()),
        graphql_query: Some("query FetchOrder($id: ID!) { order(id: $id) { id status } }".to_owned()),
        graphql_variables: Some(json!({ "id": "ord-42" })),
        grpc_message_json: Some("{\"order_id\":\"ord-42\"}".to_owned()),
        grpc_metadata: BTreeMap::from([("x-grpc-tenant".to_owned(), "acme".to_owned())]),
        ws_send_text: Some("{\"event\":\"subscribe\",\"channel\":\"orders\"}".to_owned()),
        multipart_fields: vec![json!({ "key": "meta", "value": "golden", "enabled": true })],
        path_params: BTreeMap::from([("orderId".to_owned(), "ord-42".to_owned())]),
        extract_rules: vec![json!({ "var": "order_status", "path": "$.data.order.status" })],
        settings: Some(json!({ "timeout_ms": 8000, "follow_redirects": false })),
        auth: RequestAuthSpec {
            kind: RequestAuthKind::Bearer,
            token: Some("${vars.uat.token}".to_owned()),
            username: None,
            password: None,
            api_key_name: None,
            api_key_value: None,
            api_key_in: None,
        },
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        assertions: Vec::new(),
        sort_order: 3,
    };

    let envelope = PersonalSpaceEnvelope {
        requests: vec![saved_req.clone()],
        environments: vec![sync_sample_env(
            "personal-uat",
            EnvironmentScope::Server,
            "https://uat.example.com",
        )],
        bank: BankSpec {
            datasources: Vec::new(),
            sets: vec![BankVariableSetSpec {
                slug: "uat".to_owned(),
                name: "UAT".to_owned(),
                description: "UAT credentials metadata".to_owned(),
                is_builtin: false,
                variables: Vec::new(),
                operations: vec![op],
            }],
        },
        updated_at: "2026-12-28T00:00:00Z".to_owned(),
    };

    let env_json =
        serde_json::to_string(&envelope).expect("serialize PersonalSpaceEnvelope");
    let env_val: Value = serde_json::from_str(&env_json).expect("parse serialized envelope JSON");
    let req_val = &env_val["requests"][0];
    for field in [
        "graphql_query",
        "graphql_variables",
        "grpc_message_json",
        "grpc_metadata",
        "ws_send_text",
        "multipart_fields",
        "path_params",
        "extract_rules",
        "settings",
    ] {
        assert!(
            req_val.get(field).is_some_and(|v| !v.is_null()),
            "serialized SavedRequestSpec must retain `{field}`"
        );
    }

    let env_roundtrip: PersonalSpaceEnvelope =
        serde_json::from_str(&env_json).expect("deserialize PersonalSpaceEnvelope");
    assert_eq!(
        env_roundtrip, envelope,
        "PersonalSpaceEnvelope roundtrip must lose zero fields"
    );

    let hash_first =
        saved_request_canonical_sha256(&saved_req).expect("saved_request_canonical_sha256");
    let hash_second =
        saved_request_canonical_sha256(&saved_req).expect("repeat saved_request_canonical_sha256");
    let hash_roundtrip = saved_request_canonical_sha256(&env_roundtrip.requests[0])
        .expect("roundtrip saved_request_canonical_sha256");
    assert_hex_sha256("saved_request_canonical", &hash_first);
    assert_eq!(hash_first, hash_second, "canonical hash must be deterministic");
    assert_eq!(hash_first, hash_roundtrip, "canonical hash must survive JSON roundtrip");

    // Device-local binary_file_path must not alter canonical hash.
    let mut moved_local_file = saved_req.clone();
    moved_local_file.binary_file_path = Some("/other/machine/sample.bin".to_owned());
    assert_eq!(
        saved_request_canonical_sha256(&moved_local_file).unwrap(),
        hash_first,
        "binary_file_path must be excluded from saved_request_canonical_sha256"
    );

    // Non-HTTP protocol fields MUST participate in canonical hash.
    let mut edited_gql = saved_req;
    edited_gql.graphql_query = Some("query FetchOrder($id: ID!) { order(id: $id) { id } }".to_owned());
    assert_ne!(
        saved_request_canonical_sha256(&edited_gql).unwrap(),
        hash_first,
        "editing graphql_query must alter saved_request_canonical_sha256"
    );
}

#[test]
fn bank_set_canonical_hash_and_personal_three_way_golden() {
    let bank_set = BankVariableSetSpec {
        slug: "uat_auth".to_owned(),
        name: "UAT Auth".to_owned(),
        description: "Shared UAT authentication variable set".to_owned(),
        is_builtin: false,
        variables: vec![BankVariableSpec {
            key: "token".to_owned(),
            name: "token".to_owned(),
            value: None,
            is_secret: true,
            source: "extracted".to_owned(),
            description: Some("Session bearer token".to_owned()),
        }],
        operations: vec![BankOperationSpec {
            key: "refresh".to_owned(),
            name: "Refresh Token".to_owned(),
            op_type: BankOperationType::HttpCall,
            datasource_key: String::new(),
            sql_text: None,
            redis_command: None,
            redis_args: None,
            http_config: Some(BankHttpConfigSpec {
                method: "POST".to_owned(),
                url: "${env.AUTH_BASE}/refresh".to_owned(),
                query: BTreeMap::from([("mode".to_owned(), "silent".to_owned())]),
                headers: BTreeMap::new(),
                body_format: Some("urlencoded".to_owned()),
                body: None,
                form_data: Vec::new(),
                urlencoded: BTreeMap::from([("grant_type".to_owned(), "refresh_token".to_owned())]),
                timeout_ms: Some(10_000),
                follow_redirects: false,
            }),
            timeout_ms: 10_000,
            max_rows: None,
            is_write: false,
            capture_rules: Vec::new(),
        }],
    };

    let set_hash_a = bank_set_canonical_sha256(&bank_set).expect("bank_set_canonical_sha256");
    let set_hash_b =
        bank_set_canonical_sha256(&bank_set).expect("repeat bank_set_canonical_sha256");
    assert_hex_sha256("bank_set_canonical", &set_hash_a);
    assert_eq!(set_hash_a, set_hash_b, "bank_set hash must be stable and idempotent");

    let roundtrip_set: BankVariableSetSpec =
        serde_json::from_str(&serde_json::to_string(&bank_set).unwrap()).unwrap();
    assert_eq!(
        bank_set_canonical_sha256(&roundtrip_set).unwrap(),
        set_hash_a,
        "bank_set hash must survive JSON roundtrip"
    );

    let mut desc_changed = bank_set.clone();
    desc_changed.description = "Updated UAT authentication variable set".to_owned();
    assert_ne!(
        bank_set_canonical_sha256(&desc_changed).unwrap(),
        set_hash_a,
        "changing BankVariableSetSpec.description must change bank_set_canonical_sha256"
    );

    // Verify `bank_ds:<key>` and `bank_set:<slug>` entity key conventions in personal sync plan.
    let space = PersonalSpaceEnvelope {
        requests: Vec::new(),
        environments: Vec::new(),
        bank: BankSpec {
            datasources: vec![DataSourceSpec {
                key: "ds-qa-pg".to_owned(),
                name: "QA PG".to_owned(),
                scope: EnvironmentScope::Server,
                managed_by_server: true,
                db_type: DataSourceType::Postgres,
                host: "<server-managed>".to_owned(),
                port: None,
                database_name: "qa_db".to_owned(),
                username: String::new(),
                secret_ref: Some("server-preset://qa-pg".to_owned()),
                is_enabled: true,
            }],
            sets: vec![bank_set],
        },
        updated_at: "2026-12-28T00:00:00Z".to_owned(),
    };
    let base_hashes = BTreeMap::from([
        (
            "bank_ds:ds-qa-pg".to_owned(),
            bank_datasource_canonical_sha256(&space.bank.datasources[0]).unwrap(),
        ),
        ("bank_set:uat_auth".to_owned(), set_hash_a.clone()),
    ]);
    let plan = compute_personal_sync_plan(&base_hashes, &space, &space)
        .expect("compute_personal_sync_plan must succeed");
    let ds_item = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_ds:ds-qa-pg")
        .expect("expected bank_ds:<key> entity key");
    assert_eq!(ds_item.kind, SyncEntityKind::BankDatasource);
    assert!(ds_item.readonly_server_managed);
    assert_eq!(ds_item.status, SyncConflictStatus::Unchanged);
    assert_eq!(ds_item.action, SyncAction::Skip);

    let set_item = plan
        .items
        .iter()
        .find(|i| i.entity_key == "bank_set:uat_auth")
        .expect("expected bank_set:<slug> entity key");
    assert_eq!(set_item.kind, SyncEntityKind::BankSet);
    assert!(!set_item.readonly_server_managed);
    assert_eq!(set_item.status, SyncConflictStatus::Unchanged);
    assert_eq!(set_item.action, SyncAction::Skip);

    // Verify full `plan_personal_three_way_actions` matrix including tombstones.
    let merge_input = PersonalMergeInput {
        base: BTreeMap::from([
            ("bank_set:unchanged".to_owned(), "b0".to_owned()),
            ("bank_set:converged".to_owned(), "b0".to_owned()),
            ("bank_set:remote_edit".to_owned(), "b0".to_owned()),
            ("bank_set:local_edit".to_owned(), "b0".to_owned()),
            ("bank_set:conflict".to_owned(), "b0".to_owned()),
            ("bank_set:remote_tombstone_clean".to_owned(), "b0".to_owned()),
            ("bank_set:remote_tombstone_dirty".to_owned(), "b0".to_owned()),
            ("bank_set:remote_tombstone_both_absent".to_owned(), "b0".to_owned()),
        ]),
        local: BTreeMap::from([
            ("bank_set:unchanged".to_owned(), "b0".to_owned()),
            ("bank_set:converged".to_owned(), "c1".to_owned()),
            ("bank_set:remote_edit".to_owned(), "b0".to_owned()),
            ("bank_set:local_edit".to_owned(), "l1".to_owned()),
            ("bank_set:conflict".to_owned(), "l1".to_owned()),
            ("bank_set:remote_tombstone_clean".to_owned(), "b0".to_owned()),
            ("bank_set:remote_tombstone_dirty".to_owned(), "l1".to_owned()),
            ("bank_set:local_added".to_owned(), "la".to_owned()),
            ("bank_set:remote_tombstone_local_added".to_owned(), "la".to_owned()),
        ]),
        remote: BTreeMap::from([
            ("bank_set:unchanged".to_owned(), "b0".to_owned()),
            ("bank_set:converged".to_owned(), "c1".to_owned()),
            ("bank_set:remote_edit".to_owned(), "r1".to_owned()),
            ("bank_set:local_edit".to_owned(), "b0".to_owned()),
            ("bank_set:conflict".to_owned(), "r1".to_owned()),
            ("bank_set:remote_added".to_owned(), "ra".to_owned()),
        ]),
        remote_deleted: BTreeSet::from([
            "bank_set:remote_tombstone_clean".to_owned(),
            "bank_set:remote_tombstone_dirty".to_owned(),
            "bank_set:remote_tombstone_both_absent".to_owned(),
            "bank_set:remote_tombstone_local_added".to_owned(),
        ]),
    };

    let actions = plan_personal_three_way_actions(&merge_input);
    assert_eq!(actions["bank_set:unchanged"], PersonalMergeAction::Skip);
    assert_eq!(actions["bank_set:converged"], PersonalMergeAction::Skip);
    assert_eq!(actions["bank_set:remote_edit"], PersonalMergeAction::TakeRemote);
    assert_eq!(actions["bank_set:local_edit"], PersonalMergeAction::TakeLocal);
    assert_eq!(actions["bank_set:conflict"], PersonalMergeAction::NeedsResolution);
    assert_eq!(
        actions["bank_set:remote_tombstone_clean"],
        PersonalMergeAction::TakeRemote
    );
    assert_eq!(
        actions["bank_set:remote_tombstone_dirty"],
        PersonalMergeAction::NeedsResolution
    );
    assert_eq!(
        actions["bank_set:remote_tombstone_both_absent"],
        PersonalMergeAction::Skip
    );
    assert_eq!(actions["bank_set:local_added"], PersonalMergeAction::TakeLocal);
    assert_eq!(actions["bank_set:remote_added"], PersonalMergeAction::TakeRemote);
    assert_eq!(
        actions["bank_set:remote_tombstone_local_added"],
        PersonalMergeAction::NeedsResolution
    );
}
