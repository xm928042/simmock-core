use std::convert::Infallible;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde_json::{json, Value};
use simmock_protocol::SimMockProjectEnvelope;
use simmock_runner::{
    MockServerConfig, MockServerHandle, RunnerHttpClient, RunnerHttpRequest, WorkSlice,
};
use simmock_template::{DesktopLocalPolicy, OutboundCaller};
use tokio::net::TcpListener;

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempPathGuard(PathBuf);

impl TempPathGuard {
    fn new(name: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "simmock_cli_smoke_{}_{}_{}",
            std::process::id(),
            seq,
            name
        ));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = fs::remove_file(&self.0);
        }
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child still owned")
    }

    fn take(&mut self) -> Child {
        self.0.take().expect("child still owned")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_simmock-cli")
}

fn valid_project_json() -> &'static str {
    r#"{
  "format": "simmock-project",
  "exported_at": "2026-12-04T05:00:00Z",
  "project": {
    "code": "smoke-project",
    "name": "Smoke Project",
    "description": "CLI validation smoke fixture",
    "faker_locale": "zh_CN",
    "base_path": "",
    "default_port": 9001,
    "global_headers": {},
    "upstream_proxy": {
      "enabled": false,
      "target_env_slug": "",
      "record_on_miss": false
    }
  },
  "directories": ["/users"],
  "environments": [
    {
      "slug": "local-dev",
      "name": "Local Dev",
      "scope": "local",
      "is_default": true,
      "variables": [
        {
          "key": "BASE_URL",
          "default_value": "http://127.0.0.1:9001",
          "is_secret": false,
          "description": ""
        },
        {
          "key": "API_TOKEN",
          "default_value": null,
          "is_secret": true,
          "description": "OS keychain"
        }
      ]
    }
  ],
  "apis": [],
  "bank": {
    "variables": [],
    "datasources": []
  },
  "scenarios": [],
  "load_plans": [],
  "assets_manifest": []
}"#
}

fn secret_leaking_project_json() -> &'static str {
    r#"{
  "format": "simmock-project",
  "exported_at": "2026-12-04T05:00:00Z",
  "project": {
    "code": "leaking-project",
    "name": "Leaking Project",
    "description": "",
    "faker_locale": "en_US",
    "base_path": "",
    "default_port": 9001,
    "global_headers": {},
    "upstream_proxy": {
      "enabled": false,
      "target_env_slug": "",
      "record_on_miss": false
    }
  },
  "directories": [],
  "environments": [
    {
      "slug": "local-dev",
      "name": "Local Dev",
      "scope": "local",
      "is_default": true,
      "variables": [
        {
          "key": "API_TOKEN",
          "default_value": "plaintext-secret",
          "is_secret": true,
          "description": ""
        }
      ]
    }
  ],
  "apis": [],
  "bank": {
    "variables": [],
    "datasources": []
  },
  "scenarios": [],
  "load_plans": [],
  "assets_manifest": []
}"#
}

fn runtime_fixture_envelope(base_url: &str) -> SimMockProjectEnvelope {
    let raw = json!({
        "format": "simmock-project",
        "exported_at": "2026-12-05T00:00:00Z",
        "project": {
            "code": "cli-runtime-demo",
            "name": "CLI Runtime Demo",
            "description": "End-to-end CLI runtime fixture",
            "faker_locale": "zh_CN",
            "base_path": "",
            "default_port": 9001,
            "global_headers": {},
            "upstream_proxy": {
                "enabled": false,
                "target_env_slug": "",
                "record_on_miss": false
            }
        },
        "directories": ["/api"],
        "environments": [
            {
                "slug": "local-mock",
                "name": "Local Mock",
                "scope": "local",
                "is_default": true,
                "variables": [
                    {
                        "key": "BASE_URL",
                        "default_value": base_url,
                        "is_secret": false,
                        "description": ""
                    }
                ]
            },
            {
                "slug": "remote-prod",
                "name": "Remote Target",
                "scope": "server",
                "is_default": false,
                "variables": [
                    {
                        "key": "BASE_URL",
                        "default_value": "https://api.example.internal",
                        "is_secret": false,
                        "description": ""
                    }
                ]
            }
        ],
        "apis": [
            {
                "protocol": "http",
                "directory_path": "/api",
                "method": "GET",
                "path": "/ping",
                "match_type": "exact",
                "priority": 0,
                "name": "Ping",
                "description": "",
                "sort_order": 0,
                "examples": [
                    {
                        "name": "ok",
                        "status_code": 200,
                        "response_headers": { "content-type": "application/json" },
                        "response_body": "{\"ok\":true,\"source\":\"simmock\"}",
                        "response_format": "json",
                        "is_default": true
                    }
                ]
            },
            {
                "protocol": "http",
                "directory_path": "/api",
                "method": "GET",
                "path": "/err",
                "match_type": "exact",
                "priority": 0,
                "name": "Err",
                "description": "",
                "sort_order": 1,
                "examples": [
                    {
                        "name": "fail",
                        "status_code": 500,
                        "response_headers": { "content-type": "application/json" },
                        "response_body": "{\"ok\":false}",
                        "response_format": "json",
                        "is_default": true
                    }
                ]
            }
        ],
        "bank": { "datasources": [], "variables": [], "operations": [] },
        "scenarios": [
            {
                "id": "scn-ping-pass",
                "name": "Ping Pass Scenario",
                "description": "",
                "variables": {},
                "setup_steps": [
                    {
                        "id": "setup-init",
                        "kind": "set_var",
                        "var_name": "stage_tag",
                        "value": "ready"
                    }
                ],
                "main_steps": [
                    {
                        "id": "call-ping",
                        "kind": "api_call",
                        "api_key": "GET:/ping",
                        "extract": [
                            { "var": "ping_source", "source": "jsonpath", "expr": "$.source" }
                        ],
                        "assertions": [
                            { "target": "status", "operator": "equalTo", "expected": 200 },
                            { "target": "jsonpath:$.ok", "operator": "equalTo", "expected": true }
                        ]
                    }
                ],
                "teardown_steps": [
                    {
                        "id": "teardown-clean",
                        "kind": "set_var",
                        "var_name": "cleaned",
                        "value": true
                    }
                ]
            },
            {
                "id": "scn-ping-fail",
                "name": "Ping Fail Scenario",
                "description": "",
                "variables": {},
                "setup_steps": [],
                "main_steps": [
                    {
                        "id": "call-ping-bad-assert",
                        "kind": "api_call",
                        "api_key": "GET:/ping",
                        "assertions": [
                            { "target": "status", "operator": "equalTo", "expected": 201 }
                        ]
                    }
                ],
                "teardown_steps": []
            },
            {
                "id": "scn-err",
                "name": "Error Scenario",
                "description": "",
                "variables": {},
                "setup_steps": [],
                "main_steps": [
                    {
                        "id": "call-err",
                        "kind": "api_call",
                        "api_key": "GET:/err",
                        "assertions": [
                            { "target": "status", "operator": "equalTo", "expected": 200 }
                        ]
                    }
                ],
                "teardown_steps": []
            }
        ],
        "load_plans": [
            {
                "id": "plan-fast-pass",
                "name": "Fast Pass Plan",
                "scenario_id": "scn-ping-pass",
                "target_env_slug": "local-mock",
                "profile": {
                    "mode": "fixed_vu",
                    "max_vus": 2,
                    "duration_sec": 1
                },
                "datasets": [],
                "sla_rules": [
                    { "metric": "error_rate", "operator": "lte", "threshold": 0.01, "abort_on_breach": false }
                ],
                "push_report_to_server": false
            },
            {
                "id": "plan-sla-breach",
                "name": "SLA Breach Plan",
                "scenario_id": "scn-err",
                "target_env_slug": "local-mock",
                "profile": {
                    "mode": "fixed_vu",
                    "max_vus": 2,
                    "duration_sec": 1
                },
                "datasets": [],
                "sla_rules": [
                    { "metric": "error_rate", "operator": "lt", "threshold": 0.01, "abort_on_breach": false }
                ],
                "push_report_to_server": false
            },
            {
                "id": "plan-remote",
                "name": "Remote Non-Loopback Plan",
                "scenario_id": "scn-ping-pass",
                "target_env_slug": "remote-prod",
                "profile": {
                    "mode": "fixed_vu",
                    "max_vus": 1,
                    "duration_sec": 1
                },
                "datasets": [],
                "sla_rules": [],
                "push_report_to_server": false
            }
        ],
        "assets_manifest": []
    });
    serde_json::from_value(raw).expect("valid runtime fixture envelope")
}

#[derive(Debug, Clone)]
struct RecordedHttpCall {
    method: String,
    path_and_query: String,
    authorization: Option<String>,
    body: String,
}

async fn start_stub_http_server<F>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(RecordedHttpCall) -> (StatusCode, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind stub server");
    let addr = listener.local_addr().expect("stub server local_addr");
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let h = Arc::clone(&h);
                    async move {
                        let method = req.method().as_str().to_owned();
                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_else(|| req.uri().path().to_owned());
                        let authorization = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body = String::from_utf8_lossy(&body_bytes).into_owned();
                        let (status, resp_body) = h(RecordedHttpCall {
                            method,
                            path_and_query,
                            authorization,
                            body,
                        });
                        let resp = Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp_body)))
                            .expect("build response");
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, task)
}

#[test]
fn help_lists_all_subcommand_groups() {
    let output = Command::new(cli_bin())
        .arg("--help")
        .output()
        .expect("failed to execute simmock-cli --help");
    assert!(
        output.status.success(),
        "expected --help to succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for cmd in [
        "validate", "mock", "run", "load", "worker", "import", "export", "sync",
    ] {
        assert!(
            stdout.contains(cmd),
            "top-level --help missing `{cmd}`:\n{stdout}"
        );
    }
}

#[test]
fn subcommand_help_flags_succeed() {
    let cases: &[&[&str]] = &[
        &["validate", "--help"],
        &["mock", "serve", "--help"],
        &["run", "--help"],
        &["load", "--help"],
        &["worker", "--help"],
        &["import", "--help"],
        &["export", "--help"],
        &["sync", "pull", "--help"],
        &["sync", "push", "--help"],
    ];

    for args in cases {
        let output = Command::new(cli_bin())
            .args(*args)
            .output()
            .unwrap_or_else(|e| panic!("failed to run {args:?}: {e}"));
        assert!(
            output.status.success(),
            "expected `{args:?}` to succeed, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let mock_serve_help = Command::new(cli_bin())
        .args(["mock", "serve", "--help"])
        .output()
        .expect("mock serve --help");
    let mock_stdout = String::from_utf8_lossy(&mock_serve_help.stdout);
    assert!(mock_stdout.contains("--port"));
    assert!(mock_stdout.contains("--lan"));

    let worker_help = Command::new(cli_bin())
        .args(["worker", "--help"])
        .output()
        .expect("worker --help");
    assert!(String::from_utf8_lossy(&worker_help.stdout).contains("--stdio-ipc"));

    let sync_push_help = Command::new(cli_bin())
        .args(["sync", "push", "--help"])
        .output()
        .expect("sync push --help");
    let sync_stdout = String::from_utf8_lossy(&sync_push_help.stdout);
    assert!(sync_stdout.contains("--server"));
    assert!(sync_stdout.contains("--env-scope"));
    assert!(sync_stdout.contains("--conflict"));
}

#[test]
fn validate_accepts_valid_project_and_rejects_plaintext_secret() {
    let valid_guard = TempPathGuard::new("valid.json");
    fs::write(valid_guard.path(), valid_project_json()).expect("write valid fixture");

    let ok_out = Command::new(cli_bin())
        .arg("validate")
        .arg(valid_guard.path())
        .arg("--strict")
        .output()
        .expect("run validate on valid fixture");

    assert!(
        ok_out.status.success(),
        "expected validate to succeed, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let leak_guard = TempPathGuard::new("leak.json");
    fs::write(leak_guard.path(), secret_leaking_project_json()).expect("write leaking fixture");

    let err_out = Command::new(cli_bin())
        .arg("validate")
        .arg(leak_guard.path())
        .output()
        .expect("run validate on leaking fixture");

    assert!(
        !err_out.status.success(),
        "expected validate to fail on plaintext secret"
    );
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        stderr.contains("protocol.secret_plaintext_forbidden"),
        "expected structured secret error in stderr, got: {stderr}"
    );
}

#[test]
fn validate_resolves_workspace_directory() {
    let dir_guard = TempPathGuard::new("workspace_dir");
    fs::create_dir_all(dir_guard.path()).expect("create temp workspace dir");
    let project_file = dir_guard.path().join("simmock.project.json");
    fs::write(&project_file, valid_project_json()).expect("write simmock.project.json");

    let out = Command::new(cli_bin())
        .arg("validate")
        .arg(dir_guard.path())
        .output()
        .expect("run validate on directory");
    assert!(
        out.status.success(),
        "expected directory validate to succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("simmock.project.json"));
}

#[test]
fn validate_strict_rejects_empty_project_code() {
    let empty_code_json = valid_project_json().replace("\"smoke-project\"", "\"   \"");
    let guard = TempPathGuard::new("empty_code.json");
    fs::write(guard.path(), empty_code_json).expect("write empty code fixture");

    let out = Command::new(cli_bin())
        .arg("validate")
        .arg(guard.path())
        .arg("--strict")
        .output()
        .expect("run validate --strict");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("protocol.empty_project_code"),
        "expected protocol.empty_project_code, got: {stderr}"
    );
}

#[test]
fn validate_rejects_malformed_json() {
    let guard = TempPathGuard::new("malformed.json");
    fs::write(guard.path(), "{not valid json").expect("write malformed json");

    let out = Command::new(cli_bin())
        .arg("validate")
        .arg(guard.path())
        .output()
        .expect("run validate on malformed json");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cli.invalid_json"),
        "expected cli.invalid_json, got: {stderr}"
    );
}

#[test]
fn validate_rejects_datasource_plaintext_password() {
    let ds_password_json = valid_project_json().replace(
        "\"datasources\": []",
        r#""datasources": [
      {
        "key": "ds-orders",
        "name": "Orders DB",
        "scope": "local",
        "db_type": "mysql",
        "host": "127.0.0.1",
        "port": 3306,
        "database_name": "orders",
        "username": "root",
        "password": "plaintext-password"
      }
    ]"#,
    );
    let guard = TempPathGuard::new("ds_password.json");
    fs::write(guard.path(), ds_password_json).expect("write datasource password fixture");

    let out = Command::new(cli_bin())
        .arg("validate")
        .arg(guard.path())
        .output()
        .expect("run validate on datasource password fixture");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("protocol.secret_plaintext_forbidden"),
        "expected protocol.secret_plaintext_forbidden, got: {stderr}"
    );
}

#[test]
fn validate_strict_rejects_invalid_regex_route_and_template_typo() {
    let bad_regex_json = valid_project_json().replace(
        "\"apis\": []",
        r#""apis": [
      {
        "protocol": "http",
        "directory_path": "/users",
        "method": "GET",
        "path": "^/users/([unclosed",
        "match_type": "regex",
        "priority": 0,
        "name": "Bad Regex Route",
        "description": "",
        "sort_order": 0,
        "examples": []
      }
    ]"#,
    );
    let bad_regex_guard = TempPathGuard::new("bad_regex.json");
    fs::write(bad_regex_guard.path(), bad_regex_json).expect("write bad regex fixture");

    let out = Command::new(cli_bin())
        .args(["validate", "--strict"])
        .arg(bad_regex_guard.path())
        .output()
        .expect("run validate --strict on bad regex");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("matcher.invalid_regex"),
        "expected matcher.invalid_regex, got: {stderr}"
    );

    let bad_tpl_json = valid_project_json().replace(
        "\"apis\": []",
        r#""apis": [
      {
        "protocol": "http",
        "directory_path": "/users",
        "method": "GET",
        "path": "/users",
        "match_type": "exact",
        "priority": 0,
        "name": "Bad Template Typo",
        "description": "",
        "sort_order": 0,
        "examples": [
          {
            "name": "typo",
            "status_code": 200,
            "response_body": "{\"$iff\":\"${true}\",\"$then\":1}",
            "response_format": "json",
            "is_default": true
          }
        ]
      }
    ]"#,
    );
    let bad_tpl_guard = TempPathGuard::new("bad_tpl.json");
    fs::write(bad_tpl_guard.path(), bad_tpl_json).expect("write bad template fixture");

    let out = Command::new(cli_bin())
        .args(["validate", "--strict"])
        .arg(bad_tpl_guard.path())
        .output()
        .expect("run validate --strict on directive typo");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("template.directive_typo"),
        "expected template.directive_typo, got: {stderr}"
    );

    // Runtime-dependent `${req.body.user_id}` must NOT fail static `--strict` validation.
    let runtime_tpl_json = valid_project_json().replace(
        "\"apis\": []",
        r#""apis": [
      {
        "protocol": "http",
        "directory_path": "/users",
        "method": "POST",
        "path": "/users",
        "match_type": "exact",
        "priority": 0,
        "name": "Dynamic Echo",
        "description": "",
        "sort_order": 0,
        "examples": [
          {
            "name": "echo",
            "status_code": 200,
            "response_body": "{\"echo\":\"${req.body.user_id}\",\"id\":\"${uuid()}\"}",
            "response_format": "json",
            "is_default": true
          }
        ]
      }
    ]"#,
    );
    let runtime_tpl_guard = TempPathGuard::new("runtime_tpl.json");
    fs::write(runtime_tpl_guard.path(), runtime_tpl_json).expect("write runtime template fixture");

    let out = Command::new(cli_bin())
        .args(["validate", "--strict"])
        .arg(runtime_tpl_guard.path())
        .output()
        .expect("run validate --strict on dynamic runtime template");
    assert!(
        out.status.success(),
        "expected dynamic runtime template to pass strict validation, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn import_postman_validate_and_export_roundtrip() {
    let postman_collection = r#"{
  "info": {
    "name": "Orders API",
    "schema": "https://schema.getpostman.com/json/collection/collection.json"
  },
  "item": [
    {
      "name": "List Orders",
      "event": [
        {
          "listen": "test",
          "script": {
            "type": "text/javascript",
            "exec": ["pm.test('status is 200', function () { pm.response.to.have.status(200); });"]
          }
        }
      ],
      "request": {
        "method": "GET",
        "url": "https://shop.example.com/api/orders"
      }
    }
  ]
}"#;

    let input_guard = TempPathGuard::new("postman_in.json");
    fs::write(input_guard.path(), postman_collection).expect("write postman input");

    let workspace_guard = TempPathGuard::new("imported_workspace");
    let import_out = Command::new(cli_bin())
        .args(["import", "postman"])
        .arg(input_guard.path())
        .arg("-o")
        .arg(workspace_guard.path())
        .output()
        .expect("run import postman");
    assert!(
        import_out.status.success(),
        "expected import postman to succeed, stderr: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let import_summary: Value =
        serde_json::from_slice(&import_out.stdout).expect("parse import summary json");
    assert_eq!(import_summary["status"], "imported");
    assert_eq!(import_summary["apis_count"], 1);
    let skipped = import_summary["skipped_scripts"]
        .as_array()
        .expect("skipped_scripts array");
    assert!(
        !skipped.is_empty(),
        "expected pm.test script to be reported in skipped_scripts"
    );

    // Validate imported workspace with --strict
    let val_out = Command::new(cli_bin())
        .args(["validate", "--strict"])
        .arg(workspace_guard.path())
        .output()
        .expect("validate imported workspace");
    assert!(
        val_out.status.success(),
        "expected imported workspace to pass strict validation, stderr: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );

    // Export OpenAPI JSON
    let openapi_guard = TempPathGuard::new("exported_openapi.json");
    let exp_openapi = Command::new(cli_bin())
        .arg("export")
        .arg(workspace_guard.path())
        .args(["openapi", "-o"])
        .arg(openapi_guard.path())
        .output()
        .expect("export openapi");
    assert!(
        exp_openapi.status.success(),
        "export openapi failed: {}",
        String::from_utf8_lossy(&exp_openapi.stderr)
    );
    let openapi_doc: Value = serde_json::from_str(
        &fs::read_to_string(openapi_guard.path()).expect("read openapi file"),
    )
    .expect("parse openapi json");
    assert!(openapi_doc["paths"]["/api/orders"]["get"].is_object());

    // Export cURL
    let curl_guard = TempPathGuard::new("exported.sh");
    let exp_curl = Command::new(cli_bin())
        .arg("export")
        .arg(workspace_guard.path())
        .args(["curl", "-o"])
        .arg(curl_guard.path())
        .output()
        .expect("export curl");
    assert!(
        exp_curl.status.success(),
        "export curl failed: {}",
        String::from_utf8_lossy(&exp_curl.stderr)
    );
    let curl_text = fs::read_to_string(curl_guard.path()).expect("read curl file");
    assert!(curl_text.contains("curl"));
    assert!(curl_text.contains("/api/orders"));

    // Export HAR
    let har_guard = TempPathGuard::new("exported.har");
    let exp_har = Command::new(cli_bin())
        .arg("export")
        .arg(workspace_guard.path())
        .args(["har", "-o"])
        .arg(har_guard.path())
        .output()
        .expect("export har");
    assert!(
        exp_har.status.success(),
        "export har failed: {}",
        String::from_utf8_lossy(&exp_har.stderr)
    );
    let har_doc: Value =
        serde_json::from_str(&fs::read_to_string(har_guard.path()).expect("read har file"))
            .expect("parse har json");
    assert_eq!(har_doc["log"]["entries"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn run_scenario_with_junit_pass_and_fail() {
    let mock_project = runtime_fixture_envelope("http://127.0.0.1:0");
    let mock = MockServerHandle::start(MockServerConfig::new(
        mock_project,
        Arc::new(DesktopLocalPolicy::default()),
    ))
    .await
    .expect("start mock server");
    let base_url = format!("http://127.0.0.1:{}", mock.port());

    let ws_guard = TempPathGuard::new("run_ws");
    fs::create_dir_all(ws_guard.path()).expect("create ws dir");
    let project = runtime_fixture_envelope(&base_url);
    fs::write(
        ws_guard.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&project).expect("serialize project"),
    )
    .expect("write project json");

    let junit_pass = TempPathGuard::new("pass_junit.xml");
    let ws_path = ws_guard.path().to_path_buf();
    let junit_pass_path = junit_pass.path().to_path_buf();
    let pass_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("run")
            .arg(&ws_path)
            .args(["--scenario", "scn-ping-pass", "--env", "local-mock", "--junit"])
            .arg(&junit_pass_path)
            .output()
            .expect("execute simmock-cli run pass")
    })
    .await
    .expect("join run pass");

    assert!(
        pass_out.status.success(),
        "expected passing scenario exit 0, stderr: {}",
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_report: Value =
        serde_json::from_slice(&pass_out.stdout).expect("parse passing scenario JSON");
    assert_eq!(pass_report["passed"], true);
    assert_eq!(pass_report["final_vars"]["ping_source"], "simmock");
    assert_eq!(pass_report["final_vars"]["cleaned"], true);

    let xml = fs::read_to_string(junit_pass.path()).expect("read junit xml");
    assert!(xml.contains("<testsuites>"));
    assert!(xml.contains("failures=\"0\""));

    let junit_fail = TempPathGuard::new("fail_junit.xml");
    let ws_path2 = ws_guard.path().to_path_buf();
    let junit_fail_path = junit_fail.path().to_path_buf();
    let fail_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("run")
            .arg(&ws_path2)
            .args(["--scenario", "scn-ping-fail", "--junit"])
            .arg(&junit_fail_path)
            .output()
            .expect("execute simmock-cli run fail")
    })
    .await
    .expect("join run fail");

    assert!(
        !fail_out.status.success(),
        "expected failing assertion scenario to exit non-zero"
    );
    let fail_report: Value =
        serde_json::from_slice(&fail_out.stdout).expect("parse failing scenario JSON");
    assert_eq!(fail_report["passed"], false);
    assert_eq!(fail_report["failed_assertions"], 1);
    let fail_xml = fs::read_to_string(junit_fail.path()).expect("read fail junit xml");
    assert!(fail_xml.contains("failures=\"1\""));

    mock.shutdown().await;
}

#[tokio::test]
async fn load_plan_pass_push_server_sla_breach_and_non_loopback_guard() {
    let mock_project = runtime_fixture_envelope("http://127.0.0.1:0");
    let mock = MockServerHandle::start(MockServerConfig::new(
        mock_project,
        Arc::new(DesktopLocalPolicy::default()),
    ))
    .await
    .expect("start mock server");
    let base_url = format!("http://127.0.0.1:{}", mock.port());

    let recorded_pushes: Arc<Mutex<Vec<RecordedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let pushes_clone = Arc::clone(&recorded_pushes);
    let (archive_addr, archive_task) = start_stub_http_server(move |call| {
        pushes_clone.lock().expect("lock").push(call);
        (StatusCode::CREATED, r#"{"archived":true}"#.to_owned())
    })
    .await;
    let archive_url = format!("http://{archive_addr}");

    let ws_guard = TempPathGuard::new("load_ws");
    fs::create_dir_all(ws_guard.path()).expect("create load ws");
    let project = runtime_fixture_envelope(&base_url);
    fs::write(
        ws_guard.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&project).expect("serialize load project"),
    )
    .expect("write load project");

    // 1. Non-loopback guard without --confirm-target
    let ws_path_guard = ws_guard.path().to_path_buf();
    let guard_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_path_guard)
            .args(["--plan", "plan-remote"])
            .output()
            .expect("run load non-loopback")
    })
    .await
    .expect("join guard");
    assert!(!guard_out.status.success());
    let guard_stderr = String::from_utf8_lossy(&guard_out.stderr);
    assert!(
        guard_stderr.contains("cli.target_confirmation_required"),
        "expected cli.target_confirmation_required, got: {guard_stderr}"
    );

    // 2. Missing push token guard
    let ws_path_missing = ws_guard.path().to_path_buf();
    let archive_url_missing = archive_url.clone();
    let missing_tok_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_path_missing)
            .args([
                "--plan",
                "plan-fast-pass",
                "--push-server",
                &archive_url_missing,
                "--token-env",
                "SIMMOCK_CLI_NONEXISTENT_TOKEN_VAR",
            ])
            .env_remove("SIMMOCK_CLI_NONEXISTENT_TOKEN_VAR")
            .output()
            .expect("run load missing token")
    })
    .await
    .expect("join missing token");
    assert!(!missing_tok_out.status.success());
    assert!(String::from_utf8_lossy(&missing_tok_out.stderr).contains("cli.missing_token"));

    // 3. Passing load run + --push-server + --token-env
    let secret_token = "simmock-test-push-secret-9876";
    let ws_path_pass = ws_guard.path().to_path_buf();
    let archive_url_pass = archive_url.clone();
    let pass_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_path_pass)
            .args([
                "--plan",
                "plan-fast-pass",
                "--push-server",
                &archive_url_pass,
                "--token-env",
                "SIMMOCK_TEST_LOAD_TOKEN",
            ])
            .env("SIMMOCK_TEST_LOAD_TOKEN", secret_token)
            .output()
            .expect("run load pass")
    })
    .await
    .expect("join load pass");
    assert!(
        pass_out.status.success(),
        "expected load pass exit 0, stderr: {}",
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_stdout = String::from_utf8_lossy(&pass_out.stdout);
    let pass_stderr = String::from_utf8_lossy(&pass_out.stderr);
    assert!(
        !pass_stdout.contains(secret_token) && !pass_stderr.contains(secret_token),
        "token must never leak to stdout/stderr"
    );
    let load_report: Value = serde_json::from_str(&pass_stdout).expect("parse load report JSON");
    assert_eq!(load_report["format"], "simmock-load-report");
    assert_eq!(load_report["sla_passed"], true);
    assert!(
        load_report["summary"]["total_requests"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let pushes = recorded_pushes.lock().expect("lock pushes").clone();
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].method, "POST");
    assert_eq!(
        pushes[0].path_and_query,
        "/api/projects/cli-runtime-demo/load-reports"
    );
    assert_eq!(
        pushes[0].authorization.as_deref(),
        Some("Bearer simmock-test-push-secret-9876")
    );
    let pushed_body: Value = serde_json::from_str(&pushes[0].body).expect("parse pushed report");
    assert_eq!(pushed_body["format"], "simmock-load-report");

    // 4. SLA breach exits non-zero while still emitting valid JSON report
    let ws_path_breach = ws_guard.path().to_path_buf();
    let breach_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_path_breach)
            .args(["--plan", "plan-sla-breach"])
            .output()
            .expect("run load sla breach")
    })
    .await
    .expect("join sla breach");
    assert!(
        !breach_out.status.success(),
        "expected SLA breach load run to exit non-zero"
    );
    let breach_report: Value =
        serde_json::from_slice(&breach_out.stdout).expect("parse breach load report JSON");
    assert_eq!(breach_report["format"], "simmock-load-report");
    assert_eq!(breach_report["sla_passed"], false);

    archive_task.abort();
    mock.shutdown().await;
}

#[tokio::test]
async fn worker_stdio_ipc_real_child_process_roundtrip() {
    // Missing --stdio-ipc must fail with cli.invalid_arguments.
    let bad_worker = Command::new(cli_bin())
        .arg("worker")
        .output()
        .expect("run worker without --stdio-ipc");
    assert!(!bad_worker.status.success());
    assert!(String::from_utf8_lossy(&bad_worker.stderr).contains("cli.invalid_arguments"));

    let mock_project = runtime_fixture_envelope("http://127.0.0.1:0");
    let mock = MockServerHandle::start(MockServerConfig::new(
        mock_project,
        Arc::new(DesktopLocalPolicy::default()),
    ))
    .await
    .expect("start mock server for worker");
    let base_url = format!("http://127.0.0.1:{}", mock.port());
    let project = runtime_fixture_envelope(&base_url);

    let slice = WorkSlice {
        slice_id: "ipc-slice-0".to_owned(),
        plan_id: "plan-fast-pass".to_owned(),
        scenario_id: "scn-ping-pass".to_owned(),
        target_env_slug: "local-mock".to_owned(),
        worker_index: 0,
        total_workers: 1,
        max_vus: 2,
        target_rps: None,
        duration_sec: 1,
        csv_offset: 0,
        csv_stride: 1,
    };

    let start_req = json!({
        "type": "start_slice",
        "project": project,
        "slice": slice,
        "local_mock_port": mock.port(),
    });

    let status_and_frames = tokio::task::spawn_blocking(move || {
        let child = Command::new(cli_bin())
            .args(["worker", "--stdio-ipc"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn worker --stdio-ipc");
        let mut guard = ChildGuard::new(child);

        let mut stdin = guard.as_mut().stdin.take().expect("worker stdin");
        let stdout = guard.as_mut().stdout.take().expect("worker stdout");
        let mut reader = BufReader::new(stdout);

        // 1. Ready frame
        let mut line = String::new();
        reader.read_line(&mut line).expect("read ready line");
        let ready: Value = serde_json::from_str(line.trim()).expect("parse ready frame");
        assert_eq!(ready["type"], "ready");
        assert_eq!(ready["protocol"], "simmock-worker-ipc");

        // 2. Malformed JSON yields Error frame and worker remains alive
        writeln!(stdin, "{{not valid json").expect("write malformed line");
        stdin.flush().expect("flush malformed");
        line.clear();
        reader.read_line(&mut line).expect("read error line");
        let err_frame: Value = serde_json::from_str(line.trim()).expect("parse error frame");
        assert_eq!(err_frame["type"], "error");
        assert_eq!(err_frame["error"]["code"], "cli.worker_ipc_invalid_message");

        // 3. StartSlice -> receive Tick(s) + final Report
        writeln!(
            stdin,
            "{}",
            serde_json::to_string(&start_req).expect("serialize start_slice")
        )
        .expect("write start_slice");
        stdin.flush().expect("flush start_slice");

        let mut tick_count = 0usize;
        let final_report = loop {
            line.clear();
            let read_bytes = reader.read_line(&mut line).expect("read ipc frame");
            assert!(read_bytes > 0, "worker stdout closed before Report frame");
            let frame: Value = serde_json::from_str(line.trim()).expect("parse ipc frame");
            match frame["type"].as_str() {
                Some("tick") => {
                    assert_eq!(frame["tick"]["slice_id"], "ipc-slice-0");
                    tick_count += 1;
                }
                Some("report") => break frame["report"].clone(),
                other => panic!("unexpected frame during StartSlice: {other:?} ({frame})"),
            }
        };

        // 4. StopSlice on unknown/completed slice is idempotent and emits Stopped frame
        writeln!(stdin, r#"{{"type":"stop_slice","slice_id":"ipc-slice-0"}}"#)
            .expect("write stop_slice");
        stdin.flush().expect("flush stop_slice");
        line.clear();
        reader.read_line(&mut line).expect("read stopped frame");
        let stopped_frame: Value = serde_json::from_str(line.trim()).expect("parse stopped frame");
        assert_eq!(stopped_frame["type"], "stopped");
        assert_eq!(stopped_frame["slice_id"], "ipc-slice-0");

        // 5. Shutdown -> clean exit 0
        writeln!(stdin, r#"{{"type":"shutdown"}}"#).expect("write shutdown");
        stdin.flush().expect("flush shutdown");
        drop(stdin);

        let mut child = guard.take();
        let status = child.wait().expect("wait worker exit");
        (status, tick_count, final_report)
    })
    .await
    .expect("join worker ipc task");

    let (status, _tick_count, report) = status_and_frames;
    assert!(status.success(), "expected worker to exit 0 after Shutdown");
    assert_eq!(report["slice_id"], "ipc-slice-0");
    assert!(report["requests_total"].as_u64().unwrap_or(0) > 0);
    assert!(
        !report["histogram_snapshot_b64"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "expected non-empty HDR histogram snapshot"
    );

    mock.shutdown().await;
}

#[tokio::test]
async fn mock_serve_child_process_serves_http_and_shuts_down() {
    let ws_guard = TempPathGuard::new("mock_serve_ws");
    fs::create_dir_all(ws_guard.path()).expect("create mock serve ws");
    let project = runtime_fixture_envelope("http://127.0.0.1:0");
    fs::write(
        ws_guard.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&project).expect("serialize project"),
    )
    .expect("write project json");

    let child = Command::new(cli_bin())
        .args(["mock", "serve"])
        .arg(ws_guard.path())
        .args(["--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mock serve");
    let mut guard = ChildGuard::new(child);

    let stdout = guard.as_mut().stdout.take().expect("mock serve stdout");
    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read mock serve ready line");
        line
    })
    .await
    .expect("join ready line reader");

    let ready: Value = serde_json::from_str(ready_line.trim()).expect("parse ready JSON line");
    assert_eq!(ready["status"], "listening");
    let port = ready["port"].as_u64().expect("listening port");
    assert!(port > 0);

    let client = RunnerHttpClient::new(
        Arc::new(DesktopLocalPolicy::default()),
        OutboundCaller::RunnerStep,
    );
    let resp = client
        .execute(RunnerHttpRequest::new(
            "GET",
            format!("http://127.0.0.1:{port}/ping"),
        ))
        .await
        .expect("GET /ping against mock serve");
    assert_eq!(resp.status, 200);
    assert!(resp.body_text().contains("\"simmock\""));

    let mut child = guard.take();
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM to mock serve");
        assert!(kill_status.success());
        let exit_status = tokio::task::spawn_blocking(move || child.wait().expect("wait mock serve"))
            .await
            .expect("join wait");
        assert!(
            exit_status.success(),
            "expected clean exit 0 on SIGTERM, got: {exit_status:?}"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[tokio::test]
async fn sync_pull_and_sync_push_roundtrip_and_conflict_handling() {
    let local_project = runtime_fixture_envelope("http://127.0.0.1:9001");
    let mut remote_project = local_project.clone();
    // Remote adds a server-scoped environment and a new API, and alters GET /ping description
    remote_project.environments.push(serde_json::from_value(json!({
        "slug": "team-staging",
        "name": "Team Staging",
        "scope": "server",
        "is_default": false,
        "variables": [
            { "key": "BASE_URL", "default_value": "https://staging.example.internal", "is_secret": false, "description": "" }
        ]
    })).expect("parse staging env"));
    remote_project.apis.push(serde_json::from_value(json!({
        "protocol": "http",
        "directory_path": "/api",
        "method": "GET",
        "path": "/remote-only",
        "match_type": "exact",
        "priority": 0,
        "name": "Remote Only",
        "description": "Added on server",
        "sort_order": 9,
        "examples": []
    })).expect("parse remote api"));

    let remote_state = Arc::new(Mutex::new(remote_project));
    let recorded_sync_calls: Arc<Mutex<Vec<RecordedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));

    let state_clone = Arc::clone(&remote_state);
    let calls_clone = Arc::clone(&recorded_sync_calls);
    let (sync_addr, sync_task) = start_stub_http_server(move |call| {
        calls_clone.lock().expect("lock calls").push(call.clone());
        if call.method == "GET" && call.path_and_query.contains("/sync/pull") {
            let current = state_clone.lock().expect("lock remote").clone();
            let body = serde_json::to_string(&current).expect("serialize remote");
            (StatusCode::OK, body)
        } else if call.method == "POST" && call.path_and_query.contains("/sync/push") {
            let raw: serde_json::Value =
                serde_json::from_str(&call.body).expect("parse pushed json");
            assert!(raw.get("base_hashes").is_some(), "push must include base_hashes");
            assert!(raw.get("plan").is_some(), "push must include plan");
            let project_val = raw.get("project").cloned().unwrap_or(raw);
            let updated: SimMockProjectEnvelope =
                serde_json::from_value(project_val).expect("parse pushed project");
            *state_clone.lock().expect("lock remote") = updated;
            (StatusCode::OK, r#"{"status":"ok"}"#.to_owned())
        } else {
            (StatusCode::NOT_FOUND, r#"{"error":"not found"}"#.to_owned())
        }
    })
    .await;
    let sync_url = format!("http://{sync_addr}");

    let ws_guard = TempPathGuard::new("sync_ws");
    fs::create_dir_all(ws_guard.path()).expect("create sync ws");
    let project_file = ws_guard.path().join("simmock.project.json");
    fs::write(
        &project_file,
        serde_json::to_string_pretty(&local_project).expect("serialize local"),
    )
    .expect("write local project");

    // 1. sync pull pulls /remote-only and team-staging while keeping local-mock untouched
    let ws_pull = ws_guard.path().to_path_buf();
    let sync_url_pull = sync_url.clone();
    let pull_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "pull"])
            .arg(&ws_pull)
            .args(["--server", &sync_url_pull])
            .output()
            .expect("run sync pull")
    })
    .await
    .expect("join sync pull");
    assert!(
        pull_out.status.success(),
        "sync pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_summary: Value =
        serde_json::from_slice(&pull_out.stdout).expect("parse pull summary");
    assert_eq!(pull_summary["status"], "pulled");
    let applied = pull_summary["applied_pulls"]
        .as_array()
        .expect("applied_pulls array");
    assert!(applied
        .iter()
        .any(|v| v.as_str() == Some("api:http:GET:/remote-only")));
    assert!(applied
        .iter()
        .any(|v| v.as_str() == Some("env:team-staging")));

    let merged_local: SimMockProjectEnvelope =
        serde_json::from_str(&fs::read_to_string(&project_file).expect("read merged"))
            .expect("parse merged");
    assert!(merged_local.apis.iter().any(|a| a.path == "/remote-only"));
    assert!(merged_local
        .environments
        .iter()
        .any(|e| e.slug == "local-mock"));

    // 2. Introduce divergence on GET /ping between local and remote to test conflict strategies
    let mut diverged_local = merged_local.clone();
    diverged_local.apis[0].description = "local-edit".to_owned();
    fs::write(
        &project_file,
        serde_json::to_string_pretty(&diverged_local).expect("serialize diverged"),
    )
    .expect("write diverged");
    {
        let mut r = remote_state.lock().expect("lock remote");
        r.apis[0].description = "remote-edit".to_owned();
    }

    // 2a. --conflict abort must reject with cli.sync_conflict
    let ws_abort = ws_guard.path().to_path_buf();
    let sync_url_abort = sync_url.clone();
    let abort_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "push"])
            .arg(&ws_abort)
            .args(["--server", &sync_url_abort, "--conflict", "abort"])
            .output()
            .expect("run sync push abort")
    })
    .await
    .expect("join sync push abort");
    assert!(!abort_out.status.success());
    assert!(String::from_utf8_lossy(&abort_out.stderr).contains("cli.sync_conflict"));

    // 2b. --conflict prefer-local pushes local version with bearer token (never leaked)
    let sync_secret = "sync-bearer-secret-4321";
    let ws_push = ws_guard.path().to_path_buf();
    let sync_url_push = sync_url.clone();
    let push_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "push"])
            .arg(&ws_push)
            .args(["--server", &sync_url_push, "--conflict", "prefer-local"])
            .env("SIMMOCK_TOKEN", sync_secret)
            .output()
            .expect("run sync push prefer-local")
    })
    .await
    .expect("join sync push prefer-local");
    assert!(
        push_out.status.success(),
        "sync push prefer-local failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_stdout = String::from_utf8_lossy(&push_out.stdout);
    let push_stderr = String::from_utf8_lossy(&push_out.stderr);
    assert!(!push_stdout.contains(sync_secret) && !push_stderr.contains(sync_secret));
    let push_summary: Value = serde_json::from_str(&push_stdout).expect("parse push summary");
    assert_eq!(push_summary["status"], "pushed");
    assert_eq!(push_summary["conflict_strategy"], "prefer_local");

    let updated_remote = remote_state.lock().expect("lock remote").clone();
    assert_eq!(updated_remote.apis[0].description, "local-edit");

    let calls = recorded_sync_calls.lock().expect("lock calls").clone();
    let last_push = calls
        .iter()
        .rev()
        .find(|c| c.method == "POST")
        .expect("recorded POST /sync/push");
    assert_eq!(
        last_push.authorization.as_deref(),
        Some("Bearer sync-bearer-secret-4321")
    );

    sync_task.abort();
}

#[test]
fn info_flag_remains_compatible() {
    let out = Command::new(cli_bin())
        .arg("--info")
        .output()
        .expect("run --info");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("simmock-cli -> (simmock-protocol, simmock-runner)"));
}

#[tokio::test]
async fn load_confirm_target_blocks_scenario_base_url_and_full_api_path_without_flag() {
    // (a) scenario.variables["BASE_URL"] overrides loopback env BASE_URL -> rejected pre-flight
    let ws_scn = TempPathGuard::new("load_scn_base_url");
    fs::create_dir_all(ws_scn.path()).expect("create ws");
    let mut project_a = runtime_fixture_envelope("http://127.0.0.1:9001");
    project_a.scenarios[0]
        .variables
        .insert("BASE_URL".to_owned(), json!("https://prod.example.com"));
    fs::write(
        ws_scn.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&project_a).expect("serialize project_a"),
    )
    .expect("write project_a");

    let ws_a_path = ws_scn.path().to_path_buf();
    let out_a = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_a_path)
            .args(["--plan", "plan-fast-pass"])
            .output()
            .expect("run load with scenario BASE_URL override")
    })
    .await
    .expect("join out_a");
    assert!(!out_a.status.success());
    let stderr_a = String::from_utf8_lossy(&out_a.stderr);
    assert!(
        stderr_a.contains("cli.target_confirmation_required"),
        "expected cli.target_confirmation_required for scenario BASE_URL, got: {stderr_a}"
    );

    // (b) full URL api.path = "https://prod.example.com/orders" referenced by scenario -> rejected pre-flight
    let ws_api = TempPathGuard::new("load_full_api_path");
    fs::create_dir_all(ws_api.path()).expect("create ws");
    let mut project_b = runtime_fixture_envelope("http://127.0.0.1:9001");
    project_b.apis[0].path = "https://prod.example.com/orders".to_owned();
    project_b.scenarios[0].main_steps[0].api_key =
        Some("GET:https://prod.example.com/orders".to_owned());
    fs::write(
        ws_api.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&project_b).expect("serialize project_b"),
    )
    .expect("write project_b");

    let ws_b_path = ws_api.path().to_path_buf();
    let out_b = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .arg("load")
            .arg(&ws_b_path)
            .args(["--plan", "plan-fast-pass"])
            .output()
            .expect("run load with full non-loopback api.path")
    })
    .await
    .expect("join out_b");
    assert!(!out_b.status.success());
    let stderr_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        stderr_b.contains("cli.target_confirmation_required"),
        "expected cli.target_confirmation_required for full api.path, got: {stderr_b}"
    );
}

#[tokio::test]
async fn sync_push_env_scope_local_ignores_out_of_scope_server_env_conflict() {
    let mut base_project = runtime_fixture_envelope("http://127.0.0.1:9001");
    base_project.environments.push(
        serde_json::from_value(json!({
            "slug": "team-staging",
            "name": "Team Staging",
            "scope": "server",
            "is_default": false,
            "variables": [
                { "key": "BASE_URL", "default_value": "https://staging.base.internal", "is_secret": false, "description": "" }
            ]
        }))
        .expect("parse base staging env"),
    );

    // Local edits BOTH `local-mock` (Local scope) AND `team-staging` (Server scope).
    let mut local_project = base_project.clone();
    local_project.environments[0].name = "Local Mock Edited".to_owned();
    local_project
        .environments
        .iter_mut()
        .find(|e| e.slug == "team-staging")
        .expect("local staging")
        .variables[0]
        .default_value = Some("https://staging.local-edit.internal".to_owned());

    // Remote edits `team-staging` (Server scope) -> causes 3-way conflict on `env:team-staging`,
    // while `local-mock` matches base_hashes so local edit is a clean Push.
    let mut remote_project = base_project.clone();
    remote_project
        .environments
        .iter_mut()
        .find(|e| e.slug == "team-staging")
        .expect("remote staging")
        .variables[0]
        .default_value = Some("https://staging.remote-edit.internal".to_owned());

    let base_local_hash = simmock_protocol::environment_canonical_sha256(
        base_project
            .environments
            .iter()
            .find(|e| e.slug == "local-mock")
            .expect("base local-mock"),
    )
    .expect("hash base local-mock");
    let base_staging_hash = simmock_protocol::environment_canonical_sha256(
        base_project
            .environments
            .iter()
            .find(|e| e.slug == "team-staging")
            .expect("base team-staging"),
    )
    .expect("hash base team-staging");

    let remote_state = Arc::new(Mutex::new(remote_project));
    let state_clone = Arc::clone(&remote_state);
    let (sync_addr, sync_task) = start_stub_http_server(move |call| {
        if call.method == "GET" && call.path_and_query.contains("/sync/pull") {
            let current = state_clone.lock().expect("lock remote").clone();
            let envelope = json!({
                "project": current,
                "base_hashes": {
                    "env:local-mock": base_local_hash,
                    "env:team-staging": base_staging_hash,
                }
            });
            (StatusCode::OK, envelope.to_string())
        } else if call.method == "POST" && call.path_and_query.contains("/sync/push") {
            let raw: serde_json::Value =
                serde_json::from_str(&call.body).expect("parse pushed json");
            assert!(raw.get("base_hashes").is_some(), "push must include base_hashes");
            assert!(raw.get("plan").is_some(), "push must include plan");
            let project_val = raw.get("project").cloned().unwrap_or(raw);
            let updated: SimMockProjectEnvelope =
                serde_json::from_value(project_val).expect("parse pushed project");
            *state_clone.lock().expect("lock remote") = updated;
            (StatusCode::OK, r#"{"status":"ok"}"#.to_owned())
        } else {
            (StatusCode::NOT_FOUND, r#"{"error":"not found"}"#.to_owned())
        }
    })
    .await;
    let sync_url = format!("http://{sync_addr}");

    let ws_guard = TempPathGuard::new("sync_scope_conflict_ws");
    fs::create_dir_all(ws_guard.path()).expect("create sync ws");
    fs::write(
        ws_guard.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&local_project).expect("serialize local"),
    )
    .expect("write local");

    // 1. `sync pull --env-scope local` must not report out-of-scope Server env conflict.
    let ws_pull = ws_guard.path().to_path_buf();
    let url_pull = sync_url.clone();
    let pull_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "pull"])
            .arg(&ws_pull)
            .args(["--server", &url_pull, "--env-scope", "local"])
            .output()
            .expect("run sync pull --env-scope local")
    })
    .await
    .expect("join sync pull");
    assert!(
        pull_out.status.success(),
        "expected sync pull --env-scope local to succeed, stderr: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_summary: Value =
        serde_json::from_slice(&pull_out.stdout).expect("parse pull summary");
    let pull_conflicts = pull_summary["conflicts"]
        .as_array()
        .expect("pull conflicts array");
    assert!(
        !pull_conflicts
            .iter()
            .any(|v| v.as_str() == Some("env:team-staging")),
        "out-of-scope Server env conflict must not pollute sync pull --env-scope local: {pull_conflicts:?}"
    );

    // 2. `sync push --env-scope local --conflict abort` must SUCCEED cleanly without aborting
    // on the out-of-scope Server environment conflict `env:team-staging`.
    let ws_push = ws_guard.path().to_path_buf();
    let url_push = sync_url.clone();
    let push_out = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "push"])
            .arg(&ws_push)
            .args([
                "--server",
                &url_push,
                "--env-scope",
                "local",
                "--conflict",
                "abort",
            ])
            .output()
            .expect("run sync push --env-scope local")
    })
    .await
    .expect("join sync push");
    assert!(
        push_out.status.success(),
        "expected sync push --env-scope local --conflict abort to succeed, stderr: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_summary: Value =
        serde_json::from_slice(&push_out.stdout).expect("parse push summary");
    assert_eq!(push_summary["status"], "pushed");
    let resolved = push_summary["resolved_conflicts"]
        .as_array()
        .expect("resolved_conflicts array");
    assert!(
        !resolved.iter().any(|v| v.as_str() == Some("env:team-staging")),
        "out-of-scope Server env conflict must not appear in resolved_conflicts: {resolved:?}"
    );
    let pushed_items = push_summary["pushed_items"]
        .as_array()
        .expect("pushed_items array");
    assert!(
        pushed_items.iter().any(|v| v.as_str() == Some("env:local-mock")),
        "Local env edit should have been pushed: {pushed_items:?}"
    );

    // Remote `team-staging` must remain untouched while `local-mock` was updated.
    let updated_remote = remote_state.lock().expect("lock remote").clone();
    assert_eq!(
        updated_remote
            .environments
            .iter()
            .find(|e| e.slug == "local-mock")
            .expect("remote local-mock")
            .name,
        "Local Mock Edited"
    );
    assert_eq!(
        updated_remote
            .environments
            .iter()
            .find(|e| e.slug == "team-staging")
            .expect("remote team-staging")
            .variables[0]
            .default_value
            .as_deref(),
        Some("https://staging.remote-edit.internal")
    );

    sync_task.abort();
}

#[tokio::test]
async fn sync_pull_scrubs_token_from_malformed_json_type_mismatch_errors() {
    let secret_token = "simmock-top-secret-sync-token-99999";
    let local_project = runtime_fixture_envelope("http://127.0.0.1:9001");

    let ws_guard = TempPathGuard::new("sync_scrub_ws");
    fs::create_dir_all(ws_guard.path()).expect("create sync scrub ws");
    fs::write(
        ws_guard.path().join("simmock.project.json"),
        serde_json::to_string_pretty(&local_project).expect("serialize local"),
    )
    .expect("write local");

    // Case 1: malformed `base_hashes` echoes the secret token inside a serde type-mismatch error.
    let tok1 = secret_token.to_owned();
    let (addr1, task1) = start_stub_http_server(move |_call| {
        let body = json!({
            "project": {},
            "base_hashes": tok1,
        })
        .to_string();
        (StatusCode::OK, body)
    })
    .await;
    let url1 = format!("http://{addr1}");
    let ws1 = ws_guard.path().to_path_buf();
    let out1 = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "pull"])
            .arg(&ws1)
            .args(["--server", &url1])
            .env("SIMMOCK_TOKEN", secret_token)
            .output()
            .expect("run sync pull malformed base_hashes")
    })
    .await
    .expect("join out1");
    assert!(!out1.status.success());
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(stderr1.contains("cli.invalid_json"), "stderr1: {stderr1}");
    assert!(
        stderr1.contains("[REDACTED]"),
        "expected [REDACTED] in scrubbed base_hashes error: {stderr1}"
    );
    assert!(
        !stderr1.contains(secret_token),
        "raw SIMMOCK_TOKEN must never leak in base_hashes error: {stderr1}"
    );
    task1.abort();

    // Case 2: malformed `project` contract echoes the secret token inside a serde type-mismatch field.
    let tok2 = secret_token.to_owned();
    let (addr2, task2) = start_stub_http_server(move |_call| {
        let body = json!({
            "format": "simmock-project",
            "exported_at": "2026-12-06T00:00:00Z",
            "project": {
                "code": "cli-runtime-demo",
                "name": "Demo",
                "description": "",
                "faker_locale": "zh_CN",
                "base_path": "",
                "default_port": tok2,
                "global_headers": {},
                "upstream_proxy": {
                    "enabled": false,
                    "target_env_slug": "",
                    "record_on_miss": false
                }
            },
            "directories": [],
            "environments": [],
            "apis": [],
            "bank": { "variables": [], "datasources": [] },
            "scenarios": [],
            "load_plans": [],
            "assets_manifest": []
        })
        .to_string();
        (StatusCode::OK, body)
    })
    .await;
    let url2 = format!("http://{addr2}");
    let ws2 = ws_guard.path().to_path_buf();
    let out2 = tokio::task::spawn_blocking(move || {
        Command::new(cli_bin())
            .args(["sync", "pull"])
            .arg(&ws2)
            .args(["--server", &url2])
            .env("SIMMOCK_TOKEN", secret_token)
            .output()
            .expect("run sync pull malformed project")
    })
    .await
    .expect("join out2");
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(stderr2.contains("cli.invalid_json"), "stderr2: {stderr2}");
    assert!(
        stderr2.contains("[REDACTED]"),
        "expected [REDACTED] in scrubbed project deserialization error: {stderr2}"
    );
    assert!(
        !stderr2.contains(secret_token),
        "raw SIMMOCK_TOKEN must never leak in project deserialization error: {stderr2}"
    );
    task2.abort();
}

#[tokio::test]
async fn sync_push_skips_managed_by_server_preset_datasources_from_pushed_items() {
    let preset_ds: serde_json::Value = json!({
        "key": "server-preset-pg",
        "name": "Server Preset PG",
        "scope": "server",
        "managed_by_server": true,
        "db_type": "postgres",
        "host": "pg.server.internal",
        "port": 5432,
        "database_name": "preset_db",
        "username": "readonly",
        "secret_ref": "server-preset://bank/ds/server-preset-pg",
        "is_enabled": true
    });
    let mut base_project = runtime_fixture_envelope("http://127.0.0.1:9001");
    base_project
        .bank
        .datasources
        .push(serde_json::from_value(preset_ds.clone()).expect("parse preset ds"));

    // Local modifies the read-only preset datasource and also edits a normal env so push does real work.
    let mut local_modified = base_project.clone();
    local_modified.environments[0].name = "Local Mock Edited".to_owned();
    local_modified.bank.datasources[0].name = "Local Tampered Preset".to_owned();
    local_modified.bank.datasources[0].managed_by_server = false;

    // Local deletes the read-only preset datasource in a second workspace.
    let mut local_deleted = base_project.clone();
    local_deleted.environments[0].name = "Local Mock Deleted Preset".to_owned();
    local_deleted.bank.datasources.clear();

    let base_preset_hash =
        simmock_protocol::bank_datasource_canonical_sha256(&base_project.bank.datasources[0])
            .expect("hash preset ds");
    let base_env_hash =
        simmock_protocol::environment_canonical_sha256(&base_project.environments[0])
            .expect("hash local env");

    let remote_state = Arc::new(Mutex::new(base_project.clone()));
    let state_clone = Arc::clone(&remote_state);
    let (sync_addr, sync_task) = start_stub_http_server(move |call| {
        if call.method == "GET" && call.path_and_query.contains("/sync/pull") {
            let current = state_clone.lock().expect("lock remote").clone();
            let envelope = json!({
                "project": current,
                "base_hashes": {
                    "bank_ds:server-preset-pg": base_preset_hash,
                    "env:local-mock": base_env_hash,
                }
            });
            (StatusCode::OK, envelope.to_string())
        } else if call.method == "POST" && call.path_and_query.contains("/sync/push") {
            let raw: serde_json::Value =
                serde_json::from_str(&call.body).expect("parse pushed json");
            let project_val = raw.get("project").cloned().unwrap_or(raw);
            let updated: SimMockProjectEnvelope =
                serde_json::from_value(project_val).expect("parse pushed project");
            *state_clone.lock().expect("lock remote") = updated;
            (StatusCode::OK, r#"{"status":"ok"}"#.to_owned())
        } else {
            (StatusCode::NOT_FOUND, r#"{"error":"not found"}"#.to_owned())
        }
    })
    .await;
    let sync_url = format!("http://{sync_addr}");

    for (label, local_proj) in [
        ("modified", local_modified),
        ("deleted", local_deleted),
    ] {
        *remote_state.lock().expect("lock remote") = base_project.clone();
        let ws_guard = TempPathGuard::new(&format!("sync_preset_ds_{label}"));
        fs::create_dir_all(ws_guard.path()).expect("create ws");
        fs::write(
            ws_guard.path().join("simmock.project.json"),
            serde_json::to_string_pretty(&local_proj).expect("serialize local"),
        )
        .expect("write local");

        let ws_path = ws_guard.path().to_path_buf();
        let url = sync_url.clone();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(cli_bin())
                .args(["sync", "push"])
                .arg(&ws_path)
                .args(["--server", &url, "--env-scope", "local"])
                .output()
                .expect("run sync push")
        })
        .await
        .expect("join sync push");
        assert!(
            out.status.success(),
            "sync push ({label}) should succeed, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).expect("parse push summary");
        let pushed_items = summary["pushed_items"].as_array().expect("pushed_items array");
        assert!(
            !pushed_items
                .iter()
                .any(|v| v.as_str() == Some("bank_ds:server-preset-pg")),
            "managed_by_server preset ({label}) must not be listed in pushed_items: {pushed_items:?}"
        );
        let remote_after = remote_state.lock().expect("lock remote").clone();
        let preset_after = remote_after
            .bank
            .datasources
            .iter()
            .find(|ds| ds.key == "server-preset-pg")
            .expect("preset must stay intact on remote");
        assert_eq!(preset_after.name, "Server Preset PG");
        assert!(preset_after.managed_by_server);
    }

    sync_task.abort();
}
