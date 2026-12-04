use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_simmock-cli")
}

fn temp_file_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("simmock_cli_smoke_{}_{}", std::process::id(), name))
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
    let valid_path = temp_file_path("valid.json");
    fs::write(&valid_path, valid_project_json()).expect("write valid fixture");

    let ok_out = Command::new(cli_bin())
        .arg("validate")
        .arg(&valid_path)
        .arg("--strict")
        .output()
        .expect("run validate on valid fixture");
    let _ = fs::remove_file(&valid_path);

    assert!(
        ok_out.status.success(),
        "expected validate to succeed, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let leak_path = temp_file_path("leak.json");
    fs::write(&leak_path, secret_leaking_project_json()).expect("write leaking fixture");

    let err_out = Command::new(cli_bin())
        .arg("validate")
        .arg(&leak_path)
        .output()
        .expect("run validate on leaking fixture");
    let _ = fs::remove_file(&leak_path);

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
fn runtime_pending_subcommands_return_structured_bilingual_notice() {
    let out = Command::new(cli_bin())
        .args(["worker", "--stdio-ipc"])
        .output()
        .expect("run worker --stdio-ipc");
    assert!(
        !out.status.success(),
        "runtime-pending command should exit non-zero cleanly"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cli.runtime_pending"),
        "expected structured bilingual notice in stderr, got: {stderr}"
    );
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
