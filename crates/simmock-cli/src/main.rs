//! Command-line interface and isolated load-test worker for SimMock.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use simmock_protocol::{
    project_canonical_sha256, validate_project_json_secrets, validate_project_secrets,
    SimMockProjectEnvelope,
};
use simmock_template::BilingualError;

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
}

#[derive(Debug, Args)]
struct WorkerArgs {
    /// Communicate with the controller over newline-delimited JSON on stdio.
    #[arg(long)]
    stdio_ipc: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormat {
    Simmock,
    Postman,
    Openapi,
    Curl,
    Har,
    Proto,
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EnvScopeArg {
    Local,
    Server,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ConflictStrategyArg {
    Abort,
    PreferLocal,
    PreferRemote,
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

fn format_workspace_info() -> String {
    format!(
        "simmock-cli -> ({}, {})",
        simmock_protocol::crate_name(),
        simmock_runner::crate_name()
    )
}

fn resolve_project_file(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("simmock.project.json")
    } else {
        path.to_path_buf()
    }
}

fn execute_validate(args: &ValidateArgs) -> Result<String, BilingualError> {
    let target = resolve_project_file(&args.path);
    let raw = fs::read_to_string(&target).map_err(|err| {
        BilingualError::new(
            "cli.io_error",
            format!("无法读取项目契约文件 `{}`: {err}", target.display()),
            format!(
                "Failed to read project contract file `{}`: {err}",
                target.display()
            ),
        )
    })?;

    let raw_value: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        BilingualError::new(
            "cli.invalid_json",
            format!("项目契约 JSON 解析失败 `{}`: {err}", target.display()),
            format!(
                "Failed to parse project contract JSON `{}`: {err}",
                target.display()
            ),
        )
    })?;

    validate_project_json_secrets(&raw_value)?;

    let envelope: SimMockProjectEnvelope = serde_json::from_value(raw_value).map_err(|err| {
        BilingualError::new(
            "cli.invalid_json",
            format!("项目契约 JSON 解析失败 `{}`: {err}", target.display()),
            format!(
                "Failed to parse project contract JSON `{}`: {err}",
                target.display()
            ),
        )
    })?;

    validate_project_secrets(&envelope)?;

    if args.strict && envelope.project.code.trim().is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_project_code",
            "严格校验失败：project.code 不能为空",
            "Strict validation failed: project.code must not be empty",
        ));
    }

    let digest = project_canonical_sha256(&envelope)?;
    Ok(format!(
        "OK: `{}` validated (project={}, sha256={})",
        target.display(),
        envelope.project.code,
        digest
    ))
}

fn runtime_pending(command_name: &str) -> Result<String, BilingualError> {
    Err(BilingualError::new(
        "cli.runtime_pending",
        format!("命令 `{command_name}` 运行时执行器将在 Runner 迭代中接入"),
        format!("Command `{command_name}` runtime executor is scheduled for the runner iteration"),
    ))
}

fn run_cli(cli: Cli) -> Result<Option<String>, BilingualError> {
    if cli.info {
        return Ok(Some(format_workspace_info()));
    }

    let Some(command) = cli.command else {
        return Ok(None);
    };

    let output = match command {
        Commands::Validate(args) => execute_validate(&args)?,
        Commands::Mock(mock) => match mock.command {
            MockCommands::Serve(args) => {
                let _ = (args.dir, args.port, args.lan);
                runtime_pending("mock serve")?
            }
        },
        Commands::Run(args) => {
            let _ = (args.dir, args.scenario, args.env, args.junit);
            runtime_pending("run")?
        }
        Commands::Load(args) => {
            let _ = (args.dir, args.plan, args.push_server, args.token_env, args.confirm_target);
            runtime_pending("load")?
        }
        Commands::Worker(args) => {
            let _ = args.stdio_ipc;
            runtime_pending("worker")?
        }
        Commands::Import(args) => {
            let _ = (args.format, args.input, args.output);
            runtime_pending("import")?
        }
        Commands::Export(args) => {
            let _ = (args.dir, args.format, args.output);
            runtime_pending("export")?
        }
        Commands::Sync(sync) => match sync.command {
            SyncCommands::Pull(args) => {
                let _ = (args.dir, args.server, args.env_scope);
                runtime_pending("sync pull")?
            }
            SyncCommands::Push(args) => {
                let _ = (args.dir, args.server, args.env_scope, args.conflict);
                runtime_pending("sync push")?
            }
        },
    };

    Ok(Some(output))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(Some(msg)) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            let payload = serde_json::to_string_pretty(&err)
                .unwrap_or_else(|_| err.to_string());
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
            &["simmock-cli", "worker", "--stdio-ipc"],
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

    #[test]
    fn info_flag_runs_cleanly() {
        let cli = Cli::try_parse_from(["simmock-cli", "--info"]).expect("parse --info");
        let output = run_cli(cli).expect("run_cli --info");
        assert_eq!(
            output.as_deref(),
            Some("simmock-cli -> (simmock-protocol, simmock-runner)")
        );
    }
}
