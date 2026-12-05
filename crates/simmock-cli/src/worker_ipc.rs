//! Newline-delimited JSON (`--stdio-ipc`) isolated load-worker protocol for `simmock-cli worker`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use simmock_protocol::{validate_project_secrets, SimMockProjectEnvelope};
use simmock_runner::error::sanitize_ascii;
use simmock_runner::{
    FinalWorkerReport, LoadWorker, LocalLoadWorker, LocalLoadWorkerConfig, MetricsTick, WorkSlice,
};
use simmock_template::{BilingualError, DesktopLocalPolicy};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use crate::workspace::EnvSecretProvider;

/// Canonical protocol identifier emitted in the initial `Ready` NDJSON frame.
pub const WORKER_IPC_PROTOCOL: &str = "simmock-worker-ipc";

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Control commands received one JSON object per line on `stdin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerIpcRequest {
    /// Start executing a [`WorkSlice`] on an isolated [`LocalLoadWorker`].
    StartSlice {
        /// Validated SimMock project contract envelope.
        project: Box<SimMockProjectEnvelope>,
        /// Work slice specification dispatched by the controller.
        slice: Box<WorkSlice>,
        /// Optional in-memory `.proto` sources for gRPC scenarios.
        #[serde(default)]
        proto_sources: BTreeMap<String, String>,
        /// Optional in-memory CSV datasets keyed by `asset_key` or dataset binding name.
        #[serde(default)]
        inline_csvs: BTreeMap<String, Vec<u8>>,
        /// Optional workspace asset root directory for on-disk CSV datasets.
        #[serde(default)]
        asset_root: Option<PathBuf>,
        /// Optional workspace SQLite root directory.
        #[serde(default)]
        sqlite_root: Option<PathBuf>,
        /// Optional local mock listening port for desktop loop prevention.
        #[serde(default)]
        local_mock_port: Option<u16>,
        /// Optional initial variables (for example produced by `setup_steps`).
        #[serde(default)]
        initial_vars: BTreeMap<String, serde_json::Value>,
        /// Optional per-request timeout override in milliseconds.
        #[serde(default)]
        request_timeout_ms: Option<u64>,
    },
    /// Request immediate cancellation of an active slice.
    StopSlice {
        /// Identifier of the slice to stop.
        slice_id: String,
    },
    /// Gracefully stop any active slices and terminate the worker process.
    Shutdown,
}

/// Telemetry and status frames emitted one compact JSON object per line on `stdout`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerIpcResponse {
    /// Handshake frame emitted immediately once stdin/stdout IPC is ready.
    Ready {
        /// Protocol identifier (`"simmock-worker-ipc"`).
        protocol: String,
    },
    /// Periodic 1-second metrics tick emitted while a slice is running.
    Tick {
        /// Metrics tick payload.
        tick: MetricsTick,
    },
    /// Final worker report emitted when a slice completes or stops.
    Report {
        /// Aggregated slice report including compressed HDR histogram snapshot.
        report: FinalWorkerReport,
    },
    /// Acknowledgement emitted after handling a `StopSlice` command.
    Stopped {
        /// Identifier of the stopped slice.
        slice_id: String,
    },
    /// Structured bilingual error frame (non-fatal to the IPC session).
    Error {
        /// Associated slice identifier, if applicable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slice_id: Option<String>,
        /// Bilingual error payload.
        error: BilingualError,
    },
}

/// Runs the NDJSON `worker --stdio-ipc` loop until `Shutdown` or `stdin` EOF.
pub async fn run_stdio_ipc() -> Result<(), BilingualError> {
    let (out_tx, mut out_rx) = mpsc::channel::<WorkerIpcResponse>(256);

    let writer_handle = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(frame) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&frame) else {
                continue;
            };
            line.push('\n');
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.flush().await.is_err() {
                break;
            }
        }
        let _ = stdout.flush().await;
    });

    let _ = out_tx
        .send(WorkerIpcResponse::Ready {
            protocol: WORKER_IPC_PROTOCOL.to_owned(),
        })
        .await;

    let active_workers: Arc<Mutex<HashMap<String, Arc<LocalLoadWorker>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut slice_tasks: HashMap<String, JoinHandle<()>> = HashMap::new();

    let mut lines = BufReader::new(tokio::io::stdin()).lines();

    loop {
        // Reap finished task handles to prevent unbounded growth in long-lived worker sessions.
        slice_tasks.retain(|_, handle| !handle.is_finished());

        let next_line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break, // stdin EOF -> cancel active slices and exit 0
            Err(_) => break,
        };

        let trimmed = next_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request: WorkerIpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                let detail = err.to_string();
                let _ = out_tx
                    .send(WorkerIpcResponse::Error {
                        slice_id: None,
                        error: BilingualError::new(
                            "cli.worker_ipc_invalid_message",
                            format!("无法解析 Worker IPC JSON 指令: {detail}"),
                            format!(
                                "Failed to parse worker IPC JSON message: {}",
                                sanitize_ascii(&detail)
                            ),
                        ),
                    })
                    .await;
                continue;
            }
        };

        match request {
            WorkerIpcRequest::StartSlice {
                project,
                slice,
                proto_sources,
                inline_csvs,
                asset_root,
                sqlite_root,
                local_mock_port,
                initial_vars,
                request_timeout_ms,
            } => {
                let project = *project;
                let slice = *slice;
                let slice_id = slice.slice_id.clone();
                if let Err(err) = validate_project_secrets(&project) {
                    let _ = out_tx
                        .send(WorkerIpcResponse::Error {
                            slice_id: Some(slice_id),
                            error: err,
                        })
                        .await;
                    continue;
                }

                let sla_rules = project
                    .load_plans
                    .iter()
                    .find(|p| p.id == slice.plan_id)
                    .map(|p| p.sla_rules.clone())
                    .unwrap_or_default();

                let mut worker_cfg = LocalLoadWorkerConfig::new(
                    project,
                    Arc::new(DesktopLocalPolicy::default()),
                    Arc::new(EnvSecretProvider),
                )
                .with_proto_sources(proto_sources)
                .with_inline_csvs(inline_csvs)
                .with_asset_root(asset_root)
                .with_sqlite_root(sqlite_root)
                .with_local_mock_port(local_mock_port)
                .with_initial_vars(initial_vars)
                .with_sla_rules(sla_rules);

                if let Some(timeout_ms) = request_timeout_ms {
                    worker_cfg = worker_cfg.with_request_timeout_ms(timeout_ms);
                }

                let worker = Arc::new(LocalLoadWorker::new(worker_cfg));
                {
                    let mut guard = active_workers.lock().await;
                    if guard.contains_key(&slice_id) {
                        let _ = out_tx
                            .send(WorkerIpcResponse::Error {
                                slice_id: Some(slice_id.clone()),
                                error: BilingualError::new(
                                    "cli.worker_slice_already_active",
                                    format!("分片 `{slice_id}` 已在运行中"),
                                    format!(
                                        "Slice `{}` is already active",
                                        sanitize_ascii(&slice_id)
                                    ),
                                ),
                            })
                            .await;
                        continue;
                    }
                    guard.insert(slice_id.clone(), Arc::clone(&worker));
                }

                let active_workers_task = Arc::clone(&active_workers);
                let out_tx_task = out_tx.clone();
                let slice_id_task = slice_id.clone();
                let handle = tokio::spawn(async move {
                    let (tick_tx, mut tick_rx) = mpsc::channel::<MetricsTick>(64);
                    let tick_out_tx = out_tx_task.clone();
                    let tick_forwarder = tokio::spawn(async move {
                        while let Some(tick) = tick_rx.recv().await {
                            if tick_out_tx.send(WorkerIpcResponse::Tick { tick }).await.is_err() {
                                break;
                            }
                        }
                    });

                    let result = worker.execute_slice(slice, tick_tx).await;
                    let _ = tick_forwarder.await;
                    active_workers_task.lock().await.remove(&slice_id_task);

                    match result {
                        Ok(report) => {
                            let _ = out_tx_task.send(WorkerIpcResponse::Report { report }).await;
                        }
                        Err(error) => {
                            let _ = out_tx_task
                                .send(WorkerIpcResponse::Error {
                                    slice_id: Some(slice_id_task),
                                    error,
                                })
                                .await;
                        }
                    }
                });
                slice_tasks.insert(slice_id, handle);
            }
            WorkerIpcRequest::StopSlice { slice_id } => {
                let worker = active_workers.lock().await.get(&slice_id).cloned();
                if let Some(worker) = worker {
                    match worker.stop_slice(&slice_id).await {
                        Ok(()) => {
                            let _ = out_tx.send(WorkerIpcResponse::Stopped { slice_id }).await;
                        }
                        Err(error) => {
                            let _ = out_tx
                                .send(WorkerIpcResponse::Error {
                                    slice_id: Some(slice_id),
                                    error,
                                })
                                .await;
                        }
                    }
                } else {
                    let _ = out_tx.send(WorkerIpcResponse::Stopped { slice_id }).await;
                }
            }
            WorkerIpcRequest::Shutdown => break,
        }
    }

    // Cancel all active slices and await graceful completion before flushing stdout.
    let remaining: Vec<(String, Arc<LocalLoadWorker>)> = {
        let guard = active_workers.lock().await;
        guard
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect()
    };
    for (slice_id, worker) in remaining {
        let _ = worker.stop_slice(&slice_id).await;
    }

    for (_, mut handle) in slice_tasks {
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    }

    drop(out_tx);
    let _ = writer_handle.await;
    Ok(())
}
