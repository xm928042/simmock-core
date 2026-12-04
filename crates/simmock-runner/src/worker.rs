//! Three-phase scenario primitives and distributed/subprocess load-worker protocol.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::BilingualError;

/// Execution phase within a unified three-phase scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioPhase {
    /// Pre-test preparation steps (for example seeding DB/Redis or acquiring tokens).
    Setup,
    /// Core scenario steps looped concurrently by virtual users during load tests.
    Main,
    /// Post-test cleanup steps (for example rolling back test fixtures).
    Teardown,
}

/// A unit of load-generation work dispatched by a controller to a [`LoadWorker`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WorkSlice {
    /// Unique identifier for this slice execution.
    pub slice_id: String,
    /// Load plan identifier being executed.
    pub plan_id: String,
    /// Target scenario identifier.
    pub scenario_id: String,
    /// Target environment slug.
    pub target_env_slug: String,
    /// Zero-based worker index in the worker pool.
    pub worker_index: u32,
    /// Total number of workers participating in this run.
    pub total_workers: u32,
    /// Maximum virtual users allocated to this slice.
    pub max_vus: u32,
    /// Optional open-loop target arrival rate (requests per second).
    pub target_rps: Option<f64>,
    /// Execution duration in seconds.
    pub duration_sec: u64,
    /// Starting row offset for partitioned CSV parameterization.
    pub csv_offset: u64,
    /// Stride between CSV rows consumed by this worker.
    pub csv_stride: u64,
}

/// Periodic (1-second) telemetry tick emitted by a [`LoadWorker`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MetricsTick {
    /// Identifier of the slice emitting this tick.
    pub slice_id: String,
    /// Elapsed milliseconds since slice start.
    pub elapsed_ms: u64,
    /// Currently active virtual users.
    pub active_vus: u32,
    /// Cumulative requests completed.
    pub requests_total: u64,
    /// Cumulative failed requests.
    pub requests_failed: u64,
    /// Instantaneous requests per second in the reporting window.
    pub rps: f64,
    /// 50th-percentile latency in milliseconds.
    pub p50_ms: f64,
    /// 90th-percentile latency in milliseconds.
    pub p90_ms: f64,
    /// 95th-percentile latency in milliseconds.
    pub p95_ms: f64,
    /// 99th-percentile latency in milliseconds.
    pub p99_ms: f64,
    /// Cumulative outbound bytes sent.
    pub bytes_sent: u64,
    /// Cumulative inbound bytes received.
    pub bytes_received: u64,
}

/// Final summary and serialized HDR histogram snapshot returned when a slice ends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FinalWorkerReport {
    /// Identifier of the completed slice.
    pub slice_id: String,
    /// Zero-based worker index.
    pub worker_index: u32,
    /// Total execution duration in milliseconds.
    pub duration_ms: u64,
    /// Total requests executed by this worker.
    pub requests_total: u64,
    /// Total failed requests observed by this worker.
    pub requests_failed: u64,
    /// Error ratio (`0.0..=1.0`).
    pub error_rate: f64,
    /// 50th-percentile latency in milliseconds.
    pub p50_ms: f64,
    /// 90th-percentile latency in milliseconds.
    pub p90_ms: f64,
    /// 95th-percentile latency in milliseconds.
    pub p95_ms: f64,
    /// 99th-percentile latency in milliseconds.
    pub p99_ms: f64,
    /// 99.9th-percentile latency in milliseconds.
    pub p99_9_ms: f64,
    /// Base64-encoded compressed HDR histogram snapshot for cross-worker merging.
    pub histogram_snapshot_b64: String,
    /// Non-fatal or terminal bilingual errors encountered during execution.
    pub errors: Vec<BilingualError>,
}

/// Worker execution contract shared across `simmock-cli worker --stdio-ipc` and distributed nodes.
#[async_trait::async_trait]
pub trait LoadWorker: Send + Sync {
    /// Runs `slice`, streaming periodic [`MetricsTick`] updates and returning [`FinalWorkerReport`].
    async fn execute_slice(
        &self,
        slice: WorkSlice,
        on_tick: tokio::sync::mpsc::Sender<MetricsTick>,
    ) -> Result<FinalWorkerReport, BilingualError>;

    /// Stops an in-flight slice identified by `slice_id`.
    async fn stop_slice(&self, slice_id: &str) -> Result<(), BilingualError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubWorker;

    #[async_trait::async_trait]
    impl LoadWorker for StubWorker {
        async fn execute_slice(
            &self,
            slice: WorkSlice,
            on_tick: tokio::sync::mpsc::Sender<MetricsTick>,
        ) -> Result<FinalWorkerReport, BilingualError> {
            let _ = on_tick
                .send(MetricsTick {
                    slice_id: slice.slice_id.clone(),
                    elapsed_ms: 1000,
                    active_vus: slice.max_vus,
                    requests_total: 100,
                    requests_failed: 0,
                    rps: 100.0,
                    p50_ms: 4.2,
                    p90_ms: 8.1,
                    p95_ms: 10.5,
                    p99_ms: 15.0,
                    bytes_sent: 1024,
                    bytes_received: 2048,
                })
                .await;

            Ok(FinalWorkerReport {
                slice_id: slice.slice_id,
                worker_index: slice.worker_index,
                duration_ms: 1000,
                requests_total: 100,
                requests_failed: 0,
                error_rate: 0.0,
                p50_ms: 4.2,
                p90_ms: 8.1,
                p95_ms: 10.5,
                p99_ms: 15.0,
                p99_9_ms: 18.0,
                histogram_snapshot_b64: String::new(),
                errors: Vec::new(),
            })
        }

        async fn stop_slice(&self, _slice_id: &str) -> Result<(), BilingualError> {
            Ok(())
        }
    }

    #[test]
    fn scenario_phase_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&ScenarioPhase::Setup).expect("serialize"),
            "\"setup\""
        );
        assert_eq!(
            serde_json::to_string(&ScenarioPhase::Main).expect("serialize"),
            "\"main\""
        );
        assert_eq!(
            serde_json::to_string(&ScenarioPhase::Teardown).expect("serialize"),
            "\"teardown\""
        );
    }

    #[tokio::test]
    async fn load_worker_streams_ticks_and_returns_final_report() {
        let worker = StubWorker;
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let slice = WorkSlice {
            slice_id: "slice-0".to_string(),
            plan_id: "plan-checkout".to_string(),
            scenario_id: "scn-checkout".to_string(),
            target_env_slug: "local-mock".to_string(),
            worker_index: 0,
            total_workers: 1,
            max_vus: 10,
            target_rps: Some(100.0),
            duration_sec: 1,
            csv_offset: 0,
            csv_stride: 1,
        };

        let report = worker
            .execute_slice(slice, tx)
            .await
            .expect("worker execution succeeds");
        let tick = rx.recv().await.expect("tick emitted");
        assert_eq!(tick.slice_id, "slice-0");
        assert_eq!(report.requests_total, 100);
        worker.stop_slice("slice-0").await.expect("stop succeeds");
    }
}
