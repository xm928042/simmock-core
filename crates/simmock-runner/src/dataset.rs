//! CSV parameterization dataset loader, partitioner, and concurrent row distributor.

use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rand::Rng as _;
use serde_json::{Map, Value};
use simmock_protocol::DatasetSharingMode;

use crate::error::{self, BilingualError};

/// Maximum allowed byte size for a single CSV dataset (64 MiB).
pub const MAX_CSV_DATASET_BYTES: usize = 64 * 1024 * 1024;

/// Deterministic stride partition assigned to a worker (`offset + k * stride`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatasetPartition {
    /// Zero-based starting row index for this worker.
    pub offset: u64,
    /// Step size between rows assigned to this worker (`0` is treated as `1`).
    pub stride: u64,
}

impl Default for DatasetPartition {
    fn default() -> Self {
        Self {
            offset: 0,
            stride: 1,
        }
    }
}

impl DatasetPartition {
    /// Constructs a partition, normalizing `stride == 0` to `1`.
    #[must_use]
    pub const fn new(offset: u64, stride: u64) -> Self {
        Self {
            offset,
            stride: if stride == 0 { 1 } else { stride },
        }
    }

    /// Returns the effective non-zero stride (`0` treated as `1`).
    #[must_use]
    pub const fn effective_stride(&self) -> u64 {
        if self.stride == 0 {
            1
        } else {
            self.stride
        }
    }
}

/// Shared, thread-safe CSV dataset supporting deterministic worker partitioning and row distribution.
#[derive(Debug, Clone)]
pub struct CsvDataset {
    name: String,
    headers: Arc<Vec<String>>,
    rows: Arc<Vec<Vec<String>>>,
    sharing_mode: DatasetSharingMode,
    partition: DatasetPartition,
    cursor: Arc<AtomicU64>,
}

impl CsvDataset {
    /// Parses a CSV dataset from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns `runner.dataset_error` if `bytes` exceeds [`MAX_CSV_DATASET_BYTES`], fails CSV
    /// parsing, or yields zero data rows.
    pub fn from_bytes(
        name: impl Into<String>,
        bytes: &[u8],
        has_header: bool,
        sharing_mode: DatasetSharingMode,
        partition: DatasetPartition,
    ) -> Result<Self, BilingualError> {
        let name = name.into();
        if bytes.len() > MAX_CSV_DATASET_BYTES {
            return Err(error::dataset_error(
                format!(
                    "数据集 `{name}` 大小（{} 字节）超出上限（{MAX_CSV_DATASET_BYTES} 字节）",
                    bytes.len()
                ),
                format!(
                    "dataset `{name}` size ({} bytes) exceeds limit ({MAX_CSV_DATASET_BYTES} bytes)",
                    bytes.len()
                ),
            ));
        }

        // Strip leading UTF-8 BOM if present at start of byte stream.
        let cleaned = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

        let mut reader = csv::ReaderBuilder::new()
            .has_headers(has_header)
            .flexible(true)
            .from_reader(cleaned);

        let raw_headers: Vec<String> = if has_header {
            let hdrs = reader.headers().map_err(|err| {
                error::dataset_error(
                    format!("解析数据集 `{name}` 表头失败：{err}"),
                    format!("failed to parse headers for dataset `{name}`: {err}"),
                )
            })?;
            hdrs.iter()
                .enumerate()
                .map(|(idx, cell)| {
                    if idx == 0 {
                        cell.strip_prefix('\u{feff}').unwrap_or(cell).to_owned()
                    } else {
                        cell.to_owned()
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        let mut rows: Vec<Vec<String>> = Vec::new();
        for (row_idx, record_res) in reader.records().enumerate() {
            let record = record_res.map_err(|err| {
                error::dataset_error(
                    format!("解析数据集 `{name}` 第 {} 行失败：{err}", row_idx + 1),
                    format!(
                        "failed to parse row {} of dataset `{name}`: {err}",
                        row_idx + 1
                    ),
                )
            })?;
            let row: Vec<String> = record
                .iter()
                .enumerate()
                .map(|(col_idx, cell)| {
                    if !has_header && row_idx == 0 && col_idx == 0 {
                        cell.strip_prefix('\u{feff}').unwrap_or(cell).to_owned()
                    } else {
                        cell.to_owned()
                    }
                })
                .collect();
            rows.push(row);
        }

        if rows.is_empty() {
            return Err(error::dataset_error(
                format!("数据集 `{name}` 不包含任何数据行"),
                format!("dataset `{name}` contains no data rows"),
            ));
        }

        let max_row_cols = rows.iter().map(Vec::len).max().unwrap_or(0);
        let col_count = raw_headers.len().max(max_row_cols);
        let headers: Vec<String> = if has_header {
            (0..col_count)
                .map(|idx| match raw_headers.get(idx) {
                    Some(col) if !col.trim().is_empty() => col.clone(),
                    _ => format!("col_{idx}"),
                })
                .collect()
        } else {
            (0..col_count).map(|idx| format!("col_{idx}")).collect()
        };

        Ok(Self {
            name,
            headers: Arc::new(headers),
            rows: Arc::new(rows),
            sharing_mode,
            partition,
            cursor: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Loads a CSV dataset from disk, enforcing optional `asset_root` containment and size bounds.
    ///
    /// # Errors
    ///
    /// Returns `runner.dataset_error` on path traversal, symlink escape, missing/oversized file,
    /// or CSV parse errors.
    pub fn from_file(
        name: impl Into<String>,
        relative_or_path: &Path,
        asset_root: Option<&Path>,
        has_header: bool,
        sharing_mode: DatasetSharingMode,
        partition: DatasetPartition,
    ) -> Result<Self, BilingualError> {
        let name = name.into();
        let resolved_path = resolve_dataset_path(&name, relative_or_path, asset_root)?;

        let file = File::open(&resolved_path).map_err(|err| {
            error::dataset_error(
                format!("无法打开数据集 `{name}` 文件：{err}"),
                format!("failed to open dataset `{name}` file: {err}"),
            )
        })?;

        let meta = file.metadata().map_err(|err| {
            error::dataset_error(
                format!("无法读取数据集 `{name}` 文件元数据：{err}"),
                format!("failed to read metadata for dataset `{name}`: {err}"),
            )
        })?;
        if meta.is_dir() {
            return Err(error::dataset_error(
                format!("数据集 `{name}` 路径指向目录而非文件"),
                format!("dataset `{name}` path points to a directory rather than a file"),
            ));
        }
        if meta.len() > MAX_CSV_DATASET_BYTES as u64 {
            return Err(error::dataset_error(
                format!(
                    "数据集 `{name}` 文件大小（{} 字节）超出上限（{MAX_CSV_DATASET_BYTES} 字节）",
                    meta.len()
                ),
                format!(
                    "dataset `{name}` file size ({} bytes) exceeds limit ({MAX_CSV_DATASET_BYTES} bytes)",
                    meta.len()
                ),
            ));
        }

        // TOCTOU-safe bounded read: read at most MAX_CSV_DATASET_BYTES + 1 bytes.
        let mut buf = Vec::new();
        file.take((MAX_CSV_DATASET_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|err| {
                error::dataset_error(
                    format!("读取数据集 `{name}` 文件失败：{err}"),
                    format!("failed to read dataset `{name}` file: {err}"),
                )
            })?;

        if buf.len() > MAX_CSV_DATASET_BYTES {
            return Err(error::dataset_error(
                format!(
                    "数据集 `{name}` 内容超出上限（{MAX_CSV_DATASET_BYTES} 字节）"
                ),
                format!(
                    "dataset `{name}` content exceeds limit ({MAX_CSV_DATASET_BYTES} bytes)"
                ),
            ));
        }

        Self::from_bytes(name, &buf, has_header, sharing_mode, partition)
    }

    /// Returns the logical dataset namespace name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the resolved column header names.
    #[must_use]
    pub fn headers(&self) -> &[String] {
        &self.headers
    }

    /// Returns the active row sharing mode.
    #[must_use]
    pub const fn sharing_mode(&self) -> DatasetSharingMode {
        self.sharing_mode
    }

    /// Returns the active worker partition.
    #[must_use]
    pub const fn partition(&self) -> DatasetPartition {
        self.partition
    }

    /// Returns the total number of data rows before partitioning.
    #[must_use]
    pub fn total_rows(&self) -> usize {
        self.rows.len()
    }

    /// Returns the exact number of rows accessible under this dataset's `(offset, stride)` partition.
    #[must_use]
    pub fn partition_row_count(&self) -> usize {
        let total = self.rows.len() as u64;
        let offset = self.partition.offset;
        if offset >= total {
            return 0;
        }
        let stride = self.partition.effective_stride();
        let count = (total - 1 - offset) / stride + 1;
        usize::try_from(count).unwrap_or(usize::MAX)
    }

    /// Returns the next row as a JSON object map according to `sharing_mode` and `partition`,
    /// or `None` when the partition is empty or `UniqueOnce` is exhausted.
    #[must_use]
    pub fn next_row(&self) -> Option<Map<String, Value>> {
        let partition_count = self.partition_row_count() as u64;
        if partition_count == 0 {
            return None;
        }

        let k = match self.sharing_mode {
            DatasetSharingMode::Sequential => {
                let seq = self.cursor.fetch_add(1, Ordering::Relaxed);
                seq % partition_count
            }
            DatasetSharingMode::Random => rand::thread_rng().gen_range(0..partition_count),
            DatasetSharingMode::UniqueOnce => {
                let mut cur = self.cursor.load(Ordering::Acquire);
                loop {
                    if cur >= partition_count {
                        return None;
                    }
                    match self.cursor.compare_exchange_weak(
                        cur,
                        cur + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(prev) => break prev,
                        Err(next) => cur = next,
                    }
                }
            }
        };

        let stride = self.partition.effective_stride();
        let global_idx = usize::try_from(self.partition.offset.checked_add(k.checked_mul(stride)?)?)
            .ok()?;
        let row = self.rows.get(global_idx)?;

        let mut map = Map::with_capacity(self.headers.len());
        for (idx, header) in self.headers.iter().enumerate() {
            let cell = row.get(idx).cloned().unwrap_or_default();
            map.insert(header.clone(), Value::String(cell));
        }
        Some(map)
    }

    /// Convenience wrapper returning [`Self::next_row`] as a [`Value::Object`].
    #[must_use]
    pub fn next_row_value(&self) -> Option<Value> {
        self.next_row().map(Value::Object)
    }
}

fn resolve_dataset_path(
    name: &str,
    relative_or_path: &Path,
    asset_root: Option<&Path>,
) -> Result<PathBuf, BilingualError> {
    if relative_or_path.as_os_str().is_empty() {
        return Err(error::dataset_error(
            format!("数据集 `{name}` 文件路径不能为空"),
            format!("file path for dataset `{name}` must not be empty"),
        ));
    }

    if let Some(raw_str) = relative_or_path.to_str() {
        if raw_str.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
            return Err(error::dataset_error(
                format!("数据集 `{name}` 文件路径包含非法控制字符"),
                format!("file path for dataset `{name}` contains forbidden control characters"),
            ));
        }
    }

    let Some(root) = asset_root else {
        return Ok(relative_or_path.to_path_buf());
    };

    if relative_or_path.is_absolute() {
        return Err(error::dataset_error(
            format!("配置了 asset_root 时，数据集 `{name}` 禁止使用绝对路径"),
            format!("dataset `{name}` forbids absolute paths when asset_root is configured"),
        ));
    }

    let mut normal_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in relative_or_path.components() {
        match component {
            Component::Normal(part) => normal_parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(error::dataset_error(
                    format!("数据集 `{name}` 路径包含越界组件，已拒绝"),
                    format!("path for dataset `{name}` contains forbidden traversal or root component"),
                ));
            }
        }
    }

    if normal_parts.is_empty() {
        return Err(error::dataset_error(
            format!("数据集 `{name}` 路径必须指向具体 CSV 文件"),
            format!("path for dataset `{name}` must reference a concrete CSV file"),
        ));
    }

    let canonical_root = std::fs::canonicalize(root).map_err(|err| {
        error::dataset_error(
            format!("无法规范化 asset_root 目录：{err}"),
            format!("failed to canonicalize asset_root directory: {err}"),
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(error::dataset_error(
            "asset_root 必须指向已存在的目录",
            "asset_root must point to an existing directory",
        ));
    }

    // Walk component-by-component to catch symlink escapes, dangling symlinks, and directory targets.
    let mut current = canonical_root.clone();
    for (idx, part) in normal_parts.iter().enumerate() {
        let is_last = idx + 1 == normal_parts.len();
        let next = current.join(part);

        let meta = std::fs::symlink_metadata(&next).map_err(|err| {
            error::dataset_error(
                format!("数据集 `{name}` 文件不存在或无法访问：{err}"),
                format!("dataset `{name}` file does not exist or is inaccessible: {err}"),
            )
        })?;

        let resolved = std::fs::canonicalize(&next).map_err(|err| {
            if meta.file_type().is_symlink() {
                error::dataset_error(
                    format!("数据集 `{name}` 命中无效或悬空符号链接，已拒绝：{err}"),
                    format!("dataset `{name}` path hits an invalid or dangling symlink: {err}"),
                )
            } else {
                error::dataset_error(
                    format!("无法规范化数据集 `{name}` 路径组件：{err}"),
                    format!("failed to canonicalize dataset `{name}` path component: {err}"),
                )
            }
        })?;

        if !resolved.starts_with(&canonical_root) {
            return Err(error::dataset_error(
                format!("数据集 `{name}` 路径逃逸出 asset_root，已拒绝"),
                format!("dataset `{name}` path escapes asset_root"),
            ));
        }

        if is_last && resolved.is_dir() {
            return Err(error::dataset_error(
                format!("数据集 `{name}` 路径指向目录而非文件"),
                format!("dataset `{name}` path points to a directory rather than a file"),
            ));
        }

        current = resolved;
    }

    Ok(current)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::atomic::Ordering;
    use std::thread;

    use serde_json::json;

    use super::*;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "simmock-dataset-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn from_bytes_with_header_bom_blank_header_and_flexible_rows() {
        let raw = "\u{feff}sku,,price\nSKU-1,alpha,10\nSKU-2,beta\nSKU-3,gamma,30,extra\n";
        let ds = CsvDataset::from_bytes(
            "items",
            raw.as_bytes(),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect("parse csv with header and bom");

        assert_eq!(ds.name(), "items");
        assert_eq!(ds.total_rows(), 3);
        assert_eq!(ds.partition_row_count(), 3);
        assert_eq!(ds.headers(), &["sku", "col_1", "price", "col_3"]);

        assert_eq!(
            ds.next_row_value(),
            Some(json!({"sku": "SKU-1", "col_1": "alpha", "price": "10", "col_3": ""}))
        );
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"sku": "SKU-2", "col_1": "beta", "price": "", "col_3": ""}))
        );
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"sku": "SKU-3", "col_1": "gamma", "price": "30", "col_3": "extra"}))
        );
        // Sequential wraps cleanly around to row 0.
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"sku": "SKU-1", "col_1": "alpha", "price": "10", "col_3": ""}))
        );
    }

    #[test]
    fn from_bytes_without_header_generates_positional_columns() {
        let raw = "\u{feff}alice,100\nbob,200,vip\n";
        let ds = CsvDataset::from_bytes(
            "users",
            raw.as_bytes(),
            false,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect("parse headerless csv");

        assert_eq!(ds.total_rows(), 2);
        assert_eq!(ds.headers(), &["col_0", "col_1", "col_2"]);
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"col_0": "alice", "col_1": "100", "col_2": ""}))
        );
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"col_0": "bob", "col_1": "200", "col_2": "vip"}))
        );
    }

    #[test]
    fn from_bytes_rejects_empty_and_oversized_datasets() {
        let empty = CsvDataset::from_bytes(
            "empty",
            b"",
            false,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("empty csv must fail");
        assert_eq!(empty.code, "runner.dataset_error");
        assert!(empty.en.is_ascii());
        assert!(!empty.zh.is_ascii());

        let header_only = CsvDataset::from_bytes(
            "header_only",
            b"id,name\n",
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("header-only csv must fail");
        assert_eq!(header_only.code, "runner.dataset_error");

        let oversized = vec![b'a'; MAX_CSV_DATASET_BYTES + 1];
        let err = CsvDataset::from_bytes(
            "huge",
            &oversized,
            false,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("oversized csv must fail");
        assert_eq!(err.code, "runner.dataset_error");
        assert!(err.en.is_ascii());
    }

    #[test]
    fn partition_stride_splits_rows_disjointly_and_handles_edge_cases() {
        let mut csv = String::from("id\n");
        for i in 0..10 {
            csv.push_str(&format!("row-{i}\n"));
        }

        let mut seen = BTreeSet::new();
        let mut total_partitioned = 0usize;
        for offset in 0..3_u64 {
            let ds = CsvDataset::from_bytes(
                "sharded",
                csv.as_bytes(),
                true,
                DatasetSharingMode::UniqueOnce,
                DatasetPartition { offset, stride: 3 },
            )
            .expect("parse sharded");
            let expected_count = if offset == 0 { 4 } else { 3 };
            assert_eq!(ds.partition_row_count(), expected_count);
            total_partitioned += ds.partition_row_count();

            let mut collected = Vec::new();
            while let Some(row) = ds.next_row() {
                let id = row["id"].as_str().expect("id string").to_owned();
                assert!(seen.insert(id.clone()), "duplicate row across shards: {id}");
                collected.push(id);
            }
            assert_eq!(collected.len(), expected_count);
            // Exhausted UniqueOnce keeps returning None without wrapping.
            assert!(ds.next_row().is_none());
            assert!(ds.next_row().is_none());
        }
        assert_eq!(total_partitioned, 10);
        assert_eq!(seen.len(), 10);

        // stride == 0 treated as 1
        let zero_stride = CsvDataset::from_bytes(
            "zero_stride",
            csv.as_bytes(),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition {
                offset: 0,
                stride: 0,
            },
        )
        .expect("parse zero stride");
        assert_eq!(zero_stride.partition_row_count(), 10);

        // offset >= total_rows yields empty partition
        let oob = CsvDataset::from_bytes(
            "oob",
            csv.as_bytes(),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition {
                offset: 10,
                stride: 2,
            },
        )
        .expect("parse oob offset");
        assert_eq!(oob.partition_row_count(), 0);
        assert!(oob.next_row().is_none());
    }

    #[test]
    fn unique_once_and_sequential_share_atomic_cursor_across_threads() {
        let mut csv = String::from("id\n");
        for i in 0..100 {
            csv.push_str(&format!("u-{i}\n"));
        }

        let ds = CsvDataset::from_bytes(
            "concurrent_unique",
            csv.as_bytes(),
            true,
            DatasetSharingMode::UniqueOnce,
            DatasetPartition::default(),
        )
        .expect("parse concurrent dataset");

        let mut handles = Vec::new();
        for _ in 0..4 {
            let cloned = ds.clone();
            handles.push(thread::spawn(move || {
                let mut local = Vec::new();
                while let Some(row) = cloned.next_row() {
                    local.push(row["id"].as_str().expect("id").to_owned());
                }
                local
            }));
        }

        let mut all = BTreeSet::new();
        for h in handles {
            for id in h.join().expect("thread join") {
                assert!(all.insert(id), "UniqueOnce emitted duplicate across threads");
            }
        }
        assert_eq!(all.len(), 100);
        assert_eq!(ds.cursor.load(Ordering::Acquire), 100);
        assert!(ds.next_row().is_none());
        assert_eq!(ds.cursor.load(Ordering::Acquire), 100);
    }

    #[test]
    fn random_mode_only_returns_rows_within_partition() {
        let mut csv = String::from("id\n");
        for i in 0..10 {
            csv.push_str(&format!("{i}\n"));
        }

        let ds = CsvDataset::from_bytes(
            "rand_shard",
            csv.as_bytes(),
            true,
            DatasetSharingMode::Random,
            DatasetPartition {
                offset: 1,
                stride: 3,
            },
        )
        .expect("parse random shard");

        let allowed: BTreeSet<&str> = ["1", "4", "7"].into_iter().collect();
        for _ in 0..50 {
            let row = ds.next_row().expect("random row");
            let id = row["id"].as_str().expect("id string");
            assert!(allowed.contains(id), "row {id} outside partition");
        }
    }

    #[test]
    fn from_file_enforces_asset_root_containment_and_loads_valid_csv() {
        let root = unique_temp_dir("root");
        let outside = unique_temp_dir("outside");
        let sub = root.join("datasets");
        fs::create_dir_all(&sub).expect("create sub dir");

        let valid_file = sub.join("orders.csv");
        fs::write(&valid_file, "order_id,amount\nO-1,99\nO-2,188\n").expect("write valid csv");

        let secret_file = outside.join("secret.csv");
        fs::write(&secret_file, "secret\ntop-secret\n").expect("write outside csv");

        // Valid relative load inside asset_root
        let ds = CsvDataset::from_file(
            "orders",
            Path::new("datasets/orders.csv"),
            Some(&root),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect("valid relative csv load");
        assert_eq!(ds.total_rows(), 2);
        assert_eq!(
            ds.next_row_value(),
            Some(json!({"order_id": "O-1", "amount": "99"}))
        );

        // Reject absolute path when asset_root is set
        let abs_err = CsvDataset::from_file(
            "abs",
            &valid_file,
            Some(&root),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("absolute path under asset_root must fail");
        assert_eq!(abs_err.code, "runner.dataset_error");

        // Reject `..` traversal
        let trav_err = CsvDataset::from_file(
            "trav",
            Path::new("datasets/../../outside/secret.csv"),
            Some(&root),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("parent traversal must fail");
        assert_eq!(trav_err.code, "runner.dataset_error");

        // Reject symlink escape & dangling symlink on Unix
        #[cfg(unix)]
        {
            let link_path = sub.join("escape.csv");
            std::os::unix::fs::symlink(&secret_file, &link_path).expect("create symlink");
            let sym_err = CsvDataset::from_file(
                "sym",
                Path::new("datasets/escape.csv"),
                Some(&root),
                true,
                DatasetSharingMode::Sequential,
                DatasetPartition::default(),
            )
            .expect_err("symlink escape must fail");
            assert_eq!(sym_err.code, "runner.dataset_error");

            let dangling = sub.join("dangling.csv");
            std::os::unix::fs::symlink(outside.join("nonexistent.csv"), &dangling)
                .expect("create dangling symlink");
            let dangling_err = CsvDataset::from_file(
                "dangling",
                Path::new("datasets/dangling.csv"),
                Some(&root),
                true,
                DatasetSharingMode::Sequential,
                DatasetPartition::default(),
            )
            .expect_err("dangling symlink must fail");
            assert_eq!(dangling_err.code, "runner.dataset_error");
        }

        // Reject control characters in path
        let ctrl_err = CsvDataset::from_file(
            "ctrl",
            Path::new("datasets/bad\nname.csv"),
            Some(&root),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("control char in path must fail");
        assert_eq!(ctrl_err.code, "runner.dataset_error");

        // Reject directory path
        let dir_err = CsvDataset::from_file(
            "dir",
            Path::new("datasets"),
            Some(&root),
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect_err("directory path must fail");
        assert_eq!(dir_err.code, "runner.dataset_error");

        // Direct path load without asset_root works
        let direct = CsvDataset::from_file(
            "direct",
            &valid_file,
            None,
            true,
            DatasetSharingMode::Sequential,
            DatasetPartition::default(),
        )
        .expect("direct file load without asset_root");
        assert_eq!(direct.total_rows(), 2);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
