//! Workspace/project file resolution, `.proto` asset loading, secret scrubbing, and `EnvSecretProvider`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use simmock_protocol::{
    validate_project_json_secrets, validate_project_secrets, AssetKind, LoadPlanSpec,
    SimMockProjectEnvelope,
};
use simmock_runner::error::{sanitize_ascii, scrub_secret};
use simmock_runner::{SecretProvider, DEFAULT_MAX_RESPONSE_BYTES};
use simmock_template::BilingualError;
use url::{Host, Url};

/// Validated SimMock project envelope paired with its resolved workspace paths and `.proto` sources.
#[derive(Debug, Clone)]
pub struct LoadedWorkspace {
    /// Absolute or user-supplied path to the resolved project JSON file.
    pub project_file: PathBuf,
    /// Workspace root directory containing `simmock.project.json` and relative assets.
    pub workspace_dir: PathBuf,
    /// Deserialized and secret-validated project contract envelope.
    pub project: SimMockProjectEnvelope,
    /// In-memory `.proto` sources loaded safely from `workspace_dir`.
    pub proto_sources: BTreeMap<String, String>,
}

/// Resolves a workspace directory or project JSON path into `(project_file, workspace_dir)`.
#[must_use]
pub fn resolve_project_file(path: &Path) -> (PathBuf, PathBuf) {
    if path.is_dir() {
        (path.join("simmock.project.json"), path.to_path_buf())
    } else {
        let workspace_dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (path.to_path_buf(), workspace_dir)
    }
}

/// Validates that a workspace-relative asset path cannot traverse outside its root directory.
pub fn validate_relative_asset_path(rel: &str) -> Result<PathBuf, BilingualError> {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
    {
        return Err(BilingualError::new(
            "cli.invalid_asset_path",
            format!("非法的资源相对路径 `{rel}`：禁止空路径、反斜杠或绝对路径"),
            format!(
                "Invalid relative asset path `{}`: empty, backslash, or absolute paths are forbidden",
                sanitize_ascii(rel)
            ),
        ));
    }

    let mut clean = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BilingualError::new(
                    "cli.invalid_asset_path",
                    format!("检测到资源路径越界穿越 `{rel}`，已拒绝访问"),
                    format!(
                        "Asset path traversal rejected for `{}`",
                        sanitize_ascii(rel)
                    ),
                ));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(BilingualError::new(
            "cli.invalid_asset_path",
            format!("非法的资源相对路径 `{rel}`"),
            format!("Invalid relative asset path `{}`", sanitize_ascii(rel)),
        ));
    }

    Ok(clean)
}

/// Reads and validates a project JSON file, enforces secret hygiene, and safely loads manifest `.proto` assets.
pub fn load_validated_project(path: &Path) -> Result<LoadedWorkspace, BilingualError> {
    let (project_file, workspace_dir) = resolve_project_file(path);
    let raw = fs::read_to_string(&project_file).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!(
                "无法读取项目契约文件 `{}`: {detail}",
                project_file.display()
            ),
            format!(
                "Failed to read project contract file `{}`: {}",
                sanitize_ascii(&project_file.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    let raw_value: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.invalid_json",
            format!(
                "项目契约 JSON 解析失败 `{}`: {detail}",
                project_file.display()
            ),
            format!(
                "Failed to parse project contract JSON `{}`: {}",
                sanitize_ascii(&project_file.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    validate_project_json_secrets(&raw_value)?;

    let project: SimMockProjectEnvelope = serde_json::from_value(raw_value).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.invalid_json",
            format!(
                "项目契约 JSON 解析失败 `{}`: {detail}",
                project_file.display()
            ),
            format!(
                "Failed to parse project contract JSON `{}`: {}",
                sanitize_ascii(&project_file.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    validate_project_secrets(&project)?;

    let proto_sources = load_manifest_proto_sources(&workspace_dir, &project)?;

    Ok(LoadedWorkspace {
        project_file,
        workspace_dir,
        project,
        proto_sources,
    })
}

fn read_safe_workspace_asset_bytes(
    canonical_root: &Path,
    relative_path: &str,
    asset_label: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, BilingualError> {
    let clean_rel = validate_relative_asset_path(relative_path)?;
    let candidate = canonical_root.join(&clean_rel);

    match fs::symlink_metadata(&candidate) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            let detail = err.to_string();
            return Err(BilingualError::new(
                "cli.io_error",
                format!("无法检查{asset_label}资源 `{relative_path}`: {detail}"),
                format!(
                    "Failed to inspect {asset_label} asset `{}`: {}",
                    sanitize_ascii(relative_path),
                    sanitize_ascii(&detail)
                ),
            ));
        }
        Ok(_) => {}
    }

    let canonical_target = fs::canonicalize(&candidate).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.invalid_asset_path",
            format!(
                "无法安全解析{asset_label}资源 `{relative_path}`（可能存在悬空或越界符号链接）: {detail}"
            ),
            format!(
                "Failed to safely resolve {asset_label} asset `{}` (broken or escaping symlink): {}",
                sanitize_ascii(relative_path),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    if !canonical_target.starts_with(canonical_root) {
        return Err(BilingualError::new(
            "cli.invalid_asset_path",
            format!("检测到{asset_label}资源 `{relative_path}` 符号链接逃逸出工作区，已拒绝加载"),
            format!(
                "{asset_label} asset `{}` symlink escape outside workspace root rejected",
                sanitize_ascii(relative_path)
            ),
        ));
    }

    if !canonical_target.is_file() {
        return Err(BilingualError::new(
            "cli.invalid_asset_path",
            format!("{asset_label}资源 `{relative_path}` 不是普通文件"),
            format!(
                "{asset_label} asset `{}` is not a regular file",
                sanitize_ascii(relative_path)
            ),
        ));
    }

    let file = fs::File::open(&canonical_target).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!("无法打开{asset_label}资源 `{relative_path}`: {detail}"),
            format!(
                "Failed to open {asset_label} asset `{}`: {}",
                sanitize_ascii(relative_path),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    let mut bytes = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!("无法读取{asset_label}资源 `{relative_path}`: {detail}"),
            format!(
                "Failed to read {asset_label} asset `{}`: {}",
                sanitize_ascii(relative_path),
                sanitize_ascii(&detail)
            ),
        )
    })?;

    if bytes.len() > max_bytes {
        return Err(BilingualError::new(
            "cli.asset_too_large",
            format!("{asset_label}资源 `{relative_path}` 超过最大允许大小 ({max_bytes} 字节)"),
            format!(
                "{asset_label} asset `{}` exceeds maximum allowed size ({max_bytes} bytes)",
                sanitize_ascii(relative_path)
            ),
        ));
    }

    Ok(Some(bytes))
}

fn canonicalize_workspace_root(workspace_dir: &Path) -> Result<PathBuf, BilingualError> {
    fs::canonicalize(workspace_dir).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!(
                "无法解析工作区根目录 `{}`: {detail}",
                workspace_dir.display()
            ),
            format!(
                "Failed to resolve workspace root `{}`: {}",
                sanitize_ascii(&workspace_dir.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })
}

fn load_manifest_proto_sources(
    workspace_dir: &Path,
    project: &SimMockProjectEnvelope,
) -> Result<BTreeMap<String, String>, BilingualError> {
    let mut proto_sources = BTreeMap::new();
    let proto_entries: Vec<_> = project
        .assets_manifest
        .iter()
        .filter(|entry| entry.kind == AssetKind::Proto)
        .collect();
    if proto_entries.is_empty() {
        return Ok(proto_sources);
    }

    let canonical_root = canonicalize_workspace_root(workspace_dir)?;

    for entry in proto_entries {
        let Some(bytes) = read_safe_workspace_asset_bytes(
            &canonical_root,
            &entry.relative_path,
            "Proto",
            DEFAULT_MAX_RESPONSE_BYTES,
        )?
        else {
            continue;
        };

        let text = String::from_utf8(bytes).map_err(|err| {
            let detail = err.to_string();
            BilingualError::new(
                "cli.invalid_asset",
                format!(
                    "Proto 资源 `{}` 不是有效的 UTF-8 文本: {detail}",
                    entry.relative_path
                ),
                format!(
                    "Proto asset `{}` is not valid UTF-8 text: {}",
                    sanitize_ascii(&entry.relative_path),
                    sanitize_ascii(&detail)
                ),
            )
        })?;

        proto_sources.insert(entry.relative_path.clone(), text);
    }

    Ok(proto_sources)
}

/// Safely loads `AssetKind::DatasetCsv` files referenced by `plan.datasets` into an inline map
/// for distributed execution across remote workers without direct filesystem access.
pub fn load_plan_dataset_csvs(
    workspace_dir: &Path,
    project: &SimMockProjectEnvelope,
    plan: &LoadPlanSpec,
) -> Result<BTreeMap<String, Vec<u8>>, BilingualError> {
    let mut inline_csvs = BTreeMap::new();
    if plan.datasets.is_empty() {
        return Ok(inline_csvs);
    }

    let canonical_root = canonicalize_workspace_root(workspace_dir)?;
    for binding in &plan.datasets {
        if inline_csvs.contains_key(&binding.asset_key) {
            continue;
        }
        let Some(entry) = project
            .assets_manifest
            .iter()
            .find(|a| a.asset_key == binding.asset_key && a.kind == AssetKind::DatasetCsv)
        else {
            continue;
        };

        let Some(bytes) = read_safe_workspace_asset_bytes(
            &canonical_root,
            &entry.relative_path,
            "CSV",
            DEFAULT_MAX_RESPONSE_BYTES,
        )?
        else {
            return Err(BilingualError::new(
                "cli.io_error",
                format!("CSV 数据集文件 `{}` 不存在", entry.relative_path),
                format!(
                    "CSV dataset file `{}` does not exist",
                    sanitize_ascii(&entry.relative_path)
                ),
            ));
        };
        inline_csvs.insert(binding.asset_key.clone(), bytes);
    }

    Ok(inline_csvs)
}

/// Environment-variable backed [`SecretProvider`] for headless CLI and worker execution.
///
/// Resolves secrets strictly in memory from process environment variables and never prints,
/// logs, or persists secret values.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvSecretProvider;

impl EnvSecretProvider {
    /// Derives prioritized environment variable lookup keys for a `secret_ref`.
    #[must_use]
    pub fn candidate_env_vars(secret_ref: &str) -> Vec<String> {
        let trimmed = secret_ref.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }

        let mut candidates = Vec::with_capacity(3);
        let full_norm = normalize_env_segment(trimmed);
        if !full_norm.is_empty() {
            candidates.push(format!("SIMMOCK_SECRET_{full_norm}"));
        }

        if let Some(tail) = trimmed
            .rsplit(['/', ':'])
            .next()
            .filter(|segment| !segment.is_empty() && *segment != trimmed)
        {
            let tail_norm = normalize_env_segment(tail);
            if !tail_norm.is_empty() {
                let key = format!("SIMMOCK_SECRET_{tail_norm}");
                if !candidates.contains(&key) {
                    candidates.push(key);
                }
            }
        }

        if is_valid_direct_env_name(trimmed) {
            let direct = trimmed.to_owned();
            if !candidates.contains(&direct) {
                candidates.push(direct);
            }
        }

        candidates
    }
}

fn normalize_env_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_was_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            last_was_underscore = false;
        } else if !last_was_underscore && !out.is_empty() {
            out.push('_');
            last_was_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn is_valid_direct_env_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[async_trait::async_trait]
impl SecretProvider for EnvSecretProvider {
    async fn get_secret(&self, secret_ref: &str) -> Result<Option<String>, BilingualError> {
        for var_name in Self::candidate_env_vars(secret_ref) {
            if let Ok(val) = std::env::var(&var_name) {
                if !val.is_empty() {
                    return Ok(Some(val));
                }
            }
        }
        Ok(None)
    }
}

/// Resolves the `BASE_URL` variable from the selected (or default) project environment.
#[must_use]
pub fn resolve_env_base_url(
    project: &SimMockProjectEnvelope,
    env_slug: Option<&str>,
) -> Option<String> {
    let target_env = env_slug
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|slug| project.environments.iter().find(|e| e.slug == slug))
        .or_else(|| project.environments.iter().find(|e| e.is_default))
        .or_else(|| project.environments.first())?;

    target_env
        .variables
        .iter()
        .find(|v| !v.is_secret && v.key.eq_ignore_ascii_case("BASE_URL"))
        .and_then(|v| v.default_value.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Returns `true` strictly when `raw_url` parses as an explicit loopback target (`127.0.0.0/8`, `localhost`, `::1`).
#[must_use]
pub fn is_loopback_target_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    match parsed.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Scrubs any secret tokens from a [`BilingualError`] and guarantees ASCII-clean English text.
#[must_use]
pub fn scrub_bilingual_error(mut err: BilingualError, token: Option<&str>) -> BilingualError {
    if let Some(secret) = token.filter(|s| !s.is_empty()) {
        err.zh = scrub_secret(&err.zh, Some(secret));
        err.en = sanitize_ascii(&scrub_secret(&err.en, Some(secret)));
    } else {
        err.en = sanitize_ascii(&err.en);
    }
    err
}

/// Writes UTF-8 text to `path`, creating parent directories when needed.
pub fn write_text_file(path: &Path, content: &str) -> Result<(), BilingualError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            let detail = err.to_string();
            BilingualError::new(
                "cli.io_error",
                format!("无法创建输出目录 `{}`: {detail}", parent.display()),
                format!(
                    "Failed to create output directory `{}`: {}",
                    sanitize_ascii(&parent.display().to_string()),
                    sanitize_ascii(&detail)
                ),
            )
        })?;
    }

    fs::write(path, content).map_err(|err| {
        let detail = err.to_string();
        BilingualError::new(
            "cli.io_error",
            format!("无法写入输出文件 `{}`: {detail}", path.display()),
            format!(
                "Failed to write output file `{}`: {}",
                sanitize_ascii(&path.display().to_string()),
                sanitize_ascii(&detail)
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_secret_provider_maps_ref_keys_deterministically() {
        let keys = EnvSecretProvider::candidate_env_vars("env/local/API_TOKEN");
        assert_eq!(
            keys,
            vec![
                "SIMMOCK_SECRET_ENV_LOCAL_API_TOKEN".to_string(),
                "SIMMOCK_SECRET_API_TOKEN".to_string(),
            ]
        );

        let direct = EnvSecretProvider::candidate_env_vars("DB_PASS_1");
        assert_eq!(
            direct,
            vec![
                "SIMMOCK_SECRET_DB_PASS_1".to_string(),
                "DB_PASS_1".to_string(),
            ]
        );
    }

    #[test]
    fn loopback_target_guard_classifies_hosts_strictly() {
        assert!(is_loopback_target_url("http://127.0.0.1:9001"));
        assert!(is_loopback_target_url("http://localhost:8080/api"));
        assert!(is_loopback_target_url("http://[::1]:9001"));
        assert!(!is_loopback_target_url("https://staging.example.internal"));
        assert!(!is_loopback_target_url("http://10.0.0.5:8080"));
        assert!(!is_loopback_target_url("${vars.BASE_URL}"));
    }

    #[test]
    fn relative_asset_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_relative_asset_path("assets/protos/order.proto").is_ok());
        assert!(validate_relative_asset_path("../secret.proto").is_err());
        assert!(validate_relative_asset_path("/etc/passwd").is_err());
        assert!(validate_relative_asset_path("assets\\evil.proto").is_err());
        assert!(validate_relative_asset_path("").is_err());
    }
}
