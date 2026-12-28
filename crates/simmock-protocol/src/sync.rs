//! Per-entity canonical SHA-256 hashing and dual-track three-way sync planning.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::BilingualError;

use crate::canonical::canonical_sha256;
use crate::model::{
    ApiSpec, BankSpec, BankVariableSetSpec, DataSourceSpec, EnvironmentScope, EnvironmentSpec,
    LoadPlanSpec, PersonalSpaceEnvelope, ProtocolKind, SavedRequestSpec, ScenarioSpec,
    SimMockProjectEnvelope,
};

/// Project or personal-space entity category participating in three-way synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncEntityKind {
    /// Logical directory path.
    Directory,
    /// Multi-protocol API endpoint and stubs.
    Api,
    /// Named environment (`local` or `server` scope).
    Environment,
    /// Individual bank datasource (`bank_ds:<key>`).
    BankDatasource,
    /// Individual bank variable set (`bank_set:<set_slug>`).
    BankSet,
    /// Three-phase functional/load scenario.
    Scenario,
    /// High-QPS load plan.
    LoadPlan,
    /// External content-addressed asset manifest entry.
    Asset,
    /// Saved personal-space request (`request:<id>`).
    Request,
}

/// Three-way comparison state between `base`, `local`, and `remote` hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictStatus {
    /// Local and remote both match the base hash.
    Unchanged,
    /// Only local diverged from base.
    LocalModified,
    /// Only remote diverged from base.
    RemoteModified,
    /// Both sides diverged from base to the exact same state.
    Converged,
    /// Both sides diverged from base to different states.
    Conflict,
}

/// Recommended synchronization action derived from [`SyncConflictStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    /// No transfer needed.
    Skip,
    /// Push local changes to remote Server.
    Push,
    /// Pull remote Server changes to local workspace.
    Pull,
    /// Record converged hash as the new base without overwriting either side.
    UpdateBase,
    /// Stop and surface conflict diff for explicit user resolution.
    ResolveConflict,
}

/// Per-entity synchronization diff produced by [`compute_project_sync_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyncItemDiff {
    /// Entity category.
    pub kind: SyncEntityKind,
    /// Stable entity lookup key (e.g. `"api:http:GET:/orders"`, `"env:staging"`).
    pub entity_key: String,
    /// Three-way conflict classification.
    pub status: SyncConflictStatus,
    /// Recommended sync action.
    pub action: SyncAction,
    /// Last-synced base canonical hash, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_hash: Option<String>,
    /// Local entity canonical hash, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hash: Option<String>,
    /// Remote entity canonical hash, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_hash: Option<String>,
    /// Indicates Server-managed read-only presets (for example preset datasources).
    #[serde(default)]
    pub readonly_server_managed: bool,
}

/// Complete three-way sync plan across all project assets and dual-track environments.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SyncPlan {
    /// Ordered per-entity sync diffs.
    #[serde(default)]
    pub items: Vec<SyncItemDiff>,
    /// Count of `unchanged` items.
    pub unchanged_count: usize,
    /// Count of `local_modified` items queued for push.
    pub push_count: usize,
    /// Count of `remote_modified` items queued for pull.
    pub pull_count: usize,
    /// Count of `converged` items requiring only base hash update.
    pub converged_count: usize,
    /// Count of `conflict` items requiring manual resolution.
    pub conflict_count: usize,
    /// Slugs of `EnvironmentScope::Local` environments excluded from sync.
    #[serde(default)]
    pub skipped_local_envs: Vec<String>,
}

/// Computes the deterministic canonical SHA-256 digest of an [`ApiSpec`].
pub fn api_canonical_sha256(api: &ApiSpec) -> Result<String, BilingualError> {
    canonical_sha256(api)
}

/// Computes the deterministic canonical SHA-256 digest of an [`EnvironmentSpec`].
pub fn environment_canonical_sha256(env: &EnvironmentSpec) -> Result<String, BilingualError> {
    canonical_sha256(env)
}

/// Computes the deterministic canonical SHA-256 digest of a [`ScenarioSpec`].
pub fn scenario_canonical_sha256(scenario: &ScenarioSpec) -> Result<String, BilingualError> {
    canonical_sha256(scenario)
}

/// Computes the deterministic canonical SHA-256 digest of a [`LoadPlanSpec`].
pub fn load_plan_canonical_sha256(plan: &LoadPlanSpec) -> Result<String, BilingualError> {
    canonical_sha256(plan)
}

/// Computes the deterministic canonical SHA-256 digest of a [`BankSpec`].
pub fn bank_canonical_sha256(bank: &BankSpec) -> Result<String, BilingualError> {
    canonical_sha256(bank)
}

/// Computes the deterministic canonical SHA-256 digest of a [`DataSourceSpec`].
pub fn bank_datasource_canonical_sha256(ds: &DataSourceSpec) -> Result<String, BilingualError> {
    canonical_sha256(ds)
}

/// Computes the deterministic canonical SHA-256 digest of a [`BankVariableSetSpec`].
pub fn bank_set_canonical_sha256(set: &BankVariableSetSpec) -> Result<String, BilingualError> {
    canonical_sha256(set)
}

/// Computes the deterministic canonical SHA-256 digest of a [`SavedRequestSpec`],
/// ignoring device-local `binary_file_path`.
pub fn saved_request_canonical_sha256(req: &SavedRequestSpec) -> Result<String, BilingualError> {
    let mut normalized = req.clone();
    normalized.binary_file_path = None;
    canonical_sha256(&normalized)
}

/// Evaluates the five-state three-way conflict matrix for `(base, local, remote)` hashes.
#[must_use]
pub fn classify_three_way(
    base: Option<&str>,
    local: Option<&str>,
    remote: Option<&str>,
) -> (SyncConflictStatus, SyncAction) {
    match (local == base, remote == base, local == remote) {
        (true, true, _) => (SyncConflictStatus::Unchanged, SyncAction::Skip),
        (false, true, _) => (SyncConflictStatus::LocalModified, SyncAction::Push),
        (true, false, _) => (SyncConflictStatus::RemoteModified, SyncAction::Pull),
        (false, false, true) => (SyncConflictStatus::Converged, SyncAction::UpdateBase),
        (false, false, false) => (SyncConflictStatus::Conflict, SyncAction::ResolveConflict),
    }
}

#[derive(Debug, Clone)]
struct EntitySnapshot {
    kind: SyncEntityKind,
    hash: String,
    readonly_server_managed: bool,
}

fn protocol_wire_name(protocol: ProtocolKind) -> &'static str {
    match protocol {
        ProtocolKind::Http => "http",
        ProtocolKind::Graphql => "graphql",
        ProtocolKind::Sse => "sse",
        ProtocolKind::Websocket => "websocket",
        ProtocolKind::Grpc => "grpc",
    }
}

fn entity_kind_rank(kind: SyncEntityKind) -> u8 {
    match kind {
        SyncEntityKind::Directory => 0,
        SyncEntityKind::Environment => 1,
        SyncEntityKind::BankDatasource => 2,
        SyncEntityKind::BankSet => 3,
        SyncEntityKind::Api => 4,
        SyncEntityKind::Scenario => 5,
        SyncEntityKind::LoadPlan => 6,
        SyncEntityKind::Asset => 7,
        SyncEntityKind::Request => 8,
    }
}

fn entity_kind_from_key(key: &str) -> Option<SyncEntityKind> {
    if key.starts_with("dir:") {
        Some(SyncEntityKind::Directory)
    } else if key.starts_with("env:") {
        Some(SyncEntityKind::Environment)
    } else if key.starts_with("bank_ds:") {
        Some(SyncEntityKind::BankDatasource)
    } else if key.starts_with("bank_set:") {
        Some(SyncEntityKind::BankSet)
    } else if key.starts_with("api:") {
        Some(SyncEntityKind::Api)
    } else if key.starts_with("scenario:") {
        Some(SyncEntityKind::Scenario)
    } else if key.starts_with("load_plan:") {
        Some(SyncEntityKind::LoadPlan)
    } else if key.starts_with("asset:") {
        Some(SyncEntityKind::Asset)
    } else if key.starts_with("request:") {
        Some(SyncEntityKind::Request)
    } else {
        None
    }
}

fn duplicate_sync_key_error(key: &str) -> BilingualError {
    BilingualError::new(
        "protocol.duplicate_sync_entity_key",
        format!("检测到重复的同步实体键：`{key}`"),
        format!("Duplicate sync entity key detected: `{key}`"),
    )
}

fn insert_unique_snapshot(
    map: &mut BTreeMap<String, EntitySnapshot>,
    key: String,
    snapshot: EntitySnapshot,
) -> Result<(), BilingualError> {
    if map.contains_key(&key) {
        return Err(duplicate_sync_key_error(&key));
    }
    map.insert(key, snapshot);
    Ok(())
}

fn collect_bank_snapshots(
    map: &mut BTreeMap<String, EntitySnapshot>,
    bank: &BankSpec,
) -> Result<(), BilingualError> {
    for ds in &bank.datasources {
        insert_unique_snapshot(
            map,
            format!("bank_ds:{}", ds.key),
            EntitySnapshot {
                kind: SyncEntityKind::BankDatasource,
                hash: bank_datasource_canonical_sha256(ds)?,
                readonly_server_managed: ds.managed_by_server,
            },
        )?;
    }

    for set in &bank.sets {
        insert_unique_snapshot(
            map,
            format!("bank_set:{}", set.slug),
            EntitySnapshot {
                kind: SyncEntityKind::BankSet,
                hash: bank_set_canonical_sha256(set)?,
                readonly_server_managed: false,
            },
        )?;
    }

    Ok(())
}

fn collect_personal_snapshots(
    space: &PersonalSpaceEnvelope,
) -> Result<BTreeMap<String, EntitySnapshot>, BilingualError> {
    let mut map = BTreeMap::new();

    for req in &space.requests {
        insert_unique_snapshot(
            &mut map,
            format!("request:{}", req.id),
            EntitySnapshot {
                kind: SyncEntityKind::Request,
                hash: saved_request_canonical_sha256(req)?,
                readonly_server_managed: false,
            },
        )?;
    }

    for env in &space.environments {
        insert_unique_snapshot(
            &mut map,
            format!("env:{}", env.slug),
            EntitySnapshot {
                kind: SyncEntityKind::Environment,
                hash: environment_canonical_sha256(env)?,
                readonly_server_managed: false,
            },
        )?;
    }

    collect_bank_snapshots(&mut map, &space.bank)?;
    Ok(map)
}

fn collect_project_snapshots(
    project: &SimMockProjectEnvelope,
    include_local_envs: bool,
    skipped_local_envs: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, EntitySnapshot>, BilingualError> {
    let mut map = BTreeMap::new();
    let mut seen_env_slugs = BTreeSet::new();

    for dir in &project.directories {
        insert_unique_snapshot(
            &mut map,
            format!("dir:{dir}"),
            EntitySnapshot {
                kind: SyncEntityKind::Directory,
                hash: canonical_sha256(dir)?,
                readonly_server_managed: false,
            },
        )?;
    }

    for env in &project.environments {
        let key = format!("env:{}", env.slug);
        if !seen_env_slugs.insert(env.slug.clone()) {
            return Err(duplicate_sync_key_error(&key));
        }
        if !include_local_envs && env.scope == EnvironmentScope::Local {
            skipped_local_envs.insert(env.slug.clone());
            continue;
        }
        insert_unique_snapshot(
            &mut map,
            key,
            EntitySnapshot {
                kind: SyncEntityKind::Environment,
                hash: environment_canonical_sha256(env)?,
                readonly_server_managed: false,
            },
        )?;
    }

    collect_bank_snapshots(&mut map, &project.bank)?;

    for api in &project.apis {
        let key = format!(
            "api:{}:{}:{}",
            protocol_wire_name(api.protocol),
            api.method,
            api.path
        );
        insert_unique_snapshot(
            &mut map,
            key,
            EntitySnapshot {
                kind: SyncEntityKind::Api,
                hash: api_canonical_sha256(api)?,
                readonly_server_managed: false,
            },
        )?;
    }

    for scenario in &project.scenarios {
        insert_unique_snapshot(
            &mut map,
            format!("scenario:{}", scenario.id),
            EntitySnapshot {
                kind: SyncEntityKind::Scenario,
                hash: scenario_canonical_sha256(scenario)?,
                readonly_server_managed: false,
            },
        )?;
    }

    for plan in &project.load_plans {
        insert_unique_snapshot(
            &mut map,
            format!("load_plan:{}", plan.id),
            EntitySnapshot {
                kind: SyncEntityKind::LoadPlan,
                hash: load_plan_canonical_sha256(plan)?,
                readonly_server_managed: false,
            },
        )?;
    }

    for asset in &project.assets_manifest {
        insert_unique_snapshot(
            &mut map,
            format!("asset:{}", asset.asset_key),
            EntitySnapshot {
                kind: SyncEntityKind::Asset,
                hash: canonical_sha256(asset)?,
                readonly_server_managed: false,
            },
        )?;
    }

    Ok(map)
}

const PERSONAL_SYNC_KINDS: &[SyncEntityKind] = &[
    SyncEntityKind::Request,
    SyncEntityKind::Environment,
    SyncEntityKind::BankDatasource,
    SyncEntityKind::BankSet,
];

const PROJECT_SYNC_KINDS: &[SyncEntityKind] = &[
    SyncEntityKind::Directory,
    SyncEntityKind::Environment,
    SyncEntityKind::BankDatasource,
    SyncEntityKind::BankSet,
    SyncEntityKind::Api,
    SyncEntityKind::Scenario,
    SyncEntityKind::LoadPlan,
    SyncEntityKind::Asset,
];

/// Computes a three-way [`SyncPlan`] between `local` and `remote` personal spaces.
///
/// Emits `request:<id>`, `env:<slug>`, `bank_ds:<key>`, and `bank_set:<set_slug>` diffs
/// while ignoring device-local `binary_file_path` differences on saved requests.
pub fn compute_personal_sync_plan(
    base_hashes: &BTreeMap<String, String>,
    local: &PersonalSpaceEnvelope,
    remote: &PersonalSpaceEnvelope,
) -> Result<SyncPlan, BilingualError> {
    let local_map = collect_personal_snapshots(local)?;
    let remote_map = collect_personal_snapshots(remote)?;
    Ok(build_sync_plan(
        base_hashes,
        &local_map,
        &remote_map,
        BTreeSet::new(),
        true,
        PERSONAL_SYNC_KINDS,
    ))
}

fn build_sync_plan(
    base_hashes: &BTreeMap<String, String>,
    local_map: &BTreeMap<String, EntitySnapshot>,
    remote_map: &BTreeMap<String, EntitySnapshot>,
    skipped_local_envs: BTreeSet<String>,
    include_local_envs: bool,
    allowed_kinds: &[SyncEntityKind],
) -> SyncPlan {
    let mut all_keys: BTreeMap<String, SyncEntityKind> = BTreeMap::new();
    for (key, snap) in local_map {
        all_keys.insert(key.clone(), snap.kind);
    }
    for (key, snap) in remote_map {
        all_keys.insert(key.clone(), snap.kind);
    }
    for key in base_hashes.keys() {
        if let Some(slug) = key.strip_prefix("env:") {
            if !include_local_envs && skipped_local_envs.contains(slug) {
                continue;
            }
        }
        if let Some(kind) = entity_kind_from_key(key) {
            if allowed_kinds.contains(&kind) {
                all_keys.entry(key.clone()).or_insert(kind);
            }
        }
    }

    let mut ordered_keys: Vec<(u8, String, SyncEntityKind)> = all_keys
        .into_iter()
        .map(|(key, kind)| (entity_kind_rank(kind), key, kind))
        .collect();
    ordered_keys.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut plan = SyncPlan {
        skipped_local_envs: skipped_local_envs.into_iter().collect(),
        ..SyncPlan::default()
    };

    for (_, key, kind) in ordered_keys {
        let base_hash = base_hashes.get(&key).cloned();
        let local_snap = local_map.get(&key);
        let remote_snap = remote_map.get(&key);
        let local_hash = local_snap.map(|s| s.hash.clone());
        let remote_hash = remote_snap.map(|s| s.hash.clone());
        let readonly_server_managed = local_snap.is_some_and(|s| s.readonly_server_managed)
            || remote_snap.is_some_and(|s| s.readonly_server_managed);

        let (status, action) = classify_three_way(
            base_hash.as_deref(),
            local_hash.as_deref(),
            remote_hash.as_deref(),
        );

        match status {
            SyncConflictStatus::Unchanged => plan.unchanged_count += 1,
            SyncConflictStatus::LocalModified => plan.push_count += 1,
            SyncConflictStatus::RemoteModified => plan.pull_count += 1,
            SyncConflictStatus::Converged => plan.converged_count += 1,
            SyncConflictStatus::Conflict => plan.conflict_count += 1,
        }

        plan.items.push(SyncItemDiff {
            kind,
            entity_key: key,
            status,
            action,
            base_hash,
            local_hash,
            remote_hash,
            readonly_server_managed,
        });
    }

    plan
}

/// Computes a dual-track three-way [`SyncPlan`] between `local` and `remote` projects.
pub fn compute_project_sync_plan(
    base_hashes: &BTreeMap<String, String>,
    local: &SimMockProjectEnvelope,
    remote: &SimMockProjectEnvelope,
    include_local_envs: bool,
) -> Result<SyncPlan, BilingualError> {
    let mut local_skipped_envs = BTreeSet::new();
    let mut remote_skipped_envs = BTreeSet::new();

    let local_map =
        collect_project_snapshots(local, include_local_envs, &mut local_skipped_envs)?;
    let remote_map =
        collect_project_snapshots(remote, include_local_envs, &mut remote_skipped_envs)?;

    if !include_local_envs {
        for slug in &local_skipped_envs {
            let env_key = format!("env:{slug}");
            if remote_map.contains_key(&env_key) {
                return Err(BilingualError::new(
                    "protocol.env_scope_collision",
                    format!(
                        "环境 `{slug}` 在本地为 local 作用域而远端为 server 作用域，拒绝静默覆盖"
                    ),
                    format!(
                        "Environment `{slug}` has local scope locally and server scope remotely; refusing silent overwrite"
                    ),
                ));
            }
        }
        for slug in &remote_skipped_envs {
            let env_key = format!("env:{slug}");
            if local_map.contains_key(&env_key) {
                return Err(BilingualError::new(
                    "protocol.env_scope_collision",
                    format!(
                        "环境 `{slug}` 在本地为 server 作用域而远端为 local 作用域，拒绝静默覆盖"
                    ),
                    format!(
                        "Environment `{slug}` has server scope locally and local scope remotely; refusing silent overwrite"
                    ),
                ));
            }
        }
    }

    let mut skipped_local_envs = local_skipped_envs;
    skipped_local_envs.extend(remote_skipped_envs);

    Ok(build_sync_plan(
        base_hashes,
        &local_map,
        &remote_map,
        skipped_local_envs,
        include_local_envs,
        PROJECT_SYNC_KINDS,
    ))
}

/// Single entity upsert entry inside [`PersonalIncrementalPushRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PersonalChange {
    /// Stable personal-space entity key (e.g. `"request:<id>"`, `"env:<slug>"`, `"bank_set:<slug>"`).
    pub entity_key: String,
    /// Full JSON payload for the entity.
    pub payload: serde_json::Value,
}

/// Incremental push payload for personal-space synchronization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PersonalIncrementalPushRequest {
    /// Optional server revision on which this incremental push is based.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<i64>,
    /// Last-synced canonical entity hashes keyed by `entity_key`.
    #[serde(default)]
    pub base_hashes: BTreeMap<String, String>,
    /// Entities created or updated locally.
    #[serde(default)]
    pub upserts: Vec<PersonalChange>,
    /// Entity keys deleted locally.
    #[serde(default)]
    pub deletes: Vec<String>,
    /// Optional explicit conflict resolution strategy (e.g. `"prefer_local"`, `"prefer_remote"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_strategy: Option<String>,
    /// Optional explicit full-replace request flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_full_replace: Option<bool>,
    /// Optional confirmation required when replacing remote personal state wholesale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_replace: Option<bool>,
}

/// Input hash maps for three-way personal-space merge planning (including remote tombstones).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PersonalMergeInput {
    /// Last-synced base entity hashes.
    #[serde(default)]
    pub base: BTreeMap<String, String>,
    /// Current local entity hashes.
    #[serde(default)]
    pub local: BTreeMap<String, String>,
    /// Current remote entity hashes.
    #[serde(default)]
    pub remote: BTreeMap<String, String>,
    /// Entity keys carrying an explicit deletion tombstone on the remote side.
    #[serde(default)]
    pub remote_deleted: BTreeSet<String>,
}

/// Action recommended for a single entity key during personal three-way merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PersonalMergeAction {
    /// No change needed (unchanged or converged).
    Skip,
    /// Apply the remote state (including remote delete tombstones when local is unchanged).
    TakeRemote,
    /// Keep/push the local state.
    TakeLocal,
    /// Both sides diverged or local edited a remotely deleted entity; require user resolution.
    NeedsResolution,
}

/// Computes deterministic per-entity three-way merge actions for personal-space sync,
/// honoring remote deletion tombstones without silently discarding local edits.
#[must_use]
pub fn plan_personal_three_way_actions(
    input: &PersonalMergeInput,
) -> BTreeMap<String, PersonalMergeAction> {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for k in input.base.keys() {
        all_keys.insert(k.as_str());
    }
    for k in input.local.keys() {
        all_keys.insert(k.as_str());
    }
    for k in input.remote.keys() {
        all_keys.insert(k.as_str());
    }
    for k in &input.remote_deleted {
        all_keys.insert(k.as_str());
    }

    let mut actions = BTreeMap::new();
    for key in all_keys {
        let base_h = input.base.get(key).map(String::as_str);
        let local_h = input.local.get(key).map(String::as_str);
        let remote_h = input.remote.get(key).map(String::as_str);
        let is_remote_deleted = input.remote_deleted.contains(key);

        let action = if is_remote_deleted {
            match (base_h, local_h) {
                (_, None) => PersonalMergeAction::Skip,
                (Some(b), Some(l)) if b == l => PersonalMergeAction::TakeRemote,
                _ => PersonalMergeAction::NeedsResolution,
            }
        } else if local_h == remote_h {
            PersonalMergeAction::Skip
        } else if local_h == base_h && remote_h != base_h {
            PersonalMergeAction::TakeRemote
        } else if remote_h == base_h && local_h != base_h {
            PersonalMergeAction::TakeLocal
        } else {
            PersonalMergeAction::NeedsResolution
        };

        actions.insert(key.to_owned(), action);
    }

    actions
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{
        AssetKind, AssetManifestEntry, BankOperationSpec, BankOperationType, DataSourceSpec,
        DataSourceType, EnvVariableSpec, EnvironmentScope, LoadProfileMode, LoadProfileSpec,
        ProjectMeta, ProtocolKind, ScenarioStepKind, ScenarioStepSpec, PROJECT_FORMAT,
    };
    use simmock_matcher::MatchType;

    fn sample_api(method: &str, path: &str, name: &str) -> ApiSpec {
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

    fn sample_env(slug: &str, scope: EnvironmentScope, base_url: &str) -> EnvironmentSpec {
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

    fn sample_scenario(id: &str, name: &str) -> ScenarioSpec {
        ScenarioSpec {
            id: id.to_string(),
            name: name.to_string(),
            description: String::new(),
            variables: BTreeMap::new(),
            setup_steps: Vec::new(),
            main_steps: vec![ScenarioStepSpec {
                id: "step-1".to_string(),
                kind: ScenarioStepKind::Delay,
                api_key: None,
                operation_key: None,
                operation_set_slug: None,
                override_body: None,
                var_name: None,
                value: None,
                target_set_slug: None,
                delay_ms: Some(10),
                extract: Vec::new(),
                assertions: Vec::new(),
            }],
            teardown_steps: Vec::new(),
        }
    }

    fn sample_load_plan(id: &str, target_env_slug: &str) -> LoadPlanSpec {
        LoadPlanSpec {
            id: id.to_string(),
            name: "Baseline Plan".to_string(),
            scenario_id: "scn-1".to_string(),
            target_env_slug: target_env_slug.to_string(),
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
        }
    }

    fn sample_bank(server_managed: bool) -> BankSpec {
        BankSpec {
            datasources: vec![DataSourceSpec {
                key: "ds-redis".to_string(),
                name: "Preset Redis".to_string(),
                scope: EnvironmentScope::Server,
                managed_by_server: server_managed,
                db_type: DataSourceType::Redis,
                host: "<server-managed>".to_string(),
                port: None,
                database_name: "0".to_string(),
                username: String::new(),
                secret_ref: Some("server-preset://redis".to_string()),
                is_enabled: true,
            }],
            sets: vec![BankVariableSetSpec {
                slug: "global".to_string(),
                name: "Global".to_string(),
                description: String::new(),
                is_builtin: true,
                variables: Vec::new(),
                operations: vec![BankOperationSpec {
                    key: "op-get".to_string(),
                    name: "Get Key".to_string(),
                    op_type: BankOperationType::RedisCmd,
                    datasource_key: "ds-redis".to_string(),
                    sql_text: None,
                    redis_command: Some("GET".to_string()),
                    redis_args: Some(vec!["k".to_string()]),
                    http_config: None,
                    timeout_ms: 1000,
                    max_rows: None,
                    is_write: false,
                    capture_rules: Vec::new(),
                }],
            }],
        }
    }

    fn base_envelope() -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "sync-demo".to_string(),
                name: "Sync Demo".to_string(),
                description: String::new(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: vec!["/orders".to_string()],
            environments: vec![
                sample_env("local-mock", EnvironmentScope::Local, "http://127.0.0.1:9000"),
                sample_env("staging-server", EnvironmentScope::Server, "https://staging.example.com"),
            ],
            apis: vec![
                sample_api("GET", "/unchanged", "Unchanged"),
                sample_api("POST", "/local-edit", "Local Edit"),
                sample_api("PUT", "/remote-edit", "Remote Edit"),
                sample_api("PATCH", "/converged", "Converged"),
                sample_api("DELETE", "/conflict", "Conflict"),
            ],
            bank: sample_bank(true),
            scenarios: vec![sample_scenario("scn-1", "Baseline Scenario")],
            load_plans: vec![sample_load_plan("plan-1", "staging-server")],
            assets_manifest: vec![AssetManifestEntry {
                asset_key: "asset-1".to_string(),
                kind: AssetKind::DatasetCsv,
                relative_path: "datasets/users.csv".to_string(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                size_bytes: 0,
                mime_type: "text/csv".to_string(),
            }],
        }
    }

    #[test]
    fn entity_canonical_hashes_are_deterministic_and_sensitive_to_edits() {
        let api_a = sample_api("GET", "/orders", "Orders");
        let mut api_b = api_a.clone();
        api_b.name = "Orders Updated".to_string();
        let h_api_a = api_canonical_sha256(&api_a).expect("api hash A");
        assert_eq!(h_api_a.len(), 64);
        assert_eq!(h_api_a, api_canonical_sha256(&api_a).expect("api hash A repeat"));
        assert_ne!(h_api_a, api_canonical_sha256(&api_b).expect("api hash B"));

        let env_a = sample_env("staging", EnvironmentScope::Server, "https://a.example.com");
        let env_b = sample_env("staging", EnvironmentScope::Server, "https://b.example.com");
        assert_ne!(
            environment_canonical_sha256(&env_a).expect("env hash A"),
            environment_canonical_sha256(&env_b).expect("env hash B")
        );

        let scn_a = sample_scenario("scn-1", "One");
        let scn_b = sample_scenario("scn-1", "Two");
        assert_ne!(
            scenario_canonical_sha256(&scn_a).expect("scn hash A"),
            scenario_canonical_sha256(&scn_b).expect("scn hash B")
        );

        let plan_a = sample_load_plan("plan-1", "staging");
        let plan_b = sample_load_plan("plan-1", "prod");
        assert_ne!(
            load_plan_canonical_sha256(&plan_a).expect("plan hash A"),
            load_plan_canonical_sha256(&plan_b).expect("plan hash B")
        );

        let bank_a = sample_bank(true);
        let bank_b = sample_bank(false);
        assert_ne!(
            bank_canonical_sha256(&bank_a).expect("bank hash A"),
            bank_canonical_sha256(&bank_b).expect("bank hash B")
        );
    }

    #[test]
    fn classify_three_way_covers_all_five_matrix_states() {
        assert_eq!(
            classify_three_way(Some("h0"), Some("h0"), Some("h0")),
            (SyncConflictStatus::Unchanged, SyncAction::Skip)
        );
        assert_eq!(
            classify_three_way(None, None, None),
            (SyncConflictStatus::Unchanged, SyncAction::Skip)
        );

        assert_eq!(
            classify_three_way(Some("h0"), Some("h1"), Some("h0")),
            (SyncConflictStatus::LocalModified, SyncAction::Push)
        );
        assert_eq!(
            classify_three_way(None, Some("h1"), None),
            (SyncConflictStatus::LocalModified, SyncAction::Push)
        );

        assert_eq!(
            classify_three_way(Some("h0"), Some("h0"), Some("h2")),
            (SyncConflictStatus::RemoteModified, SyncAction::Pull)
        );
        assert_eq!(
            classify_three_way(None, None, Some("h2")),
            (SyncConflictStatus::RemoteModified, SyncAction::Pull)
        );

        assert_eq!(
            classify_three_way(Some("h0"), Some("h3"), Some("h3")),
            (SyncConflictStatus::Converged, SyncAction::UpdateBase)
        );
        assert_eq!(
            classify_three_way(None, Some("h3"), Some("h3")),
            (SyncConflictStatus::Converged, SyncAction::UpdateBase)
        );

        assert_eq!(
            classify_three_way(Some("h0"), Some("h1"), Some("h2")),
            (SyncConflictStatus::Conflict, SyncAction::ResolveConflict)
        );
        assert_eq!(
            classify_three_way(None, Some("h1"), Some("h2")),
            (SyncConflictStatus::Conflict, SyncAction::ResolveConflict)
        );
        assert_eq!(
            classify_three_way(Some("h0"), Some("h1"), None),
            (SyncConflictStatus::Conflict, SyncAction::ResolveConflict)
        );
    }

    #[test]
    fn compute_project_sync_plan_respects_dual_track_and_server_managed_bank() {
        let base = base_envelope();
        let mut base_hashes = BTreeMap::new();
        base_hashes.insert(
            "dir:/orders".to_string(),
            crate::canonical_sha256(&"/orders").unwrap(),
        );
        base_hashes.insert(
            "env:staging-server".to_string(),
            environment_canonical_sha256(&base.environments[1]).unwrap(),
        );
        base_hashes.insert(
            "bank_ds:ds-redis".to_string(),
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
            "scenario:scn-1".to_string(),
            scenario_canonical_sha256(&base.scenarios[0]).unwrap(),
        );
        base_hashes.insert(
            "load_plan:plan-1".to_string(),
            load_plan_canonical_sha256(&base.load_plans[0]).unwrap(),
        );
        base_hashes.insert(
            "asset:asset-1".to_string(),
            crate::canonical_sha256(&base.assets_manifest[0]).unwrap(),
        );

        let mut local = base.clone();
        let mut remote = base.clone();

        // Local-only dir added
        local.directories.push("/local-only".to_string());
        // Local env modified (should be skipped unless include_local_envs == true)
        local.environments[0].variables[0].default_value = Some("http://127.0.0.1:9999".to_string());
        // Server env modified remotely
        remote.environments[1].variables[0].default_value =
            Some("https://new-staging.example.com".to_string());

        // APIs: local_edit, remote_edit, converged, conflict
        local.apis[1].name = "Local Edit Updated".to_string();
        remote.apis[2].name = "Remote Edit Updated".to_string();
        local.apis[3].name = "Converged Updated".to_string();
        remote.apis[3].name = "Converged Updated".to_string();
        local.apis[4].name = "Conflict Local".to_string();
        remote.apis[4].name = "Conflict Remote".to_string();

        // Scenario local modified, LoadPlan remote modified
        local.scenarios[0].name = "Scenario Local".to_string();
        remote.load_plans[0].name = "Plan Remote".to_string();

        let plan_default = compute_project_sync_plan(&base_hashes, &local, &remote, false)
            .expect("sync plan without local envs must succeed");
        assert_eq!(plan_default.skipped_local_envs, vec!["local-mock".to_string()]);
        assert!(!plan_default
            .items
            .iter()
            .any(|item| item.entity_key == "env:local-mock"));

        let bank_ds_item = plan_default
            .items
            .iter()
            .find(|item| item.entity_key == "bank_ds:ds-redis")
            .expect("bank_ds item must exist");
        assert!(bank_ds_item.readonly_server_managed);
        assert_eq!(bank_ds_item.status, SyncConflictStatus::Unchanged);

        let bank_set_item = plan_default
            .items
            .iter()
            .find(|item| item.entity_key == "bank_set:global")
            .expect("bank_set item must exist");
        assert!(!bank_set_item.readonly_server_managed);
        assert_eq!(bank_set_item.status, SyncConflictStatus::Unchanged);

        let find_status = |key: &str| {
            plan_default
                .items
                .iter()
                .find(|item| item.entity_key == key)
                .map(|item| (item.status, item.action))
        };
        assert_eq!(
            find_status("api:http:GET:/unchanged"),
            Some((SyncConflictStatus::Unchanged, SyncAction::Skip))
        );
        assert_eq!(
            find_status("api:http:POST:/local-edit"),
            Some((SyncConflictStatus::LocalModified, SyncAction::Push))
        );
        assert_eq!(
            find_status("api:http:PUT:/remote-edit"),
            Some((SyncConflictStatus::RemoteModified, SyncAction::Pull))
        );
        assert_eq!(
            find_status("api:http:PATCH:/converged"),
            Some((SyncConflictStatus::Converged, SyncAction::UpdateBase))
        );
        assert_eq!(
            find_status("api:http:DELETE:/conflict"),
            Some((SyncConflictStatus::Conflict, SyncAction::ResolveConflict))
        );
        assert_eq!(
            find_status("env:staging-server"),
            Some((SyncConflictStatus::RemoteModified, SyncAction::Pull))
        );
        assert_eq!(
            find_status("dir:/local-only"),
            Some((SyncConflictStatus::LocalModified, SyncAction::Push))
        );
        assert_eq!(
            find_status("scenario:scn-1"),
            Some((SyncConflictStatus::LocalModified, SyncAction::Push))
        );
        assert_eq!(
            find_status("load_plan:plan-1"),
            Some((SyncConflictStatus::RemoteModified, SyncAction::Pull))
        );

        assert_eq!(plan_default.unchanged_count, 5); // dir:/orders, bank_ds:ds-redis, bank_set:global, api:/unchanged, asset:asset-1
        assert_eq!(plan_default.push_count, 3); // dir:/local-only, api:/local-edit, scenario:scn-1
        assert_eq!(plan_default.pull_count, 3); // env:staging-server, api:/remote-edit, load_plan:plan-1
        assert_eq!(plan_default.converged_count, 1); // api:/converged
        assert_eq!(plan_default.conflict_count, 1); // api:/conflict

        // With include_local_envs == true, local-mock participates
        let plan_with_local = compute_project_sync_plan(&base_hashes, &local, &remote, true)
            .expect("sync plan with local envs must succeed");
        assert!(plan_with_local.skipped_local_envs.is_empty());
        let local_env_item = plan_with_local
            .items
            .iter()
            .find(|item| item.entity_key == "env:local-mock")
            .expect("local-mock env item must be present");
        assert_eq!(local_env_item.status, SyncConflictStatus::Conflict);

        let mut base_hashes_with_local = base_hashes.clone();
        base_hashes_with_local.insert(
            "env:local-mock".to_string(),
            environment_canonical_sha256(&base.environments[0]).unwrap(),
        );
        let plan_with_local_base =
            compute_project_sync_plan(&base_hashes_with_local, &local, &remote, true)
                .expect("sync plan with local base hash must succeed");
        let local_env_push = plan_with_local_base
            .items
            .iter()
            .find(|item| item.entity_key == "env:local-mock")
            .expect("local-mock env item must be present");
        assert_eq!(local_env_push.status, SyncConflictStatus::LocalModified);
        assert_eq!(local_env_push.action, SyncAction::Push);
    }

    #[test]
    fn initial_bank_sync_distinguishes_pull_push_and_both_empty_converged() {
        let mut empty_project = base_envelope();
        empty_project.directories.clear();
        empty_project.environments.clear();
        empty_project.apis.clear();
        empty_project.scenarios.clear();
        empty_project.load_plans.clear();
        empty_project.assets_manifest.clear();
        empty_project.bank = BankSpec::default();

        let mut remote_with_preset = empty_project.clone();
        remote_with_preset.bank = sample_bank(true);

        // Initial pull: empty local, non-empty remote -> RemoteModified / Pull (never Conflict)
        let pull_plan =
            compute_project_sync_plan(&BTreeMap::new(), &empty_project, &remote_with_preset, false)
                .expect("initial pull plan must succeed");
        assert_eq!(pull_plan.conflict_count, 0);
        assert_eq!(pull_plan.pull_count, 2);
        let bank_pull = pull_plan
            .items
            .iter()
            .find(|item| item.entity_key == "bank_ds:ds-redis")
            .expect("bank_ds item must exist");
        assert_eq!(bank_pull.status, SyncConflictStatus::RemoteModified);
        assert_eq!(bank_pull.action, SyncAction::Pull);
        assert!(bank_pull.readonly_server_managed);
        assert_eq!(bank_pull.local_hash, None);
        assert!(bank_pull.remote_hash.is_some());

        // Initial push: non-empty local, empty remote -> LocalModified / Push
        let push_plan =
            compute_project_sync_plan(&BTreeMap::new(), &remote_with_preset, &empty_project, false)
                .expect("initial push plan must succeed");
        assert_eq!(push_plan.conflict_count, 0);
        assert_eq!(push_plan.push_count, 2);
        let bank_push = push_plan
            .items
            .iter()
            .find(|item| item.entity_key == "bank_ds:ds-redis")
            .expect("bank_ds item must exist");
        assert_eq!(bank_push.status, SyncConflictStatus::LocalModified);
        assert_eq!(bank_push.action, SyncAction::Push);
        assert!(bank_push.readonly_server_managed);
        assert!(bank_push.local_hash.is_some());
        assert_eq!(bank_push.remote_hash, None);

        // Both sides emptied after base had bank -> Converged / UpdateBase
        let mut base_with_bank = BTreeMap::new();
        base_with_bank.insert(
            "bank_ds:ds-redis".to_string(),
            bank_datasource_canonical_sha256(&remote_with_preset.bank.datasources[0]).unwrap(),
        );
        base_with_bank.insert(
            "bank_set:global".to_string(),
            bank_set_canonical_sha256(&remote_with_preset.bank.sets[0]).unwrap(),
        );
        let converged_plan =
            compute_project_sync_plan(&base_with_bank, &empty_project, &empty_project, false)
                .expect("both empty after base bank must converge");
        assert_eq!(converged_plan.converged_count, 2);
        let bank_converged = converged_plan
            .items
            .iter()
            .find(|item| item.entity_key == "bank_ds:ds-redis")
            .expect("bank_ds item must exist");
        assert_eq!(bank_converged.status, SyncConflictStatus::Converged);
        assert_eq!(bank_converged.action, SyncAction::UpdateBase);
        assert_eq!(bank_converged.local_hash, None);
        assert_eq!(bank_converged.remote_hash, None);
    }

    #[test]
    fn compute_project_sync_plan_rejects_duplicate_keys_and_cross_scope_env_slugs() {
        let base = base_envelope();

        let mut dup_api_local = base.clone();
        dup_api_local
            .apis
            .push(sample_api("GET", "/unchanged", "Duplicate GET /unchanged"));
        let dup_api_err =
            compute_project_sync_plan(&BTreeMap::new(), &dup_api_local, &base, false)
                .expect_err("duplicate API sync key must be rejected");
        assert_eq!(dup_api_err.code, "protocol.duplicate_sync_entity_key");
        assert!(dup_api_err.en.contains("api:http:GET:/unchanged"));

        let mut dup_dir_local = base.clone();
        dup_dir_local.directories.push("/orders".to_string());
        let dup_dir_err =
            compute_project_sync_plan(&BTreeMap::new(), &dup_dir_local, &base, false)
                .expect_err("duplicate directory key must be rejected");
        assert_eq!(dup_dir_err.code, "protocol.duplicate_sync_entity_key");
        assert!(dup_dir_err.en.contains("dir:/orders"));

        let mut dup_env_local = base.clone();
        dup_env_local.environments.push(sample_env(
            "local-mock",
            EnvironmentScope::Local,
            "http://127.0.0.1:9001",
        ));
        let dup_env_err =
            compute_project_sync_plan(&BTreeMap::new(), &dup_env_local, &base, false)
                .expect_err("duplicate local env slug must be rejected");
        assert_eq!(dup_env_err.code, "protocol.duplicate_sync_entity_key");
        assert!(dup_env_err.en.contains("env:local-mock"));

        let mut cross_scope_remote = base.clone();
        cross_scope_remote.environments[0].scope = EnvironmentScope::Server;
        let scope_err = compute_project_sync_plan(
            &BTreeMap::new(),
            &base,
            &cross_scope_remote,
            false,
        )
        .expect_err("cross-scope local vs server env slug must be rejected");
        assert_eq!(scope_err.code, "protocol.env_scope_collision");
        assert!(scope_err.en.contains("local-mock"));
    }

    #[test]
    fn compute_project_sync_plan_distinguishes_remote_addition_from_local_deletion_with_base_hashes() {
        let base = base_envelope();
        let base_hashes: BTreeMap<String, String> = collect_project_snapshots(&base, false, &mut BTreeSet::new())
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.hash))
            .collect();

        // Remote adds a new API while local stays unchanged -> Pull
        let mut remote_added = base.clone();
        remote_added
            .apis
            .push(sample_api("POST", "/remote-new", "Remote New"));
        let remote_plan =
            compute_project_sync_plan(&base_hashes, &base, &remote_added, false).unwrap();
        let remote_item = remote_plan
            .items
            .iter()
            .find(|i| i.entity_key == "api:http:POST:/remote-new")
            .unwrap();
        assert_eq!(remote_item.status, SyncConflictStatus::RemoteModified);
        assert_eq!(remote_item.action, SyncAction::Pull);

        // Local deletes an API that existed in base and wasn't modified remotely -> Push
        let mut local_deleted = base.clone();
        local_deleted.apis.retain(|a| a.path != "/unchanged");
        let delete_plan =
            compute_project_sync_plan(&base_hashes, &local_deleted, &base, false).unwrap();
        let delete_item = delete_plan
            .items
            .iter()
            .find(|i| i.entity_key == "api:http:GET:/unchanged")
            .unwrap();
        assert_eq!(delete_item.status, SyncConflictStatus::LocalModified);
        assert_eq!(delete_item.action, SyncAction::Push);
    }

    #[test]
    fn sync_plans_filter_foreign_domain_keys_from_base_hashes() {
        let foreign_project_base = BTreeMap::from([
            ("api:http:GET:/foreign".to_string(), "h_api".to_string()),
            ("dir:/foreign".to_string(), "h_dir".to_string()),
            ("scenario:foreign-s".to_string(), "h_scn".to_string()),
            ("load_plan:foreign-lp".to_string(), "h_lp".to_string()),
            ("asset:foreign.csv".to_string(), "h_asset".to_string()),
            ("request:req-1".to_string(), "h_req".to_string()),
        ]);

        let empty_personal = PersonalSpaceEnvelope::default();
        let personal_plan =
            compute_personal_sync_plan(&foreign_project_base, &empty_personal, &empty_personal)
                .expect("personal sync plan");
        let personal_keys: Vec<&str> = personal_plan
            .items
            .iter()
            .map(|i| i.entity_key.as_str())
            .collect();
        assert_eq!(personal_keys, vec!["request:req-1"]);

        let base = base_envelope();
        let mut project_base_hashes = BTreeMap::new();
        project_base_hashes.insert("request:foreign-req".to_string(), "h_req".to_string());
        let project_plan =
            compute_project_sync_plan(&project_base_hashes, &base, &base, false)
                .expect("project sync plan");
        assert!(
            !project_plan
                .items
                .iter()
                .any(|i| i.entity_key == "request:foreign-req"),
            "project sync plan must ignore request:* keys from base_hashes: {:?}",
            project_plan.items
        );
    }

    #[test]
    fn plan_personal_three_way_actions_matrix() {
        let input = PersonalMergeInput {
            base: BTreeMap::from([
                ("request:unchanged".to_owned(), "h1".to_owned()),
                ("request:remote_mod".to_owned(), "h1".to_owned()),
                ("request:local_mod".to_owned(), "h1".to_owned()),
                ("request:converged".to_owned(), "h1".to_owned()),
                ("request:conflict".to_owned(), "h1".to_owned()),
                ("request:del_clean".to_owned(), "h1".to_owned()),
                ("request:del_local_mod".to_owned(), "h1".to_owned()),
                ("request:del_both_gone".to_owned(), "h1".to_owned()),
            ]),
            local: BTreeMap::from([
                ("request:unchanged".to_owned(), "h1".to_owned()),
                ("request:remote_mod".to_owned(), "h1".to_owned()),
                ("request:local_mod".to_owned(), "h2".to_owned()),
                ("request:converged".to_owned(), "h2".to_owned()),
                ("request:conflict".to_owned(), "h2".to_owned()),
                ("request:del_clean".to_owned(), "h1".to_owned()),
                ("request:del_local_mod".to_owned(), "h2".to_owned()),
                ("request:local_add".to_owned(), "ha".to_owned()),
                ("request:del_local_add".to_owned(), "ha".to_owned()),
            ]),
            remote: BTreeMap::from([
                ("request:unchanged".to_owned(), "h1".to_owned()),
                ("request:remote_mod".to_owned(), "h3".to_owned()),
                ("request:local_mod".to_owned(), "h1".to_owned()),
                ("request:converged".to_owned(), "h2".to_owned()),
                ("request:conflict".to_owned(), "h3".to_owned()),
                ("request:remote_add".to_owned(), "hr".to_owned()),
            ]),
            remote_deleted: BTreeSet::from([
                "request:del_clean".to_owned(),
                "request:del_local_mod".to_owned(),
                "request:del_both_gone".to_owned(),
                "request:del_local_add".to_owned(),
            ]),
        };

        let actions = plan_personal_three_way_actions(&input);
        assert_eq!(actions["request:unchanged"], PersonalMergeAction::Skip);
        assert_eq!(actions["request:remote_mod"], PersonalMergeAction::TakeRemote);
        assert_eq!(actions["request:local_mod"], PersonalMergeAction::TakeLocal);
        assert_eq!(actions["request:converged"], PersonalMergeAction::Skip);
        assert_eq!(actions["request:conflict"], PersonalMergeAction::NeedsResolution);
        assert_eq!(actions["request:del_clean"], PersonalMergeAction::TakeRemote);
        assert_eq!(actions["request:del_local_mod"], PersonalMergeAction::NeedsResolution);
        assert_eq!(actions["request:del_both_gone"], PersonalMergeAction::Skip);
        assert_eq!(actions["request:local_add"], PersonalMergeAction::TakeLocal);
        assert_eq!(actions["request:remote_add"], PersonalMergeAction::TakeRemote);
        assert_eq!(actions["request:del_local_add"], PersonalMergeAction::NeedsResolution);

        // Roundtrip PersonalIncrementalPushRequest JSON
        let req = PersonalIncrementalPushRequest {
            base_revision: Some(7),
            base_hashes: BTreeMap::from([("request:r1".to_owned(), "abc".to_owned())]),
            upserts: vec![PersonalChange {
                entity_key: "request:r1".to_owned(),
                payload: serde_json::json!({ "id": "r1" }),
            }],
            deletes: vec!["request:r2".to_owned()],
            conflict_strategy: Some("prefer_local".to_owned()),
            force_full_replace: Some(false),
            confirm_replace: None,
        };
        let decoded: PersonalIncrementalPushRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(decoded, req);
    }
}
