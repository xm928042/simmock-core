//! Legacy flat `bank.variables` / `bank.operations` migration into named `bank.sets`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use simmock_template::BilingualError;

use crate::model::{
    builtin_global_set_spec, ApiSpec, BankOperationSpec, BankSpec, BankVariableSetSpec,
    BankVariableSpec, DataSourceSpec, SimMockProjectEnvelope,
};
use crate::validate::{validate_bank_set_slug, validate_bank_var_symbol};

/// Template reference rewrite emitted while migrating legacy bank variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LegacyVarRewrite {
    /// Optional owning API key or path (when `None`, applies to global references).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Original legacy variable symbol/name referenced inside `${vars.<old>}`.
    pub old_symbol: String,
    /// Migrated destination variable set slug (`"global"`, `"api_<hash>"`, or `"api_unscoped"`).
    pub target_set_slug: String,
    /// Validated destination template symbol.
    pub new_symbol: String,
}

/// Summary report emitted by [`migrate_legacy_bank_json`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LegacyBankMigrationReport {
    /// Total legacy variables migrated from `bank.variables`.
    pub migrated_variables: usize,
    /// Total legacy operations migrated from `bank.operations`.
    pub migrated_operations: usize,
    /// Sorted unique variable set slugs created or populated during migration.
    #[serde(default)]
    pub derived_sets: Vec<String>,
    /// `(original_name, derived_symbol)` pairs for legacy names containing illegal characters.
    #[serde(default)]
    pub derived_symbols: Vec<(String, String)>,
    /// `(original_key_or_symbol, renamed_key_or_symbol)` pairs resolved to avoid collisions.
    #[serde(default)]
    pub renamed_keys: Vec<(String, String)>,
    /// Template reference rewrites to apply to matching API definitions.
    #[serde(default)]
    pub rewrites: Vec<LegacyVarRewrite>,
}

impl LegacyBankMigrationReport {
    /// Returns `true` when no legacy items were migrated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.migrated_variables == 0 && self.migrated_operations == 0
    }
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn derive_set_slug_for_legacy_item(item: &Map<String, Value>) -> (String, bool, Option<String>) {
    let scope = item
        .get("scope")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let api_ref = item
        .get("api_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            item.get("api_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_owned);

    if scope == "api" || scope == "interface" {
        if let Some(ref key) = api_ref {
            let hash = sha256_hex(key);
            return (format!("api_{}", &hash[..10]), false, api_ref);
        }
        return ("api_unscoped".to_owned(), false, None);
    }
    if scope.is_empty() || scope == "global" {
        return ("global".to_owned(), true, None);
    }
    if validate_bank_set_slug(&scope).is_ok() {
        return (scope, false, api_ref);
    }
    ("global".to_owned(), true, None)
}

fn ensure_set<'a>(
    sets: &'a mut Vec<BankVariableSetSpec>,
    slug: &str,
    is_builtin: bool,
) -> &'a mut BankVariableSetSpec {
    if let Some(pos) = sets.iter().position(|s| s.slug == slug) {
        return &mut sets[pos];
    }
    if slug == "global" || is_builtin {
        sets.push(builtin_global_set_spec());
    } else {
        sets.push(BankVariableSetSpec {
            slug: slug.to_owned(),
            name: slug.to_owned(),
            description: "Migrated from legacy bank format".to_owned(),
            is_builtin: false,
            variables: Vec::new(),
            operations: Vec::new(),
        });
    }
    let last = sets.len() - 1;
    &mut sets[last]
}

fn unique_with_suffix(candidate: &str, used: &mut BTreeSet<String>) -> (String, bool) {
    if used.insert(candidate.to_owned()) {
        return (candidate.to_owned(), false);
    }
    let mut n = 2usize;
    loop {
        let suffixed = format!("{candidate}_{n}");
        if used.insert(suffixed.clone()) {
            return (suffixed, true);
        }
        n += 1;
    }
}

fn sanitize_legacy_symbol(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    if validate_bank_var_symbol(trimmed).is_ok() {
        return (trimmed.to_owned(), false);
    }
    let hash = sha256_hex(trimmed);
    (format!("v_{}", &hash[..8]), true)
}

/// Returns `true` when raw bank JSON contains non-empty legacy `variables` or `operations` arrays.
#[must_use]
pub fn has_legacy_bank_arrays(bank_json: &Value) -> bool {
    let Some(obj) = bank_json.as_object() else {
        return false;
    };
    let has_vars = obj
        .get("variables")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let has_ops = obj
        .get("operations")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    has_vars || has_ops
}

/// Migrates legacy flat `bank.variables` / `bank.operations` JSON arrays into named `bank.sets`.
///
/// Idempotent: when neither legacy array is non-empty, existing `datasources` and `sets` are
/// returned untouched with an all-zero [`LegacyBankMigrationReport`].
pub fn migrate_legacy_bank_json(
    bank_json: &Value,
    _apis: &[ApiSpec],
) -> Result<(BankSpec, LegacyBankMigrationReport), BilingualError> {
    let Some(obj) = bank_json.as_object() else {
        let bank: BankSpec = serde_json::from_value(bank_json.clone()).map_err(|err| {
            BilingualError::new(
                "protocol.invalid_bank_payload",
                format!("无效的数据银行 JSON：{err}"),
                format!("Invalid data bank JSON payload: {err}"),
            )
        })?;
        return Ok((bank, LegacyBankMigrationReport::default()));
    };

    let datasources: Vec<DataSourceSpec> = match obj.get("datasources") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|err| {
            BilingualError::new(
                "protocol.invalid_bank_payload",
                format!("无效的数据源列表：{err}"),
                format!("Invalid bank datasources payload: {err}"),
            )
        })?,
        _ => Vec::new(),
    };
    let mut sets: Vec<BankVariableSetSpec> = match obj.get("sets") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone()).map_err(|err| {
            BilingualError::new(
                "protocol.invalid_bank_payload",
                format!("无效的变量集列表：{err}"),
                format!("Invalid bank sets payload: {err}"),
            )
        })?,
        _ => Vec::new(),
    };

    let legacy_vars = obj
        .get("variables")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());
    let legacy_ops = obj
        .get("operations")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());

    let mut report = LegacyBankMigrationReport::default();
    if legacy_vars.is_none() && legacy_ops.is_none() {
        return Ok((BankSpec { datasources, sets }, report));
    }

    let mut derived_sets_set = BTreeSet::new();

    if let Some(vars_arr) = legacy_vars {
        // Track used keys and symbols per set slug.
        let mut used_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut used_syms: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for existing in &sets {
            let ks = used_keys.entry(existing.slug.clone()).or_default();
            let ss = used_syms.entry(existing.slug.clone()).or_default();
            for v in &existing.variables {
                ks.insert(v.key.trim().to_owned());
                let sym = crate::model::bank_var_symbol(v);
                ss.insert(sym.to_owned());
            }
        }

        for raw_var in vars_arr {
            let Some(var_obj) = raw_var.as_object() else {
                continue;
            };
            let (target_slug, is_builtin, api_ref) = derive_set_slug_for_legacy_item(var_obj);
            derived_sets_set.insert(target_slug.clone());

            let raw_key = var_obj
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    var_obj
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("legacy_var")
                .to_owned();
            let raw_name = var_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&raw_key)
                .to_owned();
            let value = var_obj
                .get("value")
                .and_then(|v| if v.is_null() { None } else { Some(v) })
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                });
            let is_secret = var_obj
                .get("is_secret")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let source = var_obj
                .get("source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("legacy_migrated")
                .to_owned();
            let orig_desc = var_obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let (sanitized_sym, sym_derived) = sanitize_legacy_symbol(&raw_name);
            if sym_derived {
                report
                    .derived_symbols
                    .push((raw_name.clone(), sanitized_sym.clone()));
            }
            let description = if sym_derived {
                match orig_desc {
                    Some(d) => Some(format!("{raw_name} — {d}")),
                    None => Some(raw_name.clone()),
                }
            } else {
                orig_desc
            };

            let key_set = used_keys.entry(target_slug.clone()).or_default();
            let (final_key, key_renamed) = unique_with_suffix(&raw_key, key_set);
            if key_renamed {
                report
                    .renamed_keys
                    .push((raw_key.clone(), final_key.clone()));
            }

            let sym_set = used_syms.entry(target_slug.clone()).or_default();
            let (final_sym, sym_renamed) = unique_with_suffix(&sanitized_sym, sym_set);
            if sym_renamed {
                report
                    .renamed_keys
                    .push((sanitized_sym.clone(), final_sym.clone()));
            }

            let target_set = ensure_set(&mut sets, &target_slug, is_builtin);
            target_set.variables.push(BankVariableSpec {
                key: final_key,
                name: final_sym.clone(),
                value,
                is_secret,
                source,
                description,
            });
            report.migrated_variables += 1;

            if target_slug != "global" || final_sym != raw_name {
                report.rewrites.push(LegacyVarRewrite {
                    api_key: api_ref,
                    old_symbol: raw_name,
                    target_set_slug: target_slug,
                    new_symbol: final_sym,
                });
            }
        }
    }

    if let Some(ops_arr) = legacy_ops {
        let mut used_op_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for existing in &sets {
            let ok = used_op_keys.entry(existing.slug.clone()).or_default();
            for op in &existing.operations {
                ok.insert(op.key.trim().to_owned());
            }
        }

        for raw_op in ops_arr {
            let Some(op_obj) = raw_op.as_object() else {
                continue;
            };
            let (target_slug, is_builtin, _) = derive_set_slug_for_legacy_item(op_obj);
            derived_sets_set.insert(target_slug.clone());

            let mut op: BankOperationSpec = serde_json::from_value(raw_op.clone()).map_err(|err| {
                BilingualError::new(
                    "protocol.invalid_bank_payload",
                    format!("无效的旧版数据银行操作：{err}"),
                    format!("Invalid legacy bank operation payload: {err}"),
                )
            })?;
            let orig_key = op.key.trim().to_owned();
            let op_key_set = used_op_keys.entry(target_slug.clone()).or_default();
            let (final_key, renamed) = unique_with_suffix(&orig_key, op_key_set);
            if renamed {
                report.renamed_keys.push((orig_key, final_key.clone()));
            }
            op.key = final_key;

            let target_set = ensure_set(&mut sets, &target_slug, is_builtin);
            target_set.operations.push(op);
            report.migrated_operations += 1;
        }
    }

    if sets.is_empty() {
        sets.push(builtin_global_set_spec());
        derived_sets_set.insert("global".to_owned());
    }
    report.derived_sets = derived_sets_set.into_iter().collect();

    Ok((BankSpec { datasources, sets }, report))
}

fn rewrite_exact_placeholder(text: &str, old_expr: &str, new_expr: &str) -> (String, usize) {
    let needle = format!("${{{old_expr}}}");
    let replacement = format!("${{{new_expr}}}");
    let count = text.matches(&needle).count();
    if count == 0 {
        (text.to_owned(), 0)
    } else {
        (text.replace(&needle, &replacement), count)
    }
}

fn api_matches_rewrite(api: &ApiSpec, api_key: Option<&str>) -> bool {
    let Some(target) = api_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let canonical = format!("{}:{}", api.method.trim().to_ascii_uppercase(), api.path);
    api.path == target || canonical == target || api.name == target
}

/// Rewrites exact `${vars.<old>}` and `${vars.global.<old>}` placeholders across matching APIs
/// to `${vars.<target_set_slug>.<new_symbol>}` (matching exact closing `}`).
pub fn rewrite_legacy_template_refs_in_project(
    project: &mut SimMockProjectEnvelope,
    rewrites: &[LegacyVarRewrite],
) -> usize {
    if rewrites.is_empty() {
        return 0;
    }
    let mut total_replaced = 0usize;
    for api in &mut project.apis {
        for rw in rewrites {
            if !api_matches_rewrite(api, rw.api_key.as_deref()) {
                continue;
            }
            let new_expr = format!("vars.{}.{}", rw.target_set_slug, rw.new_symbol);
            let old_flat = format!("vars.{}", rw.old_symbol);
            let old_global = format!("vars.global.{}", rw.old_symbol);
            for ex in &mut api.examples {
                let (b1, c1) = rewrite_exact_placeholder(&ex.response_body, &old_flat, &new_expr);
                let (b2, c2) = rewrite_exact_placeholder(&b1, &old_global, &new_expr);
                ex.response_body = b2;
                total_replaced += c1 + c2;
                for val in ex.response_headers.values_mut() {
                    let (h1, hc1) = rewrite_exact_placeholder(val, &old_flat, &new_expr);
                    let (h2, hc2) = rewrite_exact_placeholder(&h1, &old_global, &new_expr);
                    *val = h2;
                    total_replaced += hc1 + hc2;
                }
            }
        }
    }
    total_replaced
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{ExampleStub, ProtocolKind};
    use simmock_matcher::{MatchMode, MatchType};

    #[test]
    fn migrates_legacy_variables_with_chinese_names_collisions_and_is_idempotent() {
        let legacy_bank = json!({
            "datasources": [],
            "variables": [
                { "key": "k_tok", "name": "登录令牌", "value": "abc", "scope": "api", "api_key": "POST:/login" },
                { "key": "k_tok", "name": "登录令牌", "value": "def", "scope": "api", "api_key": "POST:/login" },
                { "key": "g_url", "name": "base_url", "value": "https://api.test", "scope": "global" },
                { "key": "orphan", "name": "my-var", "value": "x", "scope": "interface" }
            ],
            "operations": [
                {
                    "key": "op_login",
                    "name": "Login",
                    "op_type": "http_call",
                    "datasource_key": "",
                    "http_config": { "method": "POST", "url": "https://api.test/login" }
                },
                {
                    "key": "op_login",
                    "name": "Login 2",
                    "op_type": "http_call",
                    "datasource_key": "",
                    "http_config": { "method": "POST", "url": "https://api.test/login2" }
                }
            ]
        });

        let (migrated, report) =
            migrate_legacy_bank_json(&legacy_bank, &[]).expect("legacy migration succeeds");
        assert_eq!(report.migrated_variables, 4);
        assert_eq!(report.migrated_operations, 2);
        assert!(report.derived_sets.contains(&"global".to_owned()));
        assert!(report.derived_sets.contains(&"api_unscoped".to_owned()));
        assert!(report.derived_sets.iter().any(|s| s.starts_with("api_") && s != "api_unscoped"));
        assert!(!report.derived_symbols.is_empty());
        assert!(report.renamed_keys.iter().any(|(o, n)| o == "k_tok" && n == "k_tok_2"));
        assert!(report.renamed_keys.iter().any(|(o, n)| o == "op_login" && n == "op_login_2"));

        crate::validate::validate_bank_spec(&migrated).expect("migrated bank must pass validation");

        // Idempotent when re-migrating pure new `sets` format.
        let new_json = serde_json::to_value(&migrated).unwrap();
        let (again, report2) = migrate_legacy_bank_json(&new_json, &[]).expect("idempotent");
        assert_eq!(again, migrated);
        assert!(report2.is_empty());
        assert!(report2.derived_sets.is_empty());
        assert!(report2.derived_symbols.is_empty());
        assert!(report2.renamed_keys.is_empty());
    }

    #[test]
    fn rewrite_exact_placeholder_respects_closing_brace_and_api_key() {
        let mut proj = SimMockProjectEnvelope {
            format: crate::model::PROJECT_FORMAT.to_owned(),
            exported_at: "2026-12-28T00:00:00Z".to_owned(),
            project: crate::model::ProjectMeta {
                code: "mig".to_owned(),
                name: "Mig".to_owned(),
                description: String::new(),
                faker_locale: "en_US".to_owned(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: Vec::new(),
            environments: Vec::new(),
            apis: vec![ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: "/".to_owned(),
                method: "POST".to_owned(),
                path: "/login".to_owned(),
                match_type: MatchType::Exact,
                priority: 0,
                name: "Login".to_owned(),
                description: String::new(),
                sort_order: 0,
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                grpc: None,
                assertions: Vec::new(),
                examples: vec![ExampleStub {
                    name: "ok".to_owned(),
                    match_headers: BTreeMap::new(),
                    match_query: BTreeMap::new(),
                    match_body: BTreeMap::new(),
                    match_mode: MatchMode::All,
                    match_path_params: BTreeMap::new(),
                    pre_steps: Vec::new(),
                    status_code: 200,
                    response_headers: BTreeMap::new(),
                    response_body: r#"{"a":"${vars.tok}","b":"${vars.token}","c":"${vars.global.tok}"}"#.to_owned(),
                    response_format: "json".to_owned(),
                    response_delay: 0,
                    delay_strategy: "fixed".to_owned(),
                    delay_min: 0,
                    delay_max: 0,
                    asset_delivery: "inline".to_owned(),
                    is_recorded: false,
                    sort_order: 0,
                    is_default: true,
                    sse_events: None,
                    ws_rules: None,
                }],
            }],
            bank: BankSpec::default(),
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: Vec::new(),
        };

        let rewrites = vec![LegacyVarRewrite {
            api_key: Some("POST:/login".to_owned()),
            old_symbol: "tok".to_owned(),
            target_set_slug: "api_1234567890".to_owned(),
            new_symbol: "tok".to_owned(),
        }];
        let n = rewrite_legacy_template_refs_in_project(&mut proj, &rewrites);
        assert_eq!(n, 2);
        assert_eq!(
            proj.apis[0].examples[0].response_body,
            r#"{"a":"${vars.api_1234567890.tok}","b":"${vars.token}","c":"${vars.api_1234567890.tok}"}"#
        );
    }
}
