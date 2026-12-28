//! Bounded recursive expansion and cycle detection for `context["vars"]` template expressions.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::engine::TemplateEngine;
use crate::error::BilingualError;

/// Default maximum number of expansion rounds applied to `context["vars"]`.
pub const DEFAULT_MAX_VAR_EXPAND_DEPTH: usize = 3;

/// Options controlling bounded variable expansion inside a template context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarExpandOptions {
    /// Maximum number of dependency-wave expansion rounds (default: [`DEFAULT_MAX_VAR_EXPAND_DEPTH`]).
    pub max_depth: usize,
    /// When `true`, any evaluation error aborts expansion immediately.
    /// When `false`, `template.undefined_variable` errors leave the variable unchanged so unrelated
    /// variables referencing runtime-only fields (such as `request.*`) do not block rendering.
    /// Cycle errors (`template.var_cycle_detected`) always return `Err`.
    pub strict: bool,
}

impl Default for VarExpandOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_VAR_EXPAND_DEPTH,
            strict: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum VarSlot {
    Set(String, String),
    Flat(String),
}

impl VarSlot {
    fn display_name(&self) -> String {
        match self {
            Self::Set(set, k) => format!("vars.{set}.{k}"),
            Self::Flat(k) => format!("vars.{k}"),
        }
    }

    fn read<'a>(&self, vars_obj: &'a serde_json::Map<String, Value>) -> Option<&'a Value> {
        match self {
            Self::Set(set, k) => vars_obj
                .get(set)
                .and_then(Value::as_object)
                .and_then(|m| m.get(k)),
            Self::Flat(k) => vars_obj.get(k),
        }
    }

    fn write(&self, vars_obj: &mut serde_json::Map<String, Value>, value: Value) {
        match self {
            Self::Set(set, k) => {
                if let Some(m) = vars_obj.get_mut(set).and_then(Value::as_object_mut) {
                    m.insert(k.clone(), value);
                }
            }
            Self::Flat(k) => {
                vars_obj.insert(k.clone(), value);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum VarRef {
    Set(String, String),
    Flat(String),
    Env(String),
}

fn is_ident_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn is_ident_start(ch: char) -> bool {
    ch.is_alphabetic() || ch == '_'
}

/// Returns `true` when `text` contains at least one unescaped `${` sequence.
/// Escaped `$${` pairs are skipped.
#[must_use]
pub fn contains_unescaped_placeholder(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' {
            if bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Extracts all unescaped `${...}` inner expression slices from `text`.
fn extract_placeholder_exprs(text: &str) -> Vec<&str> {
    let mut exprs = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'$' {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            let mut in_quote: Option<u8> = None;
            let mut escaped = false;
            while j < bytes.len() && depth > 0 {
                let b = bytes[j];
                if let Some(q) = in_quote {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == q {
                        in_quote = None;
                    }
                    j += 1;
                    continue;
                }
                if b == b'\'' || b == b'"' {
                    in_quote = Some(b);
                } else if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        exprs.push(&text[start..j]);
                        i = j + 1;
                        break;
                    }
                }
                j += 1;
            }
            if depth > 0 {
                // Unclosed placeholder: push remaining slice so cycles/errors can still be seen.
                exprs.push(&text[start..]);
                break;
            }
            continue;
        }
        i += 1;
    }
    exprs
}

/// Parses direct `vars.*` and read-only `env.*` variable references inside a single `${...}`
/// expression, ignoring string literals and property accesses like `obj.vars.foo` or `obj.env.FOO`.
fn extract_var_refs_in_expr(expr: &str) -> Vec<VarRef> {
    let mut refs = Vec::new();
    let chars: Vec<(usize, char)> = expr.char_indices().collect();
    let mut idx = 0;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    while idx < chars.len() {
        let (_, ch) = chars[idx];
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            idx += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            in_quote = Some(ch);
            idx += 1;
            continue;
        }
        if !is_ident_start(ch) {
            idx += 1;
            continue;
        }

        // Ignore member access like `obj.vars.foo` or `obj.env.HOST`.
        let preceded_by_dot = idx > 0 && chars[idx - 1].1 == '.';
        let start_byte = chars[idx].0;
        let mut end_idx = idx + 1;
        while end_idx < chars.len() && is_ident_char(chars[end_idx].1) {
            end_idx += 1;
        }
        let end_byte = if end_idx < chars.len() {
            chars[end_idx].0
        } else {
            expr.len()
        };
        let head = &expr[start_byte..end_byte];

        if !preceded_by_dot && head == "vars" && end_idx < chars.len() && chars[end_idx].1 == '.' {
            let seg1_start = end_idx + 1;
            if seg1_start < chars.len() && is_ident_start(chars[seg1_start].1) {
                let mut seg1_end = seg1_start + 1;
                while seg1_end < chars.len() && is_ident_char(chars[seg1_end].1) {
                    seg1_end += 1;
                }
                let seg1_end_byte = if seg1_end < chars.len() {
                    chars[seg1_end].0
                } else {
                    expr.len()
                };
                let seg1 = &expr[chars[seg1_start].0..seg1_end_byte];

                if seg1_end < chars.len() && chars[seg1_end].1 == '.' {
                    let seg2_start = seg1_end + 1;
                    if seg2_start < chars.len() && is_ident_start(chars[seg2_start].1) {
                        let mut seg2_end = seg2_start + 1;
                        while seg2_end < chars.len() && is_ident_char(chars[seg2_end].1) {
                            seg2_end += 1;
                        }
                        let seg2_end_byte = if seg2_end < chars.len() {
                            chars[seg2_end].0
                        } else {
                            expr.len()
                        };
                        let seg2 = &expr[chars[seg2_start].0..seg2_end_byte];
                        refs.push(VarRef::Set(seg1.to_owned(), seg2.to_owned()));
                        idx = seg2_end;
                        continue;
                    }
                } else {
                    refs.push(VarRef::Flat(seg1.to_owned()));
                    idx = seg1_end;
                    continue;
                }
            }
        } else if !preceded_by_dot
            && head == "env"
            && end_idx < chars.len()
            && chars[end_idx].1 == '.'
        {
            let seg1_start = end_idx + 1;
            if seg1_start < chars.len() && is_ident_start(chars[seg1_start].1) {
                let mut seg1_end = seg1_start + 1;
                while seg1_end < chars.len() && is_ident_char(chars[seg1_end].1) {
                    seg1_end += 1;
                }
                let seg1_end_byte = if seg1_end < chars.len() {
                    chars[seg1_end].0
                } else {
                    expr.len()
                };
                let seg1 = &expr[chars[seg1_start].0..seg1_end_byte];
                refs.push(VarRef::Env(seg1.to_owned()));
                idx = seg1_end;
                continue;
            }
        }

        idx = end_idx;
    }

    refs
}

fn extract_var_refs(text: &str) -> Vec<VarRef> {
    let mut out = Vec::new();
    for expr in extract_placeholder_exprs(text) {
        out.extend(extract_var_refs_in_expr(expr));
    }
    out
}

fn resolve_ref_target(
    var_ref: &VarRef,
    vars_obj: &serde_json::Map<String, Value>,
    mirrored_globals: &BTreeSet<String>,
) -> Option<VarSlot> {
    match var_ref {
        VarRef::Set(set, k) => vars_obj
            .get(set)
            .and_then(Value::as_object)
            .and_then(|m| m.get(k))
            .map(|_| VarSlot::Set(set.clone(), k.clone())),
        VarRef::Flat(k) => {
            if mirrored_globals.contains(k) {
                return Some(VarSlot::Set("global".to_owned(), k.clone()));
            }
            if vars_obj.get(k).is_some_and(|v| !v.is_object()) {
                return Some(VarSlot::Flat(k.clone()));
            }
            if vars_obj
                .get("global")
                .and_then(Value::as_object)
                .is_some_and(|m| m.contains_key(k))
            {
                return Some(VarSlot::Set("global".to_owned(), k.clone()));
            }
            None
        }
        // `env.*` is strictly read-only from top-level `context["env"]`: never copied into
        // `vars` and never short-circuited so filters like `default(...)` keep working.
        VarRef::Env(_) => None,
    }
}

fn collect_active_slots(
    vars_obj: &serde_json::Map<String, Value>,
) -> (Vec<VarSlot>, BTreeSet<String>) {
    let mut mirrored_globals = BTreeSet::new();
    let global_map = vars_obj.get("global").and_then(Value::as_object);

    if let Some(gmap) = global_map {
        for (k, gval) in gmap {
            if vars_obj
                .get(k)
                .is_some_and(|fval| !fval.is_object() && fval == gval)
            {
                mirrored_globals.insert(k.clone());
            }
        }
    }

    let mut slots = Vec::new();
    for (k, v) in vars_obj {
        if let Some(set_map) = v.as_object() {
            for var_key in set_map.keys() {
                slots.push(VarSlot::Set(k.clone(), var_key.clone()));
            }
        } else if !mirrored_globals.contains(k) {
            slots.push(VarSlot::Flat(k.clone()));
        }
    }

    (slots, mirrored_globals)
}

fn detect_var_cycle(
    slots: &[VarSlot],
    vars_obj: &serde_json::Map<String, Value>,
    mirrored_globals: &BTreeSet<String>,
) -> Result<(), BilingualError> {
    let mut adjacency: BTreeMap<VarSlot, Vec<VarSlot>> = BTreeMap::new();
    for slot in slots {
        let Some(text) = slot.read(vars_obj).and_then(Value::as_str) else {
            continue;
        };
        if !contains_unescaped_placeholder(text) {
            continue;
        }
        let mut deps = Vec::new();
        for var_ref in extract_var_refs(text) {
            if let Some(target) = resolve_ref_target(&var_ref, vars_obj, mirrored_globals) {
                deps.push(target);
            }
        }
        adjacency.insert(slot.clone(), deps);
    }

    let mut visited = BTreeSet::new();
    let mut in_stack = BTreeSet::new();
    let mut stack = Vec::new();

    for slot in slots {
        if visited.contains(slot) {
            continue;
        }
        dfs_cycle(
            slot,
            &adjacency,
            &mut visited,
            &mut in_stack,
            &mut stack,
        )?;
    }
    Ok(())
}

fn dfs_cycle(
    node: &VarSlot,
    adjacency: &BTreeMap<VarSlot, Vec<VarSlot>>,
    visited: &mut BTreeSet<VarSlot>,
    in_stack: &mut BTreeSet<VarSlot>,
    stack: &mut Vec<VarSlot>,
) -> Result<(), BilingualError> {
    visited.insert(node.clone());
    in_stack.insert(node.clone());
    stack.push(node.clone());

    if let Some(neighbors) = adjacency.get(node) {
        for next in neighbors {
            if in_stack.contains(next) {
                let start = stack.iter().position(|s| s == next).unwrap_or(0);
                let mut chain: Vec<String> = stack[start..].iter().map(VarSlot::display_name).collect();
                chain.push(next.display_name());
                return Err(BilingualError::template_var_cycle(chain.join(" -> ")));
            }
            if !visited.contains(next) {
                dfs_cycle(next, adjacency, visited, in_stack, stack)?;
            }
        }
    }

    stack.pop();
    in_stack.remove(node);
    Ok(())
}

fn slot_has_unescaped_template(slot: &VarSlot, vars_obj: &serde_json::Map<String, Value>) -> bool {
    slot.read(vars_obj)
        .and_then(Value::as_str)
        .is_some_and(contains_unescaped_placeholder)
}

/// Expands `${...}` expressions inside `context["vars"]` (including dynamic `vars.<set_slug>.*`
/// and internal flat `vars.*`) with read-only access to top-level `context["env"]`, cycle
/// detection, and a bounded round limit.
///
/// # Errors
///
/// - Returns `"template.var_cycle_detected"` whenever a self-reference or mutual reference cycle exists.
/// - Returns underlying [`BilingualError`]s when `options.strict` is `true`, or for non-`undefined_variable`
///   evaluation errors.
pub fn expand_context_vars(
    engine: &mut TemplateEngine,
    context: &Value,
    options: VarExpandOptions,
) -> Result<Value, BilingualError> {
    let mut expanded = context.clone();
    let Some(vars_obj) = expanded.get("vars").and_then(Value::as_object) else {
        return Ok(expanded);
    };

    let (slots, mirrored_globals) = collect_active_slots(vars_obj);
    detect_var_cycle(&slots, vars_obj, &mirrored_globals)?;

    if options.max_depth == 0 {
        return Ok(expanded);
    }

    let mut frozen_slots: BTreeSet<VarSlot> = BTreeSet::new();

    for _round in 0..options.max_depth {
        let Some(vars_snapshot) = expanded.get("vars").and_then(Value::as_object) else {
            break;
        };

        // Select leaf-ready slots whose referenced targets no longer contain unescaped `${...}`.
        let mut ready: Vec<(VarSlot, String)> = Vec::new();
        for slot in &slots {
            if frozen_slots.contains(slot) {
                continue;
            }
            let Some(text) = slot.read(vars_snapshot).and_then(Value::as_str) else {
                continue;
            };
            if !contains_unescaped_placeholder(text) {
                continue;
            }
            let deps_pending = extract_var_refs(text).into_iter().any(|var_ref| {
                resolve_ref_target(&var_ref, vars_snapshot, &mirrored_globals)
                    .is_some_and(|target| slot_has_unescaped_template(&target, vars_snapshot))
            });
            if !deps_pending {
                ready.push((slot.clone(), text.to_owned()));
            }
        }

        if ready.is_empty() {
            break;
        }

        let round_ctx = expanded.clone();
        let mut updates: Vec<(VarSlot, Value)> = Vec::new();
        let mut changed = false;

        for (slot, raw_text) in ready {
            match engine.render_string(&raw_text, &round_ctx) {
                Ok(rendered) => {
                    if rendered.as_str() != Some(raw_text.as_str()) {
                        changed = true;
                    }
                    updates.push((slot, rendered));
                }
                Err(err) => {
                    if options.strict || err.code != "template.undefined_variable" {
                        return Err(err);
                    }
                    frozen_slots.insert(slot);
                }
            }
        }

        if let Some(vars_mut) = expanded.get_mut("vars").and_then(Value::as_object_mut) {
            for (slot, val) in updates {
                if let VarSlot::Set(ref set, ref key) = slot {
                    if set == "global" && mirrored_globals.contains(key) {
                        vars_mut.insert(key.clone(), val.clone());
                    }
                }
                slot.write(vars_mut, val);
            }

            // Re-check for newly introduced cycles (e.g. from dynamic expressions).
            detect_var_cycle(&slots, vars_mut, &mirrored_globals)?;
        }

        if !changed {
            break;
        }
    }

    Ok(expanded)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn expands_faker_and_single_hop_var_references() {
        let mut engine = TemplateEngine::new().with_seed(42);
        let ctx = json!({
            "vars": {
                "token": "${faker.uuid()}",
                "greeting": "hi-${vars.global.name}",
                "global": {
                    "token": "${faker.uuid()}",
                    "name": "Alice",
                    "token_copy": "${vars.global.token}"
                }
            }
        });

        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        let token = expanded["vars"]["global"]["token"].as_str().unwrap();
        assert!(!token.contains("${") && token.len() == 36);
        assert_eq!(expanded["vars"]["token"], json!(token));
        assert_eq!(expanded["vars"]["global"]["token_copy"], json!(token));
        assert_eq!(expanded["vars"]["greeting"], json!("hi-Alice"));
    }

    #[test]
    fn expands_up_to_three_hops_and_stops_at_depth_limit() {
        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "vars": {
                "global": {
                    "d0": "base",
                    "d1": "${vars.global.d0}-1",
                    "d2": "${vars.global.d1}-2",
                    "d3": "${vars.global.d2}-3",
                    "d4": "${vars.global.d3}-4"
                }
            }
        });

        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        assert_eq!(expanded["vars"]["global"]["d1"], json!("base-1"));
        assert_eq!(expanded["vars"]["global"]["d2"], json!("base-1-2"));
        assert_eq!(expanded["vars"]["global"]["d3"], json!("base-1-2-3"));
        assert_eq!(expanded["vars"]["global"]["d4"], json!("${vars.global.d3}-4"));
    }

    #[test]
    fn detects_self_and_mutual_cycles() {
        let mut engine = TemplateEngine::new();
        let self_cycle = json!({
            "vars": {
                "global": {
                    "a": "${vars.global.a}"
                }
            }
        });
        let err = expand_context_vars(&mut engine, &self_cycle, VarExpandOptions::default())
            .expect_err("self cycle must error");
        assert_eq!(err.code, "template.var_cycle_detected");
        assert!(err.zh.contains("vars.global.a"));
        assert!(err.en.contains("vars.global.a"));

        let mutual_cycle = json!({
            "vars": {
                "global": {
                    "a": "${vars.global.b}",
                    "b": "${vars.global.a}"
                }
            }
        });
        let err2 = expand_context_vars(&mut engine, &mutual_cycle, VarExpandOptions::default())
            .expect_err("mutual cycle must error");
        assert_eq!(err2.code, "template.var_cycle_detected");

        let mirror_cycle = json!({
            "vars": {
                "a": "${vars.global.a}",
                "global": {
                    "a": "${vars.global.a}"
                }
            }
        });
        let err3 = expand_context_vars(&mut engine, &mirror_cycle, VarExpandOptions::default())
            .expect_err("mirror cycle must error");
        assert_eq!(err3.code, "template.var_cycle_detected");
    }

    #[test]
    fn preserves_escaped_placeholders_and_ignores_unrelated_undefined_in_non_strict_mode() {
        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "vars": {
                "global": {
                    "escaped": "$${vars.global.base}",
                    "base": "ok",
                    "uses_base": "${vars.global.base}!",
                    "uses_request": "${request.headers.x_token}",
                    "uses_request_derived": "Bearer ${vars.global.uses_request}",
                    "literal_quote": "${'vars.global.literal_quote'}"
                }
            }
        });

        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        assert_eq!(expanded["vars"]["global"]["escaped"], json!("$${vars.global.base}"));
        assert_eq!(expanded["vars"]["global"]["uses_base"], json!("ok!"));
        assert_eq!(
            expanded["vars"]["global"]["uses_request"],
            json!("${request.headers.x_token}")
        );
        assert_eq!(
            expanded["vars"]["global"]["uses_request_derived"],
            json!("Bearer ${vars.global.uses_request}")
        );
        assert_eq!(
            expanded["vars"]["global"]["literal_quote"],
            json!("vars.global.literal_quote")
        );

        let strict_err = expand_context_vars(
            &mut engine,
            &ctx,
            VarExpandOptions {
                max_depth: DEFAULT_MAX_VAR_EXPAND_DEPTH,
                strict: true,
            },
        )
        .expect_err("strict mode must fail on undefined runtime field");
        assert_eq!(strict_err.code, "template.undefined_variable");
    }

    #[test]
    fn preserves_native_json_types_on_single_expression_values() {
        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "vars": {
                "global": {
                    "num": "${1 + 2}",
                    "flag": "${true}"
                }
            }
        });
        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        assert_eq!(expanded["vars"]["global"]["num"], json!(3));
        assert_eq!(expanded["vars"]["global"]["flag"], json!(true));
    }

    #[test]
    fn cross_set_var_expand_cycle_and_env_ref() {
        assert_eq!(
            extract_var_refs("${env.HOST}/${vars.b.path}"),
            vec![
                VarRef::Env("HOST".to_owned()),
                VarRef::Set("b".to_owned(), "path".to_owned()),
            ]
        );
        assert!(extract_var_refs("${'env.HOST'}-${obj.env.HOST}").is_empty());

        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "env": {
                "HOST": "https://api.example.com"
            },
            "vars": {
                "a": {
                    "url": "${env.HOST}/${vars.b.path}",
                    "fallback": "${env.MISSING | default('fb')}"
                },
                "b": {
                    "path": "v1/${vars.c.resource}"
                },
                "c": {
                    "resource": "orders"
                }
            }
        });

        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        assert_eq!(
            expanded["vars"]["a"]["url"],
            json!("https://api.example.com/v1/orders")
        );
        assert_eq!(expanded["vars"]["a"]["fallback"], json!("fb"));
        assert_eq!(expanded["vars"]["b"]["path"], json!("v1/orders"));
        assert_eq!(expanded["env"], json!({ "HOST": "https://api.example.com" }));
        assert!(expanded["vars"].get("env").is_none());
        assert!(expanded["vars"].get("HOST").is_none());

        let cross_cycle = json!({
            "vars": {
                "a": {
                    "x": "${vars.b.y}"
                },
                "b": {
                    "y": "${vars.a.x}"
                }
            }
        });
        let err = expand_context_vars(&mut engine, &cross_cycle, VarExpandOptions::default())
            .expect_err("cross-set mutual cycle must return template.var_cycle_detected");
        assert_eq!(err.code, "template.var_cycle_detected");
        assert!(err.zh.contains("vars.a.x"), "zh={}", err.zh);
        assert!(err.zh.contains("vars.b.y"), "zh={}", err.zh);
        assert!(err.en.contains("vars.a.x"), "en={}", err.en);
        assert!(err.en.contains("vars.b.y"), "en={}", err.en);
    }

    #[test]
    fn default_three_wave_limit_and_non_recursive_env_expansion() {
        assert_eq!(DEFAULT_MAX_VAR_EXPAND_DEPTH, 3);
        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "env": {
                "RAW_ENV": "${env.NESTED}",
                "NESTED": "should-not-expand"
            },
            "vars": {
                "global": {
                    "d0": "base",
                    "d1": "${vars.global.d0}-1",
                    "d2": "${vars.global.d1}-2",
                    "d3": "${vars.global.d2}-3",
                    "d4": "${vars.global.d3}-4",
                    "from_env": "${env.RAW_ENV}"
                }
            }
        });
        let expanded = expand_context_vars(&mut engine, &ctx, VarExpandOptions::default()).unwrap();
        assert_eq!(expanded["vars"]["global"]["d3"], json!("base-1-2-3"));
        assert_eq!(expanded["vars"]["global"]["d4"], json!("${vars.global.d3}-4"));
        // `env` entries themselves are never recursively expanded in place.
        assert_eq!(expanded["env"]["RAW_ENV"], json!("${env.NESTED}"));
        assert_eq!(expanded["env"]["NESTED"], json!("should-not-expand"));
    }
}
