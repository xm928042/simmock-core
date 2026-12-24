//! JSON AST directive evaluation (`$set`, `$if`, `$switch`, `$raw`, `${repeat(...)}`),
//! typo/homoglyph diagnostics, and `RenderBudget` enforcement.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use minijinja::value::{Enumerator, Object, ObjectRepr, Value};
use serde_json::{Map, Value as JsonValue};

use crate::budget::RenderBudget;
use crate::error::BilingualError;
use crate::sandbox::{context_to_jinja, json_to_jinja, SandboxEvaluator};

const JSON_SCHEMA_EXEMPT_KEYS: &[&str] = &[
    "$id",
    "$schema",
    "$ref",
    "$defs",
    "$definitions",
    "$comment",
    "$anchor",
    "$dynamicRef",
    "$vocabulary",
    "$dynamicAnchor",
];

const KNOWN_OBJECT_DIRECTIVES: &[&str] = &[
    "$set", "$if", "$then", "$else", "$switch", "$default", "$raw",
];

const TYPO_CANDIDATE_DIRECTIVES: &[&str] = &[
    "$set", "$if", "$then", "$else", "$switch", "$default", "$raw", "$repeat",
];

#[derive(Debug, Clone)]
struct ScopeLayer {
    parent: Option<Arc<ScopeLayer>>,
    bindings: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
struct TemplateScope {
    base_is_map: bool,
    base: Value,
    top: Option<Arc<ScopeLayer>>,
}

impl TemplateScope {
    fn from_json(context: &JsonValue) -> Self {
        match context {
            JsonValue::Object(_) => Self {
                base_is_map: true,
                base: context_to_jinja(context),
                top: None,
            },
            JsonValue::Null => Self {
                base_is_map: true,
                base: json_to_jinja(&JsonValue::Object(Map::new())),
                top: None,
            },
            other => Self {
                base_is_map: false,
                base: json_to_jinja(other),
                top: None,
            },
        }
    }

    fn with_layer(&self, bindings: BTreeMap<String, Value>) -> Self {
        Self {
            base_is_map: self.base_is_map,
            base: self.base.clone(),
            top: Some(Arc::new(ScopeLayer {
                parent: self.top.clone(),
                bindings,
            })),
        }
    }

    fn to_jinja_value(&self) -> Value {
        if !self.base_is_map && self.top.is_none() {
            self.base.clone()
        } else {
            Value::from_object(self.clone())
        }
    }

    fn lookup(&self, key: &str) -> Option<Value> {
        let mut cursor = self.top.as_ref();
        while let Some(layer) = cursor {
            if let Some(found) = layer.bindings.get(key) {
                return Some(found.clone());
            }
            cursor = layer.parent.as_ref();
        }
        if self.base_is_map {
            if let Ok(found) = self.base.get_item(&Value::from(key)) {
                if !found.is_undefined() {
                    return Some(found);
                }
            }
        }
        None
    }

    fn collect_visible_pairs(&self) -> Vec<(Value, Value)> {
        let mut seen = BTreeSet::new();
        let mut layers = Vec::new();
        let mut cursor = self.top.as_ref();
        while let Some(layer) = cursor {
            layers.push(layer);
            cursor = layer.parent.as_ref();
        }

        let mut merged = BTreeMap::new();
        if self.base_is_map {
            if let Ok(iter) = self.base.try_iter() {
                for key in iter {
                    if let Some(k) = key.as_str() {
                        if let Ok(val) = self.base.get_item(&key) {
                            merged.insert(k.to_owned(), val);
                            seen.insert(k.to_owned());
                        }
                    }
                }
            }
        }

        for layer in layers.into_iter().rev() {
            for (k, v) in &layer.bindings {
                merged.insert(k.clone(), v.clone());
                seen.insert(k.clone());
            }
        }

        merged
            .into_iter()
            .filter(|(k, _)| seen.contains(k))
            .map(|(k, v)| (Value::from(k), v))
            .collect()
    }
}

impl Object for TemplateScope {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get_value_by_str(key.as_str()?)
    }

    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        self.lookup(key)
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        let pairs = self.collect_visible_pairs();
        Enumerator::KeyValueIter(Box::new(pairs.into_iter()))
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        if self.top.is_none() && self.base_is_map {
            self.base.len()
        } else {
            None
        }
    }
}

struct BudgetTracker {
    budget: RenderBudget,
    started_at: Instant,
    used_bytes: usize,
}

impl BudgetTracker {
    fn new(budget: RenderBudget) -> Self {
        Self {
            budget,
            started_at: Instant::now(),
            used_bytes: 0,
        }
    }

    fn deadline(&self) -> Instant {
        self.started_at
            .checked_add(Duration::from_millis(self.budget.timeout_ms))
            .unwrap_or_else(Instant::now)
    }

    fn check_timeout(&self) -> Result<(), BilingualError> {
        if self.budget.timeout_ms == 0
            || self.started_at.elapsed() >= Duration::from_millis(self.budget.timeout_ms)
        {
            return Err(budget_timeout_error(self.budget.timeout_ms));
        }
        Ok(())
    }

    fn check_depth(&self, depth: usize) -> Result<(), BilingualError> {
        if depth > self.budget.max_depth {
            return Err(BilingualError::template_budget_exceeded(
                format!(
                    "模板 AST 嵌套深度 {depth} 超出最大深度限制 {}",
                    self.budget.max_depth
                ),
                format!(
                    "Template AST nesting depth ({depth}) exceeds max_depth ({})",
                    self.budget.max_depth
                ),
            ));
        }
        Ok(())
    }

    fn add_bytes(&mut self, bytes: usize) -> Result<(), BilingualError> {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        if self.used_bytes > self.budget.max_output_bytes {
            return Err(budget_bytes_error(self.budget.max_output_bytes));
        }
        Ok(())
    }
}

fn budget_timeout_error(timeout_ms: u64) -> BilingualError {
    BilingualError::template_budget_exceeded(
        format!("模板渲染超时（超过 {timeout_ms} ms 预算）"),
        format!("Template rendering timed out (exceeded {timeout_ms} ms budget)"),
    )
}

fn budget_bytes_error(max_output_bytes: usize) -> BilingualError {
    BilingualError::template_budget_exceeded(
        format!("模板渲染输出大小超过最大字节预算（{max_output_bytes} 字节）"),
        format!("Template output size exceeds max_output_bytes budget ({max_output_bytes} bytes)"),
    )
}

struct ByteCounter {
    count: usize,
    limit: usize,
}

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.count = self.count.saturating_add(buf.len());
        if self.count > self.limit {
            return Err(io::Error::other("output byte budget exceeded"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_json_bytes_within_limit(
    value: &JsonValue,
    limit: usize,
) -> Result<usize, BilingualError> {
    let mut counter = ByteCounter { count: 0, limit };
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => Ok(counter.count),
        Err(_) => Err(budget_bytes_error(limit)),
    }
}

fn min_json_bytes(val: &JsonValue) -> usize {
    match val {
        JsonValue::Null | JsonValue::Bool(true) => 4,
        JsonValue::Bool(false) => 5,
        JsonValue::Number(n) => n.to_string().len(),
        JsonValue::String(s) => s.len().saturating_add(2),
        JsonValue::Array(arr) => {
            let mut total: usize = 2;
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    total = total.saturating_add(1);
                }
                total = total.saturating_add(min_json_bytes(item));
            }
            total
        }
        JsonValue::Object(map) => {
            let mut total: usize = 2;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    total = total.saturating_add(1);
                }
                total = total
                    .saturating_add(k.len())
                    .saturating_add(3)
                    .saturating_add(min_json_bytes(v));
            }
            total
        }
    }
}

/// Evaluates a JSON AST template node against `context` using `evaluator` and `budget`.
///
/// # Errors
///
/// Returns [`BilingualError`] on directive errors, sandbox violations, undefined variables,
/// or [`RenderBudget`] exhaustion.
pub fn evaluate_json_ast(
    evaluator: &SandboxEvaluator,
    template: &JsonValue,
    context: &JsonValue,
    budget: RenderBudget,
) -> Result<JsonValue, BilingualError> {
    let mut tracker = BudgetTracker::new(budget);
    tracker.check_timeout()?;
    let scope = TemplateScope::from_json(context);
    let rendered = eval_node(evaluator, template, &scope, 1, &mut tracker)?;
    tracker.check_timeout()?;
    measure_json_bytes_within_limit(&rendered, budget.max_output_bytes)?;
    Ok(rendered)
}

/// Evaluates a string template under the provided [`RenderBudget`].
///
/// # Errors
///
/// Returns [`BilingualError`] on syntax errors, undefined variables, or budget exhaustion.
pub fn evaluate_string_with_budget(
    evaluator: &SandboxEvaluator,
    template: &str,
    context: &JsonValue,
    budget: RenderBudget,
) -> Result<JsonValue, BilingualError> {
    let tracker = BudgetTracker::new(budget);
    tracker.check_timeout()?;
    let jinja_ctx = crate::sandbox::context_to_jinja(context);
    let rendered = evaluator.eval_string_template_with_jinja_ctx_budget(
        template,
        &jinja_ctx,
        tracker.deadline(),
        budget.timeout_ms,
        budget.max_output_bytes,
    )?;
    tracker.check_timeout()?;
    measure_json_bytes_within_limit(&rendered, budget.max_output_bytes)?;
    Ok(rendered)
}

/// Evaluates a string template to plain text under the provided [`RenderBudget`].
///
/// # Errors
///
/// Returns [`BilingualError`] on syntax errors, undefined variables, or budget exhaustion.
pub fn evaluate_text_with_budget(
    evaluator: &SandboxEvaluator,
    template: &str,
    context: &JsonValue,
    budget: RenderBudget,
) -> Result<String, BilingualError> {
    let tracker = BudgetTracker::new(budget);
    tracker.check_timeout()?;
    let jinja_ctx = crate::sandbox::context_to_jinja(context);
    let rendered = evaluator.eval_string_template_with_jinja_ctx_budget(
        template,
        &jinja_ctx,
        tracker.deadline(),
        budget.timeout_ms,
        budget.max_output_bytes,
    )?;
    tracker.check_timeout()?;
    let text = match rendered {
        JsonValue::String(s) => s,
        other => other.to_string(),
    };
    if text.len() > budget.max_output_bytes {
        return Err(budget_bytes_error(budget.max_output_bytes));
    }
    Ok(text)
}

fn eval_node(
    evaluator: &SandboxEvaluator,
    node: &JsonValue,
    scope: &TemplateScope,
    depth: usize,
    tracker: &mut BudgetTracker,
) -> Result<JsonValue, BilingualError> {
    tracker.check_timeout()?;
    tracker.check_depth(depth)?;

    match node {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {
            tracker.add_bytes(min_json_bytes(node))?;
            Ok(node.clone())
        }
        JsonValue::String(s) => {
            let ctx = scope.to_jinja_value();
            let remaining_bytes = tracker
                .budget
                .max_output_bytes
                .saturating_sub(tracker.used_bytes);
            let rendered = evaluator.eval_string_template_with_jinja_ctx_budget(
                s,
                &ctx,
                tracker.deadline(),
                tracker.budget.timeout_ms,
                remaining_bytes,
            )?;
            tracker.check_timeout()?;
            tracker.add_bytes(min_json_bytes(&rendered))?;
            Ok(rendered)
        }
        JsonValue::Array(items) => eval_array(evaluator, items, scope, depth, tracker),
        JsonValue::Object(map) => eval_object(evaluator, map, scope, depth, tracker),
    }
}

fn eval_object(
    evaluator: &SandboxEvaluator,
    map: &Map<String, JsonValue>,
    scope: &TemplateScope,
    depth: usize,
    tracker: &mut BudgetTracker,
) -> Result<JsonValue, BilingualError> {
    validate_object_directive_keys(map)?;

    if let Some(raw_val) = map.get("$raw") {
        tracker.check_timeout()?;
        let remaining = tracker
            .budget
            .max_output_bytes
            .saturating_sub(tracker.used_bytes);
        let size = measure_json_bytes_within_limit(raw_val, remaining)?;
        tracker.add_bytes(size)?;
        return Ok(raw_val.clone());
    }

    if map.contains_key("$if") && map.contains_key("$switch") {
        return Err(BilingualError::template_invalid_argument(
            "$if",
            "不能在同一对象中同时使用 `$if` 和 `$switch`",
            "cannot combine `$if` and `$switch` in the same object",
        ));
    }
    if (map.contains_key("$then") || map.contains_key("$else")) && !map.contains_key("$if") {
        return Err(BilingualError::template_invalid_argument(
            "$then",
            "`$then`/`$else` 必须与 `$if` 配合使用",
            "`$then`/`$else` must be used together with `$if`",
        ));
    }
    if map.contains_key("$default") && !map.contains_key("$switch") {
        return Err(BilingualError::template_invalid_argument(
            "$default",
            "`$default` 必须与 `$switch` 配合使用",
            "`$default` must be used together with `$switch`",
        ));
    }

    let effective_scope: Cow<'_, TemplateScope> = if let Some(set_val) = map.get("$set") {
        let Some(set_map) = set_val.as_object() else {
            return Err(BilingualError::template_invalid_argument(
                "$set",
                "`$set` 的值必须为 JSON 对象",
                "`$set` value must be a JSON object",
            ));
        };
        let mut local_bindings = BTreeMap::new();
        let saved_bytes = tracker.used_bytes;
        tracker.used_bytes = 0;

        let set_result: Result<(), BilingualError> = (|| {
            for (var_name, expr_node) in set_map {
                tracker.check_timeout()?;
                if var_name.is_empty() {
                    return Err(BilingualError::template_invalid_argument(
                        "$set",
                        "`$set` 变量名不能为空",
                        "`$set` variable name must not be empty",
                    ));
                }
                let step_scope = scope.with_layer(local_bindings.clone());
                let evaluated = eval_node(evaluator, expr_node, &step_scope, depth + 1, tracker)?;
                local_bindings.insert(var_name.clone(), json_to_jinja(&evaluated));
            }
            Ok(())
        })();

        tracker.used_bytes = saved_bytes;
        set_result?;
        Cow::Owned(scope.with_layer(local_bindings))
    } else {
        Cow::Borrowed(scope)
    };

    if let Some(cond_node) = map.get("$if") {
        let Some(then_node) = map.get("$then") else {
            return Err(BilingualError::template_invalid_argument(
                "$if",
                "缺少 `$then` 分支",
                "missing `$then` branch",
            ));
        };
        let saved_bytes = tracker.used_bytes;
        tracker.used_bytes = 0;
        let cond_res = eval_node(evaluator, cond_node, &effective_scope, depth + 1, tracker);
        tracker.used_bytes = saved_bytes;
        let cond_val = cond_res?;

        if json_to_jinja(&cond_val).is_true() {
            return eval_node(evaluator, then_node, &effective_scope, depth + 1, tracker);
        }
        if let Some(else_node) = map.get("$else") {
            return eval_node(evaluator, else_node, &effective_scope, depth + 1, tracker);
        }
        tracker.add_bytes(4)?;
        return Ok(JsonValue::Null);
    }

    if let Some(switch_node) = map.get("$switch") {
        let Some(cases_val) = map.get("cases") else {
            return Err(BilingualError::template_invalid_argument(
                "$switch",
                "缺少 `cases` 分支映射",
                "missing `cases` object",
            ));
        };
        let Some(cases_map) = cases_val.as_object() else {
            return Err(BilingualError::template_invalid_argument(
                "$switch",
                "`cases` 必须为 JSON 对象",
                "`cases` must be a JSON object",
            ));
        };

        let saved_bytes = tracker.used_bytes;
        tracker.used_bytes = 0;
        let switch_res = eval_node(evaluator, switch_node, &effective_scope, depth + 1, tracker);
        tracker.used_bytes = saved_bytes;
        let switch_val = switch_res?;

        let case_key = match switch_val {
            JsonValue::String(s) => s,
            JsonValue::Bool(b) => b.to_string(),
            JsonValue::Number(n) => n.to_string(),
            JsonValue::Null => "null".to_owned(),
            JsonValue::Array(_) | JsonValue::Object(_) => {
                return Err(BilingualError::template_invalid_argument(
                    "$switch",
                    "`$switch` 条件必须求值为标量值",
                    "`$switch` expression must evaluate to a scalar value",
                ));
            }
        };

        if let Some(branch) = cases_map.get(&case_key) {
            return eval_node(evaluator, branch, &effective_scope, depth + 1, tracker);
        }
        if let Some(default_branch) = map.get("$default") {
            return eval_node(
                evaluator,
                default_branch,
                &effective_scope,
                depth + 1,
                tracker,
            );
        }
        tracker.add_bytes(4)?;
        return Ok(JsonValue::Null);
    }

    tracker.add_bytes(2)?;
    let mut out = Map::with_capacity(map.len());
    let mut emitted_idx = 0usize;
    for (k, v) in map {
        if k == "$set" {
            continue;
        }
        tracker.check_timeout()?;
        let out_key = if k.contains("${") || k.contains("$${") {
            let ctx = scope.to_jinja_value();
            let remaining_bytes = tracker
                .budget
                .max_output_bytes
                .saturating_sub(tracker.used_bytes);
            let rendered_k = evaluator.eval_string_template_with_jinja_ctx_budget(
                k,
                &ctx,
                tracker.deadline(),
                tracker.budget.timeout_ms,
                remaining_bytes,
            )?;
            tracker.check_timeout()?;
            match rendered_k {
                JsonValue::String(s) => s,
                JsonValue::Null => "null".to_owned(),
                JsonValue::Bool(b) => b.to_string(),
                JsonValue::Number(n) => n.to_string(),
                other => other.to_string(),
            }
        } else {
            k.clone()
        };
        let structural = out_key
            .len()
            .saturating_add(3)
            .saturating_add(usize::from(emitted_idx > 0));
        tracker.add_bytes(structural)?;
        let rendered_v = eval_node(evaluator, v, &effective_scope, depth + 1, tracker)?;
        out.insert(out_key, rendered_v);
        emitted_idx += 1;
    }

    Ok(JsonValue::Object(out))
}

fn validate_object_directive_keys(map: &Map<String, JsonValue>) -> Result<(), BilingualError> {
    for key in map.keys() {
        if !key.starts_with('$') {
            continue;
        }
        if key.starts_with("${") || key.starts_with("$${") {
            continue;
        }
        if key == "$repeat" {
            return Err(BilingualError::template_directive_repeat_object_key());
        }
        if JSON_SCHEMA_EXEMPT_KEYS.contains(&key.as_str())
            || KNOWN_OBJECT_DIRECTIVES.contains(&key.as_str())
        {
            continue;
        }
        if !key.is_ascii() {
            return Err(BilingualError::template_directive_homoglyph(key));
        }
        if let Some(suggestion) = suggest_directive_typo(key) {
            return Err(BilingualError::template_directive_typo(key, suggestion));
        }
        return Err(BilingualError::template_unknown_directive(key));
    }
    Ok(())
}

fn suggest_directive_typo(key: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for &candidate in TYPO_CANDIDATE_DIRECTIVES {
        let dist = levenshtein_ascii(key, candidate);
        if dist <= 2 {
            // Guard very short unknown keys like "$xy" from spuriously matching "$if" unless
            // they share at least one character after '$'.
            if dist == 2
                && key.len() <= 3
                && !key[1..].bytes().any(|b| candidate.as_bytes()[1..].contains(&b))
            {
                continue;
            }
            match best {
                Some((best_dist, _)) if dist >= best_dist => {}
                _ => best = Some((dist, candidate)),
            }
        }
    }
    best.map(|(_, s)| s)
}

fn levenshtein_ascii(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let n = b_bytes.len();
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];

    for (i, &ac) in a_bytes.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_bytes.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

struct ParsedRepeatCall<'a> {
    target_expr: &'a str,
    as_expr: Option<&'a str>,
    index_expr: Option<&'a str>,
}

fn eval_array(
    evaluator: &SandboxEvaluator,
    items: &[JsonValue],
    scope: &TemplateScope,
    depth: usize,
    tracker: &mut BudgetTracker,
) -> Result<JsonValue, BilingualError> {
    if let Some(JsonValue::String(head)) = items.first() {
        if let Some(parsed) = parse_array_head_repeat(head)? {
            if items.len() != 2 {
                return Err(BilingualError::template_invalid_argument(
                    "repeat",
                    "repeat 数组指令必须恰好包含 2 个元素：[repeat(...), item_template]",
                    "repeat array directive must contain exactly 2 elements: [repeat(...), item_template]",
                ));
            }
            return eval_repeat_array(evaluator, &parsed, &items[1], scope, depth, tracker);
        }
    }

    tracker.add_bytes(2)?;
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        tracker.check_timeout()?;
        if idx > 0 {
            tracker.add_bytes(1)?;
        }
        out.push(eval_node(evaluator, item, scope, depth + 1, tracker)?);
    }
    Ok(JsonValue::Array(out))
}

fn eval_repeat_array(
    evaluator: &SandboxEvaluator,
    parsed: &ParsedRepeatCall<'_>,
    item_template: &JsonValue,
    scope: &TemplateScope,
    depth: usize,
    tracker: &mut BudgetTracker,
) -> Result<JsonValue, BilingualError> {
    let jinja_ctx = scope.to_jinja_value();
    let as_var = match parsed.as_expr {
        Some(expr) => Some(eval_repeat_var_name(evaluator, expr, &jinja_ctx, "as")?),
        None => None,
    };
    let index_var = match parsed.index_expr {
        Some(expr) => Some(eval_repeat_var_name(evaluator, expr, &jinja_ctx, "index")?),
        None => None,
    };

    let target_val = evaluator.eval_expression_with_jinja_ctx(parsed.target_expr, &jinja_ctx)?;
    let target_json = crate::sandbox::jinja_to_json(&target_val)?;
    tracker.check_timeout()?;

    match target_json {
        JsonValue::Number(num) => {
            let count = if let Some(i) = num.as_i64() {
                if i < 0 {
                    return Err(BilingualError::template_invalid_argument(
                        "repeat",
                        "repeat() 重复次数不能为负数",
                        "repeat() count must not be negative",
                    ));
                }
                usize::try_from(i).unwrap_or(usize::MAX)
            } else if let Some(u) = num.as_u64() {
                usize::try_from(u).unwrap_or(usize::MAX)
            } else {
                return Err(BilingualError::template_invalid_argument(
                    "repeat",
                    "repeat() 重复次数必须为非负整数",
                    "repeat() count must be a non-negative integer",
                ));
            };

            if count > tracker.budget.max_repeat_items {
                return Err(BilingualError::template_budget_exceeded(
                    format!(
                        "repeat({count}) 超出最大循环项数限制 {}",
                        tracker.budget.max_repeat_items
                    ),
                    format!(
                        "repeat({count}) exceeds max_repeat_items ({})",
                        tracker.budget.max_repeat_items
                    ),
                ));
            }

            tracker.add_bytes(2)?;
            if count == 0 {
                return Ok(JsonValue::Array(Vec::new()));
            }

            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                tracker.check_timeout()?;
                if i > 0 {
                    tracker.add_bytes(1)?;
                }
                let mut bindings = BTreeMap::new();
                bindings.insert("loop".to_owned(), build_loop_meta(i, count));
                if let Some(ref name) = index_var {
                    bindings.insert(name.clone(), Value::from(i as i64));
                }
                if let Some(ref name) = as_var {
                    bindings.insert(name.clone(), Value::from(i as i64));
                }
                let iter_scope = scope.with_layer(bindings);
                out.push(eval_node(
                    evaluator,
                    item_template,
                    &iter_scope,
                    depth + 1,
                    tracker,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        JsonValue::Array(elements) => {
            let len = elements.len();
            if len > tracker.budget.max_repeat_items {
                return Err(BilingualError::template_budget_exceeded(
                    format!(
                        "repeat() 集合长度 {len} 超出最大循环项数限制 {}",
                        tracker.budget.max_repeat_items
                    ),
                    format!(
                        "repeat() collection length ({len}) exceeds max_repeat_items ({})",
                        tracker.budget.max_repeat_items
                    ),
                ));
            }

            tracker.add_bytes(2)?;
            if len == 0 {
                return Ok(JsonValue::Array(Vec::new()));
            }

            let item_var_name = as_var.as_deref().unwrap_or("item");
            let mut out = Vec::with_capacity(len);
            for (i, elem) in elements.into_iter().enumerate() {
                tracker.check_timeout()?;
                if i > 0 {
                    tracker.add_bytes(1)?;
                }
                let mut bindings = BTreeMap::new();
                bindings.insert("loop".to_owned(), build_loop_meta(i, len));
                bindings.insert(item_var_name.to_owned(), json_to_jinja(&elem));
                if let Some(ref name) = index_var {
                    bindings.insert(name.clone(), Value::from(i as i64));
                }
                let iter_scope = scope.with_layer(bindings);
                out.push(eval_node(
                    evaluator,
                    item_template,
                    &iter_scope,
                    depth + 1,
                    tracker,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        _ => Err(BilingualError::template_invalid_argument(
            "repeat",
            "repeat() 第一个参数必须为非负整数或数组",
            "first argument to repeat() must be a non-negative integer or an array",
        )),
    }
}

fn eval_repeat_var_name(
    evaluator: &SandboxEvaluator,
    expr: &str,
    ctx: &Value,
    param_name: &str,
) -> Result<String, BilingualError> {
    let val = evaluator.eval_expression_with_jinja_ctx(expr, ctx)?;
    let json_val = crate::sandbox::jinja_to_json(&val)?;
    let Some(name) = json_val.as_str() else {
        return Err(BilingualError::template_invalid_argument(
            "repeat",
            format!("repeat() 参数 `{param_name}` 必须为非空字符串"),
            format!("repeat() parameter `{param_name}` must be a non-empty string"),
        ));
    };
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(BilingualError::template_invalid_argument(
            "repeat",
            format!("repeat() 参数 `{param_name}` 不能为空字符串"),
            format!("repeat() parameter `{param_name}` must not be empty"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_loop_meta(index: usize, length: usize) -> Value {
    let meta = serde_json::json!({
        "index": index,
        "index0": index,
        "index1": index + 1,
        "first": index == 0,
        "last": index + 1 == length,
        "length": length,
    });
    json_to_jinja(&meta)
}

fn parse_array_head_repeat(head: &str) -> Result<Option<ParsedRepeatCall<'_>>, BilingualError> {
    let trimmed = head.trim();
    if !trimmed.starts_with("${") {
        return Ok(None);
    }

    let Some(close_brace) = find_matching_brace(trimmed, 1)? else {
        return Ok(None);
    };
    if close_brace + 1 != trimmed.len() {
        return Ok(None);
    }

    let inner = trimmed[2..close_brace].trim();
    let Some(open_paren) = find_top_level_open_paren(inner) else {
        return Ok(None);
    };
    let fn_name = inner[..open_paren].trim();
    if !fn_name.eq_ignore_ascii_case("repeat") {
        return Ok(None);
    }
    if fn_name != "repeat" {
        return Err(BilingualError::template_unknown_directive(fn_name));
    }

    let close_paren = find_matching_paren(inner, open_paren)?;
    if !inner[close_paren + 1..].trim().is_empty() {
        return Err(BilingualError::template_syntax_error(
            "repeat() 表达式后存在无效的尾随内容",
            "Unexpected trailing tokens after repeat(...) expression",
        ));
    }

    let args_slice = &inner[open_paren + 1..close_paren];
    let parts = split_top_level_args(args_slice)?;
    if parts.is_empty() || parts[0].is_empty() {
        return Err(BilingualError::template_invalid_argument(
            "repeat",
            "repeat() 至少需要 1 个参数（次数或数组表达式）",
            "repeat() requires at least 1 argument (count or collection expression)",
        ));
    }

    let mut as_expr: Option<&str> = None;
    let mut index_expr: Option<&str> = None;
    for part in &parts[1..] {
        let Some(eq_idx) = find_top_level_assign(part) else {
            return Err(BilingualError::template_invalid_argument(
                "repeat",
                format!("无效的 repeat() 关键字参数 `{part}`，仅支持 `as='...'` 与 `index='...'`"),
                format!("invalid repeat() keyword argument `{part}`; only `as='...'` and `index='...'` are supported"),
            ));
        };
        let key = part[..eq_idx].trim();
        let val = part[eq_idx + 1..].trim();
        if val.is_empty() {
            return Err(BilingualError::template_invalid_argument(
                "repeat",
                format!("repeat() 参数 `{key}` 缺少值"),
                format!("repeat() parameter `{key}` is missing a value"),
            ));
        }
        match key {
            "as" => {
                if as_expr.is_some() {
                    return Err(BilingualError::template_invalid_argument(
                        "repeat",
                        "repeat() 重复指定了 `as` 参数",
                        "duplicate `as` parameter in repeat()",
                    ));
                }
                as_expr = Some(val);
            }
            "index" => {
                if index_expr.is_some() {
                    return Err(BilingualError::template_invalid_argument(
                        "repeat",
                        "repeat() 重复指定了 `index` 参数",
                        "duplicate `index` parameter in repeat()",
                    ));
                }
                index_expr = Some(val);
            }
            other => {
                return Err(BilingualError::template_invalid_argument(
                    "repeat",
                    format!("不支持的 repeat() 参数 `{other}`"),
                    format!("unsupported repeat() parameter `{other}`"),
                ));
            }
        }
    }

    Ok(Some(ParsedRepeatCall {
        target_expr: parts[0],
        as_expr,
        index_expr,
    }))
}

fn find_matching_brace(input: &str, open_brace_idx: usize) -> Result<Option<usize>, BilingualError> {
    let bytes = input.as_bytes();
    let mut pos = open_brace_idx + 1;
    let mut depth: usize = 1;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    while pos < bytes.len() {
        let b = bytes[pos];
        if let Some(quote) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Ok(Some(pos));
            }
        }
        pos += 1;
    }

    Err(BilingualError::template_syntax_error(
        "模板表达式缺少闭合的 `}`",
        "Unclosed `${...}` template expression: missing closing `}`",
    ))
}

fn find_top_level_open_paren(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(quote) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
        } else if b == b'(' {
            return Some(idx);
        }
    }
    None
}

fn find_matching_paren(input: &str, open_paren_idx: usize) -> Result<usize, BilingualError> {
    let bytes = input.as_bytes();
    let mut pos = open_paren_idx + 1;
    let mut paren_depth: usize = 1;
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    while pos < bytes.len() {
        let b = bytes[pos];
        if let Some(quote) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' => in_quote = Some(b),
                b'(' => paren_depth += 1,
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        if bracket_depth != 0 || brace_depth != 0 {
                            return Err(BilingualError::template_syntax_error(
                                "repeat() 参数中括号未正确闭合",
                                "Unbalanced brackets or braces inside repeat(...)",
                            ));
                        }
                        return Ok(pos);
                    }
                }
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'{' => brace_depth += 1,
                b'}' => brace_depth = brace_depth.saturating_sub(1),
                _ => {}
            }
        }
        pos += 1;
    }

    Err(BilingualError::template_syntax_error(
        "repeat() 缺少闭合的 `)`",
        "Unclosed repeat(...): missing closing `)`",
    ))
}

fn split_top_level_args(input: &str) -> Result<Vec<&str>, BilingualError> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(quote) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b',' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                let segment = input[start..idx].trim();
                if segment.is_empty() {
                    return Err(BilingualError::template_invalid_argument(
                        "repeat",
                        "repeat() 参数列表中存在空参数",
                        "empty argument in repeat() call",
                    ));
                }
                parts.push(segment);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quote.is_some() || paren_depth != 0 || bracket_depth != 0 || brace_depth != 0 {
        return Err(BilingualError::template_syntax_error(
            "repeat() 参数语法不完整",
            "Unterminated string or bracket inside repeat(...)",
        ));
    }

    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    } else if !parts.is_empty() {
        return Err(BilingualError::template_invalid_argument(
            "repeat",
            "repeat() 参数列表末尾不允许空参数",
            "trailing comma in repeat() argument list",
        ));
    }

    Ok(parts)
}

fn find_top_level_assign(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(quote) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'=' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                let prev = idx.checked_sub(1).and_then(|i| bytes.get(i)).copied();
                let next = bytes.get(idx + 1).copied();
                let is_cmp = matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) || next == Some(b'=');
                if !is_cmp {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn eval() -> SandboxEvaluator {
        SandboxEvaluator::with_locale_and_seed(Some("zh_CN"), Some(2026))
    }

    fn make_nested_object(depth: usize) -> Value {
        let mut current = json!("leaf");
        for _ in 1..depth {
            current = json!({ "child": current });
        }
        current
    }

    #[test]
    fn set_basic_and_nested_shadow_do_not_mutate_outer_scope() {
        let ev = eval();
        let budget = RenderBudget::default();

        let basic = json!({
            "$set": {
                "base": 100,
                "tax": 13,
                "z_doubled_tax": "${tax * 2}"
            },
            "subtotal": "${base}",
            "total": "${base + tax}",
            "doubled_tax": "${z_doubled_tax}"
        });
        assert_eq!(
            evaluate_json_ast(&ev, &basic, &json!({}), budget).unwrap(),
            json!({ "subtotal": 100, "total": 113, "doubled_tax": 26 })
        );

        let shadow = json!({
            "$set": { "role": "guest" },
            "outer_role": "${role}",
            "inner": {
                "$set": { "role": "admin" },
                "inner_role": "${role}"
            },
            "after_role": "${role}"
        });
        assert_eq!(
            evaluate_json_ast(&ev, &shadow, &json!({}), budget).unwrap(),
            json!({
                "outer_role": "guest",
                "inner": { "inner_role": "admin" },
                "after_role": "guest"
            })
        );

        let set_with_if = json!({
            "$set": { "threshold": 500 },
            "$if": "${req.amount >= threshold}",
            "$then": { "free_shipping": true },
            "$else": { "free_shipping": false }
        });
        assert_eq!(
            evaluate_json_ast(&ev, &set_with_if, &json!({ "req": { "amount": 500 } }), budget)
                .unwrap(),
            json!({ "free_shipping": true })
        );
    }

    #[test]
    fn if_then_else_and_missing_else_and_error_cases() {
        let ev = eval();
        let budget = RenderBudget::default();

        let tpl = json!({
            "$if": "${req.body.vip == true}",
            "$then": { "discount": 0.2, "tier": "gold" },
            "$else": { "discount": 0.0, "tier": "standard" }
        });
        assert_eq!(
            evaluate_json_ast(&ev, &tpl, &json!({ "req": { "body": { "vip": true } } }), budget)
                .unwrap(),
            json!({ "discount": 0.2, "tier": "gold" })
        );
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &tpl,
                &json!({ "req": { "body": { "vip": false } } }),
                budget
            )
            .unwrap(),
            json!({ "discount": 0.0, "tier": "standard" })
        );

        let no_else = json!({
            "coupon": {
                "$if": "${req.query.promo == 'SPRING'}",
                "$then": "SAVE10"
            }
        });
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &no_else,
                &json!({ "req": { "query": { "promo": "NONE" } } }),
                budget
            )
            .unwrap(),
            json!({ "coupon": null })
        );

        let missing_then = json!({
            "$if": "${true}",
            "$else": 1
        });
        let err = evaluate_json_ast(&ev, &missing_then, &json!({}), budget)
            .expect_err("$if without $then must fail");
        assert_eq!(err.code, "template.invalid_argument");

        let orphan_then = json!({ "$then": 1 });
        let err = evaluate_json_ast(&ev, &orphan_then, &json!({}), budget)
            .expect_err("$then without $if must fail");
        assert_eq!(err.code, "template.invalid_argument");
    }

    #[test]
    fn switch_cases_and_default_and_scalar_keys() {
        let ev = eval();
        let budget = RenderBudget::default();

        let tpl = json!({
            "$switch": "${req.path_params.channel}",
            "cases": {
                "web": { "fee_bps": 60 },
                "app": { "fee_bps": 40 }
            },
            "$default": { "fee_bps": 100 }
        });
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &tpl,
                &json!({ "req": { "path_params": { "channel": "app" } } }),
                budget
            )
            .unwrap(),
            json!({ "fee_bps": 40 })
        );
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &tpl,
                &json!({ "req": { "path_params": { "channel": "pos" } } }),
                budget
            )
            .unwrap(),
            json!({ "fee_bps": 100 })
        );

        let without_default = json!({
            "$switch": "${code}",
            "cases": {
                "200": "ok",
                "true": "yes"
            }
        });
        assert_eq!(
            evaluate_json_ast(&ev, &without_default, &json!({ "code": 200 }), budget).unwrap(),
            json!("ok")
        );
        assert_eq!(
            evaluate_json_ast(&ev, &without_default, &json!({ "code": true }), budget).unwrap(),
            json!("yes")
        );
        assert_eq!(
            evaluate_json_ast(&ev, &without_default, &json!({ "code": 404 }), budget).unwrap(),
            Value::Null
        );
    }

    #[test]
    fn raw_passthrough_preserves_directives_and_interpolations_untouched() {
        let ev = eval();
        let budget = RenderBudget::default();

        let tpl = json!({
            "schema_example": {
                "$raw": {
                    "$if": "${not_evaluated}",
                    "$repeat": 99,
                    "$swtich": "ignored",
                    "expr": "${req.body.literal}"
                }
            }
        });
        assert_eq!(
            evaluate_json_ast(&ev, &tpl, &json!({}), budget).unwrap(),
            json!({
                "schema_example": {
                    "$if": "${not_evaluated}",
                    "$repeat": 99,
                    "$swtich": "ignored",
                    "expr": "${req.body.literal}"
                }
            })
        );
    }

    #[test]
    fn repeat_fixed_count_zero_collection_and_budget_guard() {
        let ev = eval();
        let budget = RenderBudget::default();

        let fixed = json!([
            "${repeat(3)}",
            {
                "seq": "${loop.index + 1}",
                "idx0": "${loop.index0}",
                "idx1": "${loop.index1}",
                "first": "${loop.first}",
                "last": "${loop.last}",
                "len": "${loop.length}",
                "ok": true
            }
        ]);
        assert_eq!(
            evaluate_json_ast(&ev, &fixed, &json!({}), budget).unwrap(),
            json!([
                { "seq": 1, "idx0": 0, "idx1": 1, "first": true, "last": false, "len": 3, "ok": true },
                { "seq": 2, "idx0": 1, "idx1": 2, "first": false, "last": false, "len": 3, "ok": true },
                { "seq": 3, "idx0": 2, "idx1": 3, "first": false, "last": true, "len": 3, "ok": true }
            ])
        );

        let zero = json!(["${repeat(0)}", { "id": "${loop.index}" }]);
        assert_eq!(
            evaluate_json_ast(&ev, &zero, &json!({}), budget).unwrap(),
            json!([])
        );

        let collection = json!([
            "${repeat(req.body.skus, as='sku', index='idx')}",
            { "pos": "${idx}", "sku": "${sku}" }
        ]);
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &collection,
                &json!({ "req": { "body": { "skus": ["SKU-A", "SKU-B"] } } }),
                budget
            )
            .unwrap(),
            json!([
                { "pos": 0, "sku": "SKU-A" },
                { "pos": 1, "sku": "SKU-B" }
            ])
        );

        let negative = json!(["${repeat(-1)}", { "id": 1 }]);
        let neg_err = evaluate_json_ast(&ev, &negative, &json!({}), budget)
            .expect_err("negative repeat count must fail");
        assert_eq!(neg_err.code, "template.invalid_argument");

        let too_many = json!(["${repeat(10001)}", { "n": "${loop.index}" }]);
        let budget_err = evaluate_json_ast(&ev, &too_many, &json!({}), budget)
            .expect_err("repeat(10001) must exceed max_repeat_items");
        assert_eq!(budget_err.code, "template.budget_exceeded");
    }

    #[test]
    fn directive_diagnostics_exemptions_typo_case_homoglyph_and_unknown() {
        let ev = eval();
        let budget = RenderBudget::default();

        let schema_doc = json!({
            "$id": "https://simmock.dev/schemas/order.json",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/Order",
            "$defs": { "Order": { "type": "object" } },
            "$definitions": {},
            "$comment": "schema comment",
            "$anchor": "order-root",
            "$dynamicRef": "#meta",
            "$vocabulary": {},
            "$dynamicAnchor": "dyn",
            "title": "Order"
        });
        assert_eq!(
            evaluate_json_ast(&ev, &schema_doc, &json!({}), budget).unwrap(),
            schema_doc
        );

        let repeat_obj = json!({ "$repeat": 3, "item": { "ok": true } });
        assert_eq!(
            evaluate_json_ast(&ev, &repeat_obj, &json!({}), budget)
                .unwrap_err()
                .code,
            "template.directive_repeat_object_key"
        );

        let case_typo = json!(["${Repeat(2)}", { "id": 1 }]);
        assert_eq!(
            evaluate_json_ast(&ev, &case_typo, &json!({}), budget)
                .unwrap_err()
                .code,
            "template.unknown_directive"
        );

        for (bad_key, expected_suggestion) in [
            ("$swtich", "$switch"),
            ("$iff", "$if"),
            ("$raww", "$raw"),
        ] {
            let typo_obj = json!({ bad_key: "${true}", "cases": { "ok": 1 } });
            let err = evaluate_json_ast(&ev, &typo_obj, &json!({}), budget)
                .expect_err("typo directive must fail");
            assert_eq!(err.code, "template.directive_typo");
            assert!(
                err.en.contains(expected_suggestion),
                "expected suggestion `{expected_suggestion}` in `{}`",
                err.en
            );
        }

        // Cyrillic 'і' (U+0456) in "$іf"
        let homoglyph = json!({ "$\u{0456}f": "${true}", "$then": 1 });
        assert_eq!(
            evaluate_json_ast(&ev, &homoglyph, &json!({}), budget)
                .unwrap_err()
                .code,
            "template.directive_homoglyph"
        );

        let unknown = json!({ "$custom_directive": 123 });
        assert_eq!(
            evaluate_json_ast(&ev, &unknown, &json!({}), budget)
                .unwrap_err()
                .code,
            "template.unknown_directive"
        );
    }

    #[test]
    fn dynamic_template_object_keys_render_without_unknown_directive_error() {
        let ev = eval();
        let budget = RenderBudget::default();
        let tpl = json!({
            "${random_int(1, 1)}": "one",
            "prefix_${vars.global.name}": 2,
            "$${literal_key}": 3
        });
        let ctx = json!({ "vars": { "global": { "name": "dyn" } } });
        let out = evaluate_json_ast(&ev, &tpl, &ctx, budget)
            .expect("dynamic ${...} object keys must render cleanly");
        assert_eq!(
            out,
            json!({
                "1": "one",
                "prefix_dyn": 2,
                "${literal_key}": 3
            })
        );
    }

    #[test]
    fn budget_guards_depth_output_bytes_and_timeout() {
        let ev = eval();
        let default_budget = RenderBudget::default();

        let depth_64 = make_nested_object(64);
        assert_eq!(
            evaluate_json_ast(&ev, &depth_64, &json!({}), default_budget).unwrap(),
            depth_64
        );

        let depth_65 = make_nested_object(65);
        assert_eq!(
            evaluate_json_ast(&ev, &depth_65, &json!({}), default_budget)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );

        let tight_bytes_budget = RenderBudget {
            max_output_bytes: 128,
            ..RenderBudget::default()
        };
        let large_repeat = json!(["${repeat(50)}", { "payload": "abcdefghij" }]);
        assert_eq!(
            evaluate_json_ast(&ev, &large_repeat, &json!({}), tight_bytes_budget)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );

        let zero_timeout = RenderBudget {
            timeout_ms: 0,
            ..RenderBudget::default()
        };
        assert_eq!(
            evaluate_json_ast(&ev, &json!({ "ok": true }), &json!({}), zero_timeout)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );

        let tiny_timeout = RenderBudget {
            timeout_ms: 1,
            ..RenderBudget::default()
        };
        let slow_repeat = json!(["${repeat(10000)}", { "n": "${loop.index}" }]);
        assert_eq!(
            evaluate_json_ast(&ev, &slow_repeat, &json!({}), tiny_timeout)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );

        let raw_overflow = json!({
            "$raw": { "long": "0123456789".repeat(20) }
        });
        assert_eq!(
            evaluate_json_ast(&ev, &raw_overflow, &json!({}), tight_bytes_budget)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );
    }

    #[test]
    fn directive_structural_and_repeat_argument_errors() {
        let ev = eval();
        let budget = RenderBudget::default();

        // $if + $switch combined
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &json!({ "$if": true, "$then": 1, "$switch": "a", "cases": { "a": 1 } }),
                &json!({}),
                budget
            )
            .unwrap_err()
            .code,
            "template.invalid_argument"
        );

        // $default without $switch
        assert_eq!(
            evaluate_json_ast(&ev, &json!({ "$default": 1 }), &json!({}), budget)
                .unwrap_err()
                .code,
            "template.invalid_argument"
        );

        // $switch with non-scalar value
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &json!({ "$switch": "${[1, 2]}", "cases": { "a": 1 } }),
                &json!({}),
                budget
            )
            .unwrap_err()
            .code,
            "template.invalid_argument"
        );

        // $switch missing cases
        assert_eq!(
            evaluate_json_ast(&ev, &json!({ "$switch": "a" }), &json!({}), budget)
                .unwrap_err()
                .code,
            "template.invalid_argument"
        );

        // repeat collection exceeding max_repeat_items
        let small_cap = RenderBudget {
            max_repeat_items: 2,
            ..RenderBudget::default()
        };
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &json!(["${repeat([1, 2, 3])}", "${item}"]),
                &json!({}),
                small_cap
            )
            .unwrap_err()
            .code,
            "template.budget_exceeded"
        );

        // repeat wrong array length or unknown kwarg
        assert_eq!(
            evaluate_json_ast(&ev, &json!(["${repeat(2)}"]), &json!({}), budget)
                .unwrap_err()
                .code,
            "template.invalid_argument"
        );
        assert_eq!(
            evaluate_json_ast(
                &ev,
                &json!(["${repeat([1], foo='bar')}", "${item}"]),
                &json!({}),
                budget
            )
            .unwrap_err()
            .code,
            "template.invalid_argument"
        );
    }

    #[test]
    fn evaluate_text_with_budget_enforces_fuel_and_segment_timeout() {
        let mut fuel_ev = eval();
        fuel_ev.env_mut().set_fuel(Some(10));
        let budget = RenderBudget::default();

        let fuel_exhausted = evaluate_text_with_budget(
            &fuel_ev,
            "${x + 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 9 + 10 + 11 + 12}",
            &json!({ "x": 1 }),
            budget,
        )
        .expect_err("exhausted minijinja fuel must map to template.budget_exceeded");
        assert_eq!(fuel_exhausted.code, "template.budget_exceeded");

        let ev = eval();
        let tiny_timeout = RenderBudget {
            timeout_ms: 1,
            ..RenderBudget::default()
        };
        let many_segments = "${range(2000) | join(',')}".repeat(100);
        let seg_err = evaluate_text_with_budget(&ev, &many_segments, &json!({}), tiny_timeout)
            .expect_err("multi-segment render exceeding timeout or byte budget must fail");
        assert_eq!(seg_err.code, "template.budget_exceeded");
    }
}
