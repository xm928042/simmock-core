//! Built-in template functions (`random_*`, `id_*`, `time_*`, `encode_*`, `utils_*`)
//! and per-engine [`TemplateRuntimeState`] for `simmock-template`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::format::{Item, StrftimeItems};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use hmac::{Hmac, Mac};
use md5::Md5;
use minijinja::value::{Rest, Value, ValueKind};
use minijinja::{Environment, Error as JinjaError, ErrorKind};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::rngs::SmallRng;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore, SeedableRng};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::budget::RenderBudget;
use crate::error::{encode_jinja_error, BilingualError};
use crate::http::{
    GuardedHttpClient, HttpExecutionError, HttpRequestSpec, HttpResponsePayload,
    MAX_TEMPLATE_HTTP_TIMEOUT_MS,
};
use crate::sandbox::{jinja_to_json, json_to_jinja, DeferredFakerErrorObject, ReadOnlySeq};

const ALPHANUMERIC_CHARSET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) stay unencoded.
const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Monotonic 64-bit Snowflake-style ID generator scoped to a template engine instance.
#[derive(Debug, Clone)]
pub struct SnowflakeGenerator {
    last_ts_ms: u64,
    seq: u16,
    worker_id: u16,
}

impl SnowflakeGenerator {
    /// Creates a new [`SnowflakeGenerator`] for the given 10-bit worker identifier.
    #[must_use]
    pub const fn new(worker_id: u16) -> Self {
        Self {
            last_ts_ms: 0,
            seq: 0,
            worker_id: worker_id & 0x03FF,
        }
    }

    /// Generates the next strictly monotonic 64-bit unsigned ID string.
    pub fn next_id(&mut self) -> String {
        let now_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
        if now_ms > self.last_ts_ms {
            self.last_ts_ms = now_ms;
            self.seq = 0;
        } else {
            self.seq = self.seq.wrapping_add(1) & 0x0FFF;
            if self.seq == 0 {
                // Sequence wrapped within the same millisecond: advance logical clock.
                self.last_ts_ms = self.last_ts_ms.saturating_add(1);
            }
        }
        let id: u64 = ((self.last_ts_ms & 0x03FF_FFFF_FFFF) << 22)
            | (u64::from(self.worker_id & 0x03FF) << 12)
            | u64::from(self.seq);
        id.to_string()
    }
}

/// Shared mutable runtime state for built-in template functions
/// (seedable PRNG, monotonic Snowflake generator, `incr` counters, active [`RenderBudget`],
/// and optional [`GuardedHttpClient`]).
#[derive(Debug)]
pub struct TemplateRuntimeState {
    rng: SmallRng,
    snowflake: SnowflakeGenerator,
    incr_counters: HashMap<String, i64>,
    budget: RenderBudget,
    http_client: Option<GuardedHttpClient>,
    render_deadline: Option<std::time::Instant>,
}

impl Default for TemplateRuntimeState {
    fn default() -> Self {
        Self::new(RenderBudget::default())
    }
}

impl TemplateRuntimeState {
    /// Creates a new [`TemplateRuntimeState`] seeded from OS entropy.
    #[must_use]
    pub fn new(budget: RenderBudget) -> Self {
        Self {
            rng: SmallRng::from_entropy(),
            snowflake: SnowflakeGenerator::new(1),
            incr_counters: HashMap::new(),
            budget,
            http_client: None,
            render_deadline: None,
        }
    }

    /// Creates a deterministic [`TemplateRuntimeState`] from a 64-bit PRNG seed.
    #[must_use]
    pub fn with_seed(seed: u64, budget: RenderBudget) -> Self {
        Self {
            rng: SmallRng::seed_from_u64(seed),
            snowflake: SnowflakeGenerator::new(1),
            incr_counters: HashMap::new(),
            budget,
            http_client: None,
            render_deadline: None,
        }
    }

    /// Attaches a [`GuardedHttpClient`] to this runtime state.
    #[must_use]
    pub fn with_http_client(mut self, client: GuardedHttpClient) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Updates or clears the attached [`GuardedHttpClient`].
    pub fn set_http_client(&mut self, client: Option<GuardedHttpClient>) {
        self.http_client = client;
    }

    /// Returns the attached [`GuardedHttpClient`], if configured.
    #[must_use]
    pub fn http_client(&self) -> Option<&GuardedHttpClient> {
        self.http_client.as_ref()
    }

    /// Returns the active [`RenderBudget`].
    #[must_use]
    pub const fn budget(&self) -> RenderBudget {
        self.budget
    }

    /// Updates the active [`RenderBudget`].
    pub fn set_budget(&mut self, budget: RenderBudget) {
        self.budget = budget;
    }

    /// Returns the active render deadline, if any.
    #[must_use]
    pub const fn render_deadline(&self) -> Option<std::time::Instant> {
        self.render_deadline
    }

    /// Sets or clears the active render deadline used to bound in-flight `http_*` calls.
    pub fn set_render_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.render_deadline = deadline;
    }

    /// Resets all `incr` sequence counters.
    pub fn reset_incr(&mut self) {
        self.incr_counters.clear();
    }

    /// Generates the next monotonic Snowflake ID string.
    pub fn next_snowflake(&mut self) -> String {
        self.snowflake.next_id()
    }

    /// Increments the counter for `key` by `step` and returns the updated value.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] if the counter overflows `i64`.
    pub fn incr(&mut self, key: &str, step: i64) -> Result<i64, BilingualError> {
        let current = self.incr_counters.get(key).copied().unwrap_or(0);
        let next = current.checked_add(step).ok_or_else(|| {
            BilingualError::template_invalid_argument(
                "incr",
                format!("计数器 `{key}` 发生整数溢出"),
                format!("counter `{key}` overflowed i64 range"),
            )
        })?;
        self.incr_counters.insert(key.to_owned(), next);
        Ok(next)
    }

    /// Returns a mutable reference to the underlying [`SmallRng`].
    pub fn rng_mut(&mut self) -> &mut SmallRng {
        &mut self.rng
    }
}

fn invalid_arg(func: &str, zh: impl Into<String>, en: impl Into<String>) -> JinjaError {
    encode_jinja_error(
        ErrorKind::InvalidOperation,
        &BilingualError::template_invalid_argument(func, zh, en),
    )
}

fn budget_exceeded(zh: impl Into<String>, en: impl Into<String>) -> JinjaError {
    encode_jinja_error(
        ErrorKind::InvalidOperation,
        &BilingualError::template_budget_exceeded(zh, en),
    )
}

fn lock_state<'a>(
    state: &'a Arc<Mutex<TemplateRuntimeState>>,
    func: &str,
) -> Result<MutexGuard<'a, TemplateRuntimeState>, JinjaError> {
    state.lock().map_err(|_| {
        invalid_arg(
            func,
            "模板运行时状态互斥锁已损坏",
            "template runtime state mutex is poisoned",
        )
    })
}

fn check_no_deferred_error(val: &Value) -> Result<(), JinjaError> {
    if let Some(deferred) = val.downcast_object_ref::<DeferredFakerErrorObject>() {
        return Err(encode_jinja_error(
            ErrorKind::InvalidOperation,
            deferred.error(),
        ));
    }
    Ok(())
}

fn check_args_defined(args: &[Value]) -> Result<(), JinjaError> {
    for arg in args {
        check_no_deferred_error(arg)?;
        if arg.is_undefined() {
            return Err(JinjaError::from(ErrorKind::UndefinedError));
        }
    }
    Ok(())
}

fn expect_arity(func: &str, args: &[Value], min: usize, max: usize) -> Result<(), JinjaError> {
    if args.len() < min || args.len() > max {
        let range_zh = if min == max {
            format!("期望 {min} 个参数")
        } else {
            format!("期望 {min} 到 {max} 个参数")
        };
        let range_en = if min == max {
            format!("expected {min} argument(s)")
        } else {
            format!("expected {min} to {max} arguments")
        };
        return Err(invalid_arg(
            func,
            format!("{range_zh}，实际收到 {} 个", args.len()),
            format!("{range_en}, got {}", args.len()),
        ));
    }
    Ok(())
}

fn expect_i64(func: &str, val: &Value) -> Result<i64, JinjaError> {
    if val.kind() != ValueKind::Number || !val.is_integer() {
        return Err(invalid_arg(
            func,
            format!("参数必须为整数，实际类型 `{}`", val.kind()),
            format!("argument must be an integer, got `{}`", val.kind()),
        ));
    }
    i64::try_from(val.clone()).map_err(|_| {
        invalid_arg(
            func,
            "整数参数超出 i64 范围",
            "integer argument exceeds i64 range",
        )
    })
}

fn expect_f64(func: &str, val: &Value) -> Result<f64, JinjaError> {
    if val.kind() != ValueKind::Number {
        return Err(invalid_arg(
            func,
            format!("参数必须为数值，实际类型 `{}`", val.kind()),
            format!("argument must be a number, got `{}`", val.kind()),
        ));
    }
    let f = f64::try_from(val.clone()).map_err(|_| {
        invalid_arg(
            func,
            "无法将参数转换为浮点数",
            "failed to convert argument to floating-point number",
        )
    })?;
    if !f.is_finite() {
        return Err(invalid_arg(
            func,
            "数值参数必须为有限值（不能为 NaN 或 Infinity）",
            "numeric argument must be finite (cannot be NaN or Infinity)",
        ));
    }
    Ok(f)
}

fn expect_str<'a>(func: &str, val: &'a Value) -> Result<&'a str, JinjaError> {
    if val.kind() != ValueKind::String {
        return Err(invalid_arg(
            func,
            format!("参数必须为字符串，实际类型 `{}`", val.kind()),
            format!("argument must be a string, got `{}`", val.kind()),
        ));
    }
    val.as_str().ok_or_else(|| {
        invalid_arg(
            func,
            "无法读取字符串参数",
            "failed to extract string argument",
        )
    })
}

fn expect_seq(func: &str, val: &Value) -> Result<Vec<Value>, JinjaError> {
    if !matches!(val.kind(), ValueKind::Seq | ValueKind::Iterable) {
        return Err(invalid_arg(
            func,
            format!("参数必须为数组/序列，实际类型 `{}`", val.kind()),
            format!("argument must be an array/sequence, got `{}`", val.kind()),
        ));
    }
    let iter = val.try_iter()?;
    Ok(iter.collect())
}

#[derive(Debug, Clone, Copy)]
enum Numeric {
    Int(i64),
    Float(f64),
}

impl Numeric {
    fn from_value(func: &str, val: &Value) -> Result<Self, JinjaError> {
        if val.kind() != ValueKind::Number {
            return Err(invalid_arg(
                func,
                format!("数组元素必须为数值，实际类型 `{}`", val.kind()),
                format!("array elements must be numeric, got `{}`", val.kind()),
            ));
        }
        if val.is_integer() {
            if let Ok(i) = i64::try_from(val.clone()) {
                return Ok(Self::Int(i));
            }
        }
        let f = expect_f64(func, val)?;
        Ok(Self::Float(f))
    }

    fn to_jinja(self) -> Value {
        match self {
            Self::Int(i) => Value::from(i),
            Self::Float(f) => Value::from(f),
        }
    }

    fn cmp_num(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a.cmp(&b),
            (Self::Float(a), Self::Float(b)) => a.total_cmp(&b),
            (Self::Int(a), Self::Float(b)) => cmp_int_float(a, b),
            (Self::Float(a), Self::Int(b)) => cmp_int_float(b, a).reverse(),
        }
    }
}

fn cmp_int_float(a: i64, b: f64) -> Ordering {
    if b >= 9_223_372_036_854_775_808.0 {
        return Ordering::Less;
    }
    if b < -9_223_372_036_854_775_808.0 {
        return Ordering::Greater;
    }
    let af = a as f64;
    match af.total_cmp(&b) {
        Ordering::Equal => {
            let truncated = b.trunc() as i64;
            match a.cmp(&truncated) {
                Ordering::Equal => {
                    let frac = b.fract();
                    if frac > 0.0 {
                        Ordering::Less
                    } else if frac < 0.0 {
                        Ordering::Greater
                    } else {
                        Ordering::Equal
                    }
                }
                ord => ord,
            }
        }
        ord => ord,
    }
}

fn format_uuid_v4(rng: &mut SmallRng, hyphenated: bool) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    if hyphenated {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    } else {
        hex::encode(b)
    }
}

fn hash_hex<D: Digest>(func: &str, args: &[Value]) -> Result<Value, JinjaError> {
    check_args_defined(args)?;
    expect_arity(func, args, 1, 1)?;
    let input = expect_str(func, &args[0])?;
    let digest = D::digest(input.as_bytes());
    Ok(Value::from(hex::encode(digest)))
}

fn sign_hmac<M>(signing_input: &str, secret: &[u8]) -> Result<String, JinjaError>
where
    M: Mac + hmac::digest::KeyInit,
{
    let mut mac = <M as Mac>::new_from_slice(secret).map_err(|_| {
        invalid_arg(
            "jwt_sign",
            "HMAC 密钥长度无效",
            "invalid HMAC key length",
        )
    })?;
    mac.update(signing_input.as_bytes());
    let tag = mac.finalize().into_bytes();
    Ok(URL_SAFE_NO_PAD.encode(tag))
}

fn decode_jwt_json_object(segment: &str, label: &str) -> Result<serde_json::Value, JinjaError> {
    let bytes = URL_SAFE_NO_PAD.decode(segment.as_bytes()).map_err(|_| {
        invalid_arg(
            "jwt_decode",
            format!("JWT {label} 不是合法的 Base64URL 编码"),
            format!("JWT {label} is not valid Base64URL"),
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        invalid_arg(
            "jwt_decode",
            format!("JWT {label} 不是合法的 UTF-8 文本"),
            format!("JWT {label} is not valid UTF-8"),
        )
    })?;
    let json_val: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
        invalid_arg(
            "jwt_decode",
            format!("JWT {label} 不是合法的 JSON"),
            format!("JWT {label} is not valid JSON"),
        )
    })?;
    if !json_val.is_object() {
        return Err(invalid_arg(
            "jwt_decode",
            format!("JWT {label} 必须为 JSON 对象"),
            format!("JWT {label} must be a JSON object"),
        ));
    }
    Ok(json_val)
}

fn register_random_functions(
    env: &mut Environment<'static>,
    state: &Arc<Mutex<TemplateRuntimeState>>,
) {
    let st = Arc::clone(state);
    env.add_function("random_int", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_int", &args, 2, 2)?;
        let min = expect_i64("random_int", &args[0])?;
        let max = expect_i64("random_int", &args[1])?;
        if min > max {
            return Err(invalid_arg(
                "random_int",
                format!("最小值 {min} 不能大于最大值 {max}"),
                format!("min ({min}) must not exceed max ({max})"),
            ));
        }
        let mut guard = lock_state(&st, "random_int")?;
        Ok(Value::from(guard.rng.gen_range(min..=max)))
    });

    let st = Arc::clone(state);
    env.add_function("random_float", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_float", &args, 2, 2)?;
        let min = expect_f64("random_float", &args[0])?;
        let max = expect_f64("random_float", &args[1])?;
        if min > max {
            return Err(invalid_arg(
                "random_float",
                format!("最小值 {min} 不能大于最大值 {max}"),
                format!("min ({min}) must not exceed max ({max})"),
            ));
        }
        if (min - max).abs() == 0.0 {
            return Ok(Value::from(min));
        }
        let mut guard = lock_state(&st, "random_float")?;
        let val = if (max - min).is_finite() {
            guard.rng.gen_range(min..=max)
        } else {
            let unit: f64 = guard.rng.gen();
            let half_min = min * 0.5;
            let half_max = max * 0.5;
            (half_min + (half_max - half_min) * unit) * 2.0
        };
        Ok(Value::from(val))
    });

    let st = Arc::clone(state);
    env.add_function("random_str", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_str", &args, 1, 1)?;
        let len_i64 = expect_i64("random_str", &args[0])?;
        if len_i64 < 0 {
            return Err(invalid_arg(
                "random_str",
                "长度不能为负数",
                "length must be non-negative",
            ));
        }
        let len = usize::try_from(len_i64).unwrap_or(usize::MAX);
        let mut guard = lock_state(&st, "random_str")?;
        let max_bytes = guard.budget.max_output_bytes;
        if len > max_bytes {
            return Err(budget_exceeded(
                format!("random_str({len}) 超出最大输出字节预算 {max_bytes}"),
                format!("random_str({len}) exceeds max_output_bytes budget ({max_bytes})"),
            ));
        }
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = guard.rng.gen_range(0..ALPHANUMERIC_CHARSET.len());
            out.push(ALPHANUMERIC_CHARSET[idx] as char);
        }
        Ok(Value::from(out))
    });

    let st = Arc::clone(state);
    env.add_function("random_choice", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_choice", &args, 1, 1)?;
        let mut items = expect_seq("random_choice", &args[0])?;
        if items.is_empty() {
            return Err(invalid_arg(
                "random_choice",
                "候选数组不能为空",
                "candidate array must not be empty",
            ));
        }
        let mut guard = lock_state(&st, "random_choice")?;
        let idx = guard.rng.gen_range(0..items.len());
        Ok(items.swap_remove(idx))
    });

    let st = Arc::clone(state);
    env.add_function("random_sample", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_sample", &args, 2, 2)?;
        let mut items = expect_seq("random_sample", &args[0])?;
        let k_i64 = expect_i64("random_sample", &args[1])?;
        if k_i64 < 0 {
            return Err(invalid_arg(
                "random_sample",
                "抽样数量 k 不能为负数",
                "sample count k must be non-negative",
            ));
        }
        let k = usize::try_from(k_i64).unwrap_or(usize::MAX);
        if k > items.len() {
            return Err(invalid_arg(
                "random_sample",
                format!("抽样数量 k ({k}) 不能大于数组长度 ({})", items.len()),
                format!("sample count k ({k}) exceeds array length ({})", items.len()),
            ));
        }
        let mut guard = lock_state(&st, "random_sample")?;
        let (chosen, _) = items.partial_shuffle(&mut guard.rng, k);
        Ok(Value::from_object(ReadOnlySeq::new(chosen.to_vec())))
    });

    let st = Arc::clone(state);
    env.add_function("random_bool", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_bool", &args, 0, 0)?;
        let mut guard = lock_state(&st, "random_bool")?;
        Ok(Value::from(guard.rng.gen_bool(0.5)))
    });

    let st = Arc::clone(state);
    env.add_function("random_weighted", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("random_weighted", &args, 1, 1)?;
        let raw_items = expect_seq("random_weighted", &args[0])?;
        if raw_items.is_empty() {
            return Err(invalid_arg(
                "random_weighted",
                "加权选项列表不能为空",
                "weighted items array must not be empty",
            ));
        }

        let mut entries: Vec<(Value, f64)> = Vec::with_capacity(raw_items.len());
        let mut total_weight = 0.0_f64;

        for item in raw_items {
            if item.kind() != ValueKind::Map {
                return Err(invalid_arg(
                    "random_weighted",
                    "每个加权选项必须为包含 value 与 weight 的对象",
                    "each weighted entry must be an object with `value` and `weight`",
                ));
            }
            let val = item.get_attr("value")?;
            if val.is_undefined() {
                return Err(invalid_arg(
                    "random_weighted",
                    "加权选项缺少 `value` 字段",
                    "weighted entry is missing `value` field",
                ));
            }
            let weight_val = item.get_attr("weight")?;
            if weight_val.is_undefined() {
                return Err(invalid_arg(
                    "random_weighted",
                    "加权选项缺少 `weight` 字段",
                    "weighted entry is missing `weight` field",
                ));
            }
            let weight = expect_f64("random_weighted", &weight_val)?;
            if weight < 0.0 {
                return Err(invalid_arg(
                    "random_weighted",
                    "权重 `weight` 不能为负数",
                    "weight must be non-negative",
                ));
            }
            total_weight += weight;
            if !total_weight.is_finite() {
                return Err(invalid_arg(
                    "random_weighted",
                    "权重总和超出有限浮点数范围",
                    "sum of weights overflows finite float range",
                ));
            }
            if weight > 0.0 {
                entries.push((val, weight));
            }
        }

        if total_weight <= 0.0 || entries.is_empty() {
            return Err(invalid_arg(
                "random_weighted",
                "权重总和必须大于 0",
                "total weight must be greater than 0",
            ));
        }

        let mut guard = lock_state(&st, "random_weighted")?;
        let mut target = guard.rng.gen_range(0.0..total_weight);
        for (idx, (val, weight)) in entries.iter().enumerate() {
            if target < *weight || idx + 1 == entries.len() {
                return Ok(val.clone());
            }
            target -= *weight;
        }
        unreachable!("entries is guaranteed non-empty")
    });
}

fn register_id_functions(
    env: &mut Environment<'static>,
    state: &Arc<Mutex<TemplateRuntimeState>>,
) {
    let st = Arc::clone(state);
    env.add_function("uuid", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("uuid", &args, 0, 0)?;
        let mut guard = lock_state(&st, "uuid")?;
        Ok(Value::from(format_uuid_v4(&mut guard.rng, true)))
    });

    let st = Arc::clone(state);
    env.add_function("uuid_short", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("uuid_short", &args, 0, 0)?;
        let mut guard = lock_state(&st, "uuid_short")?;
        Ok(Value::from(format_uuid_v4(&mut guard.rng, false)))
    });

    let st = Arc::clone(state);
    env.add_function("snowflake", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("snowflake", &args, 0, 0)?;
        let mut guard = lock_state(&st, "snowflake")?;
        Ok(Value::from(guard.next_snowflake()))
    });

    let st = Arc::clone(state);
    env.add_function("incr", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("incr", &args, 1, 2)?;
        let key = expect_str("incr", &args[0])?;
        let step = if args.len() == 2 && !args[1].is_none() {
            expect_i64("incr", &args[1])?
        } else {
            1
        };
        let mut guard = lock_state(&st, "incr")?;
        let next = guard
            .incr(key, step)
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        Ok(Value::from(next))
    });
}

fn register_time_functions(env: &mut Environment<'static>) {
    env.add_function("now", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("now", &args, 0, 0)?;
        Ok(Value::from(Utc::now().timestamp()))
    });

    env.add_function("now_ms", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("now_ms", &args, 0, 0)?;
        Ok(Value::from(Utc::now().timestamp_millis()))
    });

    env.add_function("now_iso", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("now_iso", &args, 0, 0)?;
        Ok(Value::from(
            Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ))
    });

    env.add_function("date_format", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("date_format", &args, 2, 2)?;
        let ts = expect_i64("date_format", &args[0])?;
        let fmt = expect_str("date_format", &args[1])?;
        let dt = DateTime::<Utc>::from_timestamp(ts, 0).ok_or_else(|| {
            invalid_arg(
                "date_format",
                format!("Unix 时间戳 `{ts}` 超出有效日期范围"),
                format!("Unix timestamp `{ts}` is out of valid datetime range"),
            )
        })?;
        let items: Vec<Item<'_>> = StrftimeItems::new(fmt).collect();
        if items.iter().any(|item| matches!(item, Item::Error)) {
            return Err(invalid_arg(
                "date_format",
                format!("无效的 strftime 格式字符串 `{fmt}`"),
                format!("invalid strftime format string `{fmt}`"),
            ));
        }
        Ok(Value::from(dt.format_with_items(items.into_iter()).to_string()))
    });

    env.add_function("date_parse", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("date_parse", &args, 2, 2)?;
        let text = expect_str("date_parse", &args[0])?;
        let fmt = expect_str("date_parse", &args[1])?;
        if StrftimeItems::new(fmt).any(|item| matches!(item, Item::Error)) {
            return Err(invalid_arg(
                "date_parse",
                format!("无效的 strftime 格式字符串 `{fmt}`"),
                format!("invalid strftime format string `{fmt}`"),
            ));
        }

        if let Ok(dt) = DateTime::parse_from_str(text, fmt) {
            return Ok(Value::from(dt.timestamp()));
        }
        if let Ok(ndt) = NaiveDateTime::parse_from_str(text, fmt) {
            return Ok(Value::from(ndt.and_utc().timestamp()));
        }
        if let Ok(nd) = NaiveDate::parse_from_str(text, fmt) {
            if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
                return Ok(Value::from(ndt.and_utc().timestamp()));
            }
        }

        Err(invalid_arg(
            "date_parse",
            format!("无法按格式 `{fmt}` 解析日期时间 `{text}`"),
            format!("failed to parse datetime `{text}` with format `{fmt}`"),
        ))
    });

    env.add_function("date_add", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("date_add", &args, 2, 2)?;
        let ts = expect_i64("date_add", &args[0])?;
        let delta = expect_i64("date_add", &args[1])?;
        let next = ts.checked_add(delta).ok_or_else(|| {
            invalid_arg(
                "date_add",
                "时间戳加减结果超出 i64 范围",
                "timestamp addition overflows i64 range",
            )
        })?;
        Ok(Value::from(next))
    });
}

fn register_encode_functions(env: &mut Environment<'static>) {
    env.add_function("md5", |args: Rest<Value>| hash_hex::<Md5>("md5", &args));
    env.add_function("sha1", |args: Rest<Value>| hash_hex::<Sha1>("sha1", &args));
    env.add_function("sha256", |args: Rest<Value>| {
        hash_hex::<Sha256>("sha256", &args)
    });

    env.add_function("base64_encode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("base64_encode", &args, 1, 1)?;
        let s = expect_str("base64_encode", &args[0])?;
        Ok(Value::from(STANDARD.encode(s.as_bytes())))
    });

    env.add_function("base64_decode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("base64_decode", &args, 1, 1)?;
        let s = expect_str("base64_decode", &args[0])?;
        let bytes = STANDARD.decode(s.as_bytes()).map_err(|_| {
            invalid_arg(
                "base64_decode",
                "输入不是合法的标准 Base64 字符串",
                "input is not valid standard Base64",
            )
        })?;
        let text = String::from_utf8(bytes).map_err(|_| {
            invalid_arg(
                "base64_decode",
                "Base64 解码结果不是合法的 UTF-8 文本",
                "decoded Base64 bytes are not valid UTF-8",
            )
        })?;
        Ok(Value::from(text))
    });

    env.add_function("url_encode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("url_encode", &args, 1, 1)?;
        let s = expect_str("url_encode", &args[0])?;
        Ok(Value::from(
            utf8_percent_encode(s, RFC3986_UNRESERVED).to_string(),
        ))
    });

    env.add_function("url_decode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("url_decode", &args, 1, 1)?;
        let s = expect_str("url_decode", &args[0])?;
        let decoded = percent_decode_str(s).decode_utf8().map_err(|_| {
            invalid_arg(
                "url_decode",
                "URL 解码结果不是合法的 UTF-8 文本",
                "decoded URL bytes are not valid UTF-8",
            )
        })?;
        Ok(Value::from(decoded.into_owned()))
    });

    env.add_function("hex_encode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("hex_encode", &args, 1, 1)?;
        let s = expect_str("hex_encode", &args[0])?;
        Ok(Value::from(hex::encode(s.as_bytes())))
    });

    env.add_function("hex_decode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("hex_decode", &args, 1, 1)?;
        let s = expect_str("hex_decode", &args[0])?;
        let bytes = hex::decode(s).map_err(|_| {
            invalid_arg(
                "hex_decode",
                "输入不是合法的十六进制字符串",
                "input is not valid hexadecimal",
            )
        })?;
        let text = String::from_utf8(bytes).map_err(|_| {
            invalid_arg(
                "hex_decode",
                "十六进制解码结果不是合法的 UTF-8 文本",
                "decoded hex bytes are not valid UTF-8",
            )
        })?;
        Ok(Value::from(text))
    });

    env.add_function("jwt_sign", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("jwt_sign", &args, 2, 3)?;
        if args[0].kind() != ValueKind::Map {
            return Err(invalid_arg(
                "jwt_sign",
                "payload 必须为 JSON 对象",
                "payload must be a JSON object",
            ));
        }
        let payload_json = jinja_to_json(&args[0])
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        let secret = expect_str("jwt_sign", &args[1])?;
        let alg = if args.len() == 3 && !args[2].is_none() {
            expect_str("jwt_sign", &args[2])?
        } else {
            "HS256"
        };

        if !matches!(alg, "HS256" | "HS384" | "HS512") {
            return Err(invalid_arg(
                "jwt_sign",
                format!("不支持的 JWT 签名算法 `{alg}`，仅支持 HS256/HS384/HS512"),
                format!("unsupported JWT algorithm `{alg}` (supported: HS256, HS384, HS512)"),
            ));
        }

        let header_bytes =
            serde_json::to_vec(&serde_json::json!({ "alg": alg, "typ": "JWT" })).map_err(|e| {
                invalid_arg(
                    "jwt_sign",
                    format!("序列化 JWT Header 失败：{e}"),
                    format!("failed to serialize JWT header: {e}"),
                )
            })?;
        let payload_bytes = serde_json::to_vec(&payload_json).map_err(|e| {
            invalid_arg(
                "jwt_sign",
                format!("序列化 JWT Payload 失败：{e}"),
                format!("failed to serialize JWT payload: {e}"),
            )
        })?;

        let header_b64 = URL_SAFE_NO_PAD.encode(header_bytes);
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let sig_b64 = match alg {
            "HS256" => sign_hmac::<Hmac<Sha256>>(&signing_input, secret.as_bytes())?,
            "HS384" => sign_hmac::<Hmac<Sha384>>(&signing_input, secret.as_bytes())?,
            "HS512" => sign_hmac::<Hmac<Sha512>>(&signing_input, secret.as_bytes())?,
            _ => unreachable!("alg validated above"),
        };

        Ok(Value::from(format!("{signing_input}.{sig_b64}")))
    });

    env.add_function("jwt_decode", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("jwt_decode", &args, 1, 1)?;
        let token = expect_str("jwt_decode", &args[0])?;
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(invalid_arg(
                "jwt_decode",
                "JWT 格式无效，必须包含 3 段由 `.` 分隔的内容",
                "invalid JWT format: expected 3 dot-separated segments",
            ));
        }
        let _header = decode_jwt_json_object(parts[0], "header")?;
        let payload = decode_jwt_json_object(parts[1], "payload")?;
        if URL_SAFE_NO_PAD.decode(parts[2].as_bytes()).is_err() {
            return Err(invalid_arg(
                "jwt_decode",
                "JWT signature 不是合法的 Base64URL 编码",
                "JWT signature is not valid Base64URL",
            ));
        }
        Ok(json_to_jinja(&payload))
    });
}

fn register_utils_functions(
    env: &mut Environment<'static>,
    state: &Arc<Mutex<TemplateRuntimeState>>,
) {
    let st = Arc::clone(state);
    env.add_function("json_dumps", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("json_dumps", &args, 1, 1)?;
        let json_val = jinja_to_json(&args[0])
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        let serialized = serde_json::to_string(&json_val).map_err(|e| {
            invalid_arg(
                "json_dumps",
                format!("JSON 序列化失败：{e}"),
                format!("JSON serialization failed: {e}"),
            )
        })?;
        let max_bytes = lock_state(&st, "json_dumps")?.budget.max_output_bytes;
        if serialized.len() > max_bytes {
            return Err(budget_exceeded(
                format!("json_dumps 输出长度 {} 超出预算 {max_bytes}", serialized.len()),
                format!(
                    "json_dumps output size ({}) exceeds max_output_bytes ({max_bytes})",
                    serialized.len()
                ),
            ));
        }
        Ok(Value::from(serialized))
    });

    env.add_function("json_parse", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("json_parse", &args, 1, 1)?;
        let s = expect_str("json_parse", &args[0])?;
        let parsed: serde_json::Value = serde_json::from_str(s).map_err(|e| {
            invalid_arg(
                "json_parse",
                format!("JSON 解析失败：{e}"),
                format!("JSON parse failed: {e}"),
            )
        })?;
        Ok(json_to_jinja(&parsed))
    });

    env.add_function("default", |args: Rest<Value>| -> Result<Value, JinjaError> {
        expect_arity("default", &args, 2, 2)?;
        check_no_deferred_error(&args[0])?;
        if args[0].is_undefined() || args[0].is_none() {
            check_no_deferred_error(&args[1])?;
            if args[1].is_undefined() {
                return Err(JinjaError::from(ErrorKind::UndefinedError));
            }
            Ok(args[1].clone())
        } else {
            Ok(args[0].clone())
        }
    });

    env.add_function("len", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("len", &args, 1, 1)?;
        let val = &args[0];
        let count: usize = match val.kind() {
            ValueKind::String => val.as_str().map_or(0, |s| s.chars().count()),
            ValueKind::Bytes => val.as_bytes().map_or(0, <[u8]>::len),
            ValueKind::Seq | ValueKind::Map | ValueKind::Iterable => match val.len() {
                Some(n) => n,
                None => val.try_iter()?.count(),
            },
            other => {
                return Err(invalid_arg(
                    "len",
                    format!("不支持计算 `{other}` 类型的长度"),
                    format!("cannot compute length of `{other}`"),
                ));
            }
        };
        let count_i64 = i64::try_from(count).map_err(|_| {
            invalid_arg(
                "len",
                "长度超出 i64 范围",
                "length exceeds i64 range",
            )
        })?;
        Ok(Value::from(count_i64))
    });

    let st = Arc::clone(state);
    env.add_function("range", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("range", &args, 1, 3)?;
        let (start, end, step) = match args.len() {
            1 => (0_i64, expect_i64("range", &args[0])?, 1_i64),
            2 => (
                expect_i64("range", &args[0])?,
                expect_i64("range", &args[1])?,
                1_i64,
            ),
            3 => (
                expect_i64("range", &args[0])?,
                expect_i64("range", &args[1])?,
                expect_i64("range", &args[2])?,
            ),
            _ => unreachable!("arity checked above"),
        };

        if step == 0 {
            return Err(invalid_arg(
                "range",
                "步长 step 不能为 0",
                "step must not be zero",
            ));
        }

        let count_i128: i128 = if step > 0 {
            if start >= end {
                0
            } else {
                ((i128::from(end) - i128::from(start) - 1) / i128::from(step)) + 1
            }
        } else if start <= end {
            0
        } else {
            ((i128::from(start) - i128::from(end) - 1) / (-i128::from(step))) + 1
        };

        let max_items = lock_state(&st, "range")?.budget.max_repeat_items;
        if count_i128 > max_items as i128 {
            return Err(budget_exceeded(
                format!("range 生成元素数量 {count_i128} 超出预算上限 {max_items}"),
                format!("range item count ({count_i128}) exceeds max_repeat_items ({max_items})"),
            ));
        }

        let count = usize::try_from(count_i128).unwrap_or(0);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let cur = i128::from(start) + (i as i128) * i128::from(step);
            out.push(Value::from(cur as i64));
        }
        Ok(Value::from_object(ReadOnlySeq::new(out)))
    });

    env.add_function("sum", |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("sum", &args, 1, 1)?;
        let items = expect_seq("sum", &args[0])?;
        if items.is_empty() {
            return Ok(Value::from(0_i64));
        }

        let mut int_sum: i64 = 0;
        let mut float_sum: f64 = 0.0;
        let mut has_float = false;

        for item in &items {
            match Numeric::from_value("sum", item)? {
                Numeric::Int(n) if !has_float => {
                    if let Some(next) = int_sum.checked_add(n) {
                        int_sum = next;
                    } else {
                        has_float = true;
                        float_sum = (int_sum as f64) + (n as f64);
                    }
                }
                Numeric::Int(n) => {
                    float_sum += n as f64;
                }
                Numeric::Float(f) => {
                    if !has_float {
                        has_float = true;
                        float_sum = (int_sum as f64) + f;
                    } else {
                        float_sum += f;
                    }
                }
            }
        }

        if has_float {
            if !float_sum.is_finite() {
                return Err(invalid_arg(
                    "sum",
                    "求和结果超出有限浮点数范围",
                    "sum overflows finite float range",
                ));
            }
            Ok(Value::from(float_sum))
        } else {
            Ok(Value::from(int_sum))
        }
    });

    env.add_function("max", |args: Rest<Value>| -> Result<Value, JinjaError> {
        numeric_extremum("max", &args, Ordering::Greater)
    });

    env.add_function("min", |args: Rest<Value>| -> Result<Value, JinjaError> {
        numeric_extremum("min", &args, Ordering::Less)
    });
}

fn numeric_extremum(
    func: &str,
    args: &[Value],
    target_order: Ordering,
) -> Result<Value, JinjaError> {
    check_args_defined(args)?;
    expect_arity(func, args, 1, 1)?;
    let items = expect_seq(func, &args[0])?;
    if items.is_empty() {
        return Err(invalid_arg(
            func,
            "数值数组不能为空",
            "numeric array must not be empty",
        ));
    }

    let mut best = Numeric::from_value(func, &items[0])?;
    for item in &items[1..] {
        let candidate = Numeric::from_value(func, item)?;
        if candidate.cmp_num(best) == target_order {
            best = candidate;
        }
    }
    Ok(best.to_jinja())
}

fn map_lookup(map: &Value, key: &str) -> Result<Option<Value>, JinjaError> {
    let val = map.get_item(&Value::from(key))?;
    if val.is_undefined() {
        return Ok(None);
    }
    check_no_deferred_error(&val)?;
    Ok(Some(val))
}

fn extract_http_headers(func: &str, val: &Value) -> Result<BTreeMap<String, String>, JinjaError> {
    if val.is_none() {
        return Ok(BTreeMap::new());
    }
    if val.kind() != ValueKind::Map {
        return Err(invalid_arg(
            func,
            format!("headers 必须为对象映射，实际类型 `{}`", val.kind()),
            format!("headers must be a map object, got `{}`", val.kind()),
        ));
    }
    let mut out = BTreeMap::new();
    for k in val.try_iter()? {
        let Some(key_str) = k.as_str() else {
            return Err(invalid_arg(
                func,
                "headers 键必须为字符串",
                "header keys must be strings",
            ));
        };
        let v = val.get_item(&k)?;
        check_no_deferred_error(&v)?;
        if v.is_undefined() {
            return Err(JinjaError::from(ErrorKind::UndefinedError));
        }
        let val_str = match v.kind() {
            ValueKind::String => v.as_str().unwrap_or_default().to_owned(),
            ValueKind::Number | ValueKind::Bool => v.to_string(),
            other => {
                return Err(invalid_arg(
                    func,
                    format!("header `{key_str}` 的值必须为标量，实际类型 `{other}`"),
                    format!("header `{key_str}` value must be a scalar, got `{other}`"),
                ));
            }
        };
        out.insert(key_str.to_owned(), val_str);
    }
    Ok(out)
}

fn extract_http_body(func: &str, val: &Value) -> Result<Option<String>, JinjaError> {
    check_no_deferred_error(val)?;
    if val.is_undefined() {
        return Err(JinjaError::from(ErrorKind::UndefinedError));
    }
    if val.is_none() {
        return Ok(None);
    }
    if let Some(s) = val.as_str() {
        return Ok(Some(s.to_owned()));
    }
    let json_val =
        jinja_to_json(val).map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
    let serialized = serde_json::to_string(&json_val).map_err(|e| {
        invalid_arg(
            func,
            format!("请求体 JSON 序列化失败：{e}"),
            format!("failed to serialize request body as JSON: {e}"),
        )
    })?;
    Ok(Some(serialized))
}

fn extract_http_timeout(func: &str, val: &Value) -> Result<Option<u64>, JinjaError> {
    if val.is_none() {
        return Ok(None);
    }
    let ms = expect_i64(func, val)?;
    if ms <= 0 {
        return Err(invalid_arg(
            func,
            "timeout_ms 必须大于 0",
            "timeout_ms must be greater than 0",
        ));
    }
    if ms > MAX_TEMPLATE_HTTP_TIMEOUT_MS as i64 {
        return Err(invalid_arg(
            func,
            format!("timeout_ms 不能超过 {MAX_TEMPLATE_HTTP_TIMEOUT_MS} ms"),
            format!("timeout_ms must not exceed {MAX_TEMPLATE_HTTP_TIMEOUT_MS} ms"),
        ));
    }
    Ok(Some(ms as u64))
}

fn parse_opts_fields(
    func: &str,
    opts: &Value,
    default_method: Option<&str>,
    override_url: Option<&str>,
) -> Result<HttpRequestSpec, JinjaError> {
    if opts.kind() != ValueKind::Map {
        return Err(invalid_arg(
            func,
            format!("请求选项 opts 必须为对象，实际类型 `{}`", opts.kind()),
            format!("request opts must be an object, got `{}`", opts.kind()),
        ));
    }

    let method = match map_lookup(opts, "method")? {
        Some(v) if !v.is_none() => {
            let m = expect_str(func, &v)?.trim().to_ascii_uppercase();
            if m.is_empty() {
                return Err(invalid_arg(
                    func,
                    "HTTP method 不能为空",
                    "HTTP method must not be empty",
                ));
            }
            m
        }
        _ => match default_method {
            Some(m) => m.to_owned(),
            None => {
                return Err(invalid_arg(
                    func,
                    "请求选项缺少必填字段 `method`",
                    "request opts missing required field `method`",
                ));
            }
        },
    };

    let url = if let Some(u) = override_url {
        u.to_owned()
    } else {
        match map_lookup(opts, "url")? {
            Some(v) if !v.is_none() => expect_str(func, &v)?.to_owned(),
            _ => {
                return Err(invalid_arg(
                    func,
                    "请求选项缺少必填字段 `url`",
                    "request opts missing required field `url`",
                ));
            }
        }
    };
    if url.trim().is_empty() {
        return Err(invalid_arg(
            func,
            "请求 URL 不能为空",
            "request URL must not be empty",
        ));
    }

    let headers = match map_lookup(opts, "headers")? {
        Some(v) => extract_http_headers(func, &v)?,
        None => BTreeMap::new(),
    };
    let body = match map_lookup(opts, "body")? {
        Some(v) => extract_http_body(func, &v)?,
        None => None,
    };
    let timeout_ms = match map_lookup(opts, "timeout_ms")? {
        Some(v) => extract_http_timeout(func, &v)?,
        None => None,
    };

    Ok(HttpRequestSpec {
        method,
        url,
        headers,
        body,
        timeout_ms,
    })
}

fn parse_url_and_optional_opts(func: &str, args: &[Value]) -> Result<HttpRequestSpec, JinjaError> {
    if args.len() == 1 && args[0].kind() == ValueKind::Map {
        return parse_opts_fields(func, &args[0], Some("GET"), None);
    }
    let url = expect_str(func, &args[0])?;
    if url.trim().is_empty() {
        return Err(invalid_arg(
            func,
            "请求 URL 不能为空",
            "request URL must not be empty",
        ));
    }
    if args.len() == 2 && !args[1].is_none() {
        return parse_opts_fields(func, &args[1], Some("GET"), Some(url));
    }
    Ok(HttpRequestSpec {
        method: "GET".to_owned(),
        url: url.to_owned(),
        headers: BTreeMap::new(),
        body: None,
        timeout_ms: None,
    })
}

fn take_http_client_and_limits(
    state: &Arc<Mutex<TemplateRuntimeState>>,
    func: &str,
) -> Result<(GuardedHttpClient, usize, Option<u64>), JinjaError> {
    let guard = lock_state(state, func)?;
    let max_bytes = guard.budget.max_output_bytes;
    let remaining_ms = if let Some(deadline) = guard.render_deadline {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(budget_exceeded(
                format!("模板渲染超时（超过 {} ms 预算）", guard.budget.timeout_ms),
                format!(
                    "Template rendering timed out (exceeded {} ms budget)",
                    guard.budget.timeout_ms
                ),
            ));
        }
        let rem = deadline.saturating_duration_since(now).as_millis();
        Some(u64::try_from(rem).unwrap_or(u64::MAX).max(1))
    } else {
        None
    };
    let client = guard.http_client().cloned().ok_or_else(|| {
        encode_jinja_error(
            ErrorKind::InvalidOperation,
            &BilingualError::template_http_disabled(func),
        )
    })?;
    Ok((client, max_bytes, remaining_ms))
}

fn clamp_spec_timeout_to_render_budget(spec: &mut HttpRequestSpec, remaining_ms: Option<u64>) {
    if let Some(rem) = remaining_ms {
        let capped = match spec.timeout_ms {
            Some(existing) => existing.min(rem).min(MAX_TEMPLATE_HTTP_TIMEOUT_MS),
            None => rem.min(MAX_TEMPLATE_HTTP_TIMEOUT_MS),
        };
        spec.timeout_ms = Some(capped.max(1));
    }
}

fn check_response_body_budget(
    resp: &HttpResponsePayload,
    max_bytes: usize,
) -> Result<(), JinjaError> {
    if resp.body.len() > max_bytes {
        return Err(budget_exceeded(
            format!(
                "HTTP 响应体长度 {} 字节超出预算 {max_bytes}",
                resp.body.len()
            ),
            format!(
                "HTTP response body size ({}) exceeds max_output_bytes ({max_bytes})",
                resp.body.len()
            ),
        ));
    }
    Ok(())
}

fn response_to_jinja(resp: &HttpResponsePayload) -> Value {
    let json_val = serde_json::json!({
        "status": resp.status,
        "headers": resp.headers,
        "body": resp.body,
        "json": resp.json,
    });
    json_to_jinja(&json_val)
}

fn register_http_functions(
    env: &mut Environment<'static>,
    state: &Arc<Mutex<TemplateRuntimeState>>,
) {
    let st = Arc::clone(state);
    env.add_function("http_request", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("http_request", &args, 1, 1)?;
        let (client, max_bytes, remaining_ms) = take_http_client_and_limits(&st, "http_request")?;
        let mut spec = parse_opts_fields("http_request", &args[0], None, None)?;
        clamp_spec_timeout_to_render_budget(&mut spec, remaining_ms);
        let resp = client
            .execute_blocking(spec)
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        check_response_body_budget(&resp, max_bytes)?;
        Ok(response_to_jinja(&resp))
    });

    let st = Arc::clone(state);
    env.add_function("http_get", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("http_get", &args, 1, 2)?;
        let (client, max_bytes, remaining_ms) = take_http_client_and_limits(&st, "http_get")?;
        let url = expect_str("http_get", &args[0])?;
        if url.trim().is_empty() {
            return Err(invalid_arg(
                "http_get",
                "请求 URL 不能为空",
                "request URL must not be empty",
            ));
        }
        let mut spec = if args.len() == 2 && !args[1].is_none() {
            parse_opts_fields("http_get", &args[1], Some("GET"), Some(url))?
        } else {
            HttpRequestSpec {
                method: "GET".to_owned(),
                url: url.to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            }
        };
        spec.method = "GET".to_owned();
        clamp_spec_timeout_to_render_budget(&mut spec, remaining_ms);
        let resp = client
            .execute_blocking(spec)
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        check_response_body_budget(&resp, max_bytes)?;
        Ok(response_to_jinja(&resp))
    });

    let st = Arc::clone(state);
    env.add_function("http_post", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("http_post", &args, 1, 3)?;
        let (client, max_bytes, remaining_ms) = take_http_client_and_limits(&st, "http_post")?;
        let url = expect_str("http_post", &args[0])?;
        if url.trim().is_empty() {
            return Err(invalid_arg(
                "http_post",
                "请求 URL 不能为空",
                "request URL must not be empty",
            ));
        }
        let body_arg = if args.len() >= 2 {
            extract_http_body("http_post", &args[1])?
        } else {
            None
        };
        let mut spec = if args.len() == 3 && !args[2].is_none() {
            parse_opts_fields("http_post", &args[2], Some("POST"), Some(url))?
        } else {
            HttpRequestSpec {
                method: "POST".to_owned(),
                url: url.to_owned(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            }
        };
        spec.method = "POST".to_owned();
        if body_arg.is_some() {
            spec.body = body_arg;
        }
        clamp_spec_timeout_to_render_budget(&mut spec, remaining_ms);
        let resp = client
            .execute_blocking(spec)
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        check_response_body_budget(&resp, max_bytes)?;
        Ok(response_to_jinja(&resp))
    });

    let st = Arc::clone(state);
    env.add_function("http_require", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("http_require", &args, 1, 2)?;
        let (client, max_bytes, remaining_ms) = take_http_client_and_limits(&st, "http_require")?;
        let mut spec = parse_url_and_optional_opts("http_require", &args)?;
        clamp_spec_timeout_to_render_budget(&mut spec, remaining_ms);
        let resp = client
            .execute_blocking(spec)
            .map_err(|e| encode_jinja_error(ErrorKind::InvalidOperation, &e))?;
        check_response_body_budget(&resp, max_bytes)?;
        if !(200..300).contains(&resp.status) {
            let err = BilingualError::template_http_failed_bilingual(
                resp.status,
                format!("http_require 要求 2xx 响应，实际收到状态码 {}", resp.status),
                format!("http_require expected 2xx response, got status {}", resp.status),
            );
            return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
        }
        Ok(response_to_jinja(&resp))
    });

    let st = Arc::clone(state);
    env.add_function("http_try", move |args: Rest<Value>| -> Result<Value, JinjaError> {
        check_args_defined(&args)?;
        expect_arity("http_try", &args, 1, 2)?;
        let (client, max_bytes, remaining_ms) = take_http_client_and_limits(&st, "http_try")?;
        let mut spec = parse_url_and_optional_opts("http_try", &args)?;
        clamp_spec_timeout_to_render_budget(&mut spec, remaining_ms);
        match client.execute_detailed_blocking(spec) {
            Ok(resp) => {
                check_response_body_budget(&resp, max_bytes)?;
                let ok = (200..300).contains(&resp.status);
                let error_msg = if ok {
                    serde_json::Value::Null
                } else {
                    serde_json::Value::String(format!(
                        "HTTP request failed with status {}",
                        resp.status
                    ))
                };
                Ok(json_to_jinja(&serde_json::json!({
                    "ok": ok,
                    "status": resp.status,
                    "headers": resp.headers,
                    "body": resp.body,
                    "json": resp.json,
                    "error": error_msg,
                })))
            }
            Err(HttpExecutionError::PolicyBlocked(blocked)) => {
                Err(encode_jinja_error(ErrorKind::InvalidOperation, &blocked.error))
            }
            Err(HttpExecutionError::InvalidRequest(err)) => {
                Err(encode_jinja_error(ErrorKind::InvalidOperation, &err))
            }
            Err(HttpExecutionError::Transport(err)) => Ok(json_to_jinja(&serde_json::json!({
                "ok": false,
                "status": serde_json::Value::Null,
                "headers": {},
                "body": "",
                "json": serde_json::Value::Null,
                "error": err.to_string(),
            }))),
        }
    });
}

/// Registers all 41 built-in template functions (including `http_*`) on the given [`minijinja::Environment`].
pub fn register_builtin_functions(
    env: &mut Environment<'static>,
    state: Arc<Mutex<TemplateRuntimeState>>,
) {
    register_random_functions(env, &state);
    register_id_functions(env, &state);
    register_time_functions(env);
    register_encode_functions(env);
    register_utils_functions(env, &state);
    register_http_functions(env, &state);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::{json, Value as JsonValue};

    use crate::budget::RenderBudget;
    use crate::catalog::builtin_function_catalog;
    use crate::sandbox::SandboxEvaluator;

    fn eval() -> SandboxEvaluator {
        SandboxEvaluator::with_locale_and_seed(Some("zh_CN"), Some(2026))
    }

    #[test]
    fn random_functions_respect_bounds_determinism_and_weights() {
        let ev = eval();
        let ctx = json!({});

        // random_int inclusive bounds
        for _ in 0..20 {
            let v = ev
                .eval_string_template("${random_int(10, 20)}", &ctx)
                .unwrap();
            let n = v.as_i64().expect("random_int must return integer");
            assert!((10..=20).contains(&n), "out of bounds: {n}");
        }
        assert_eq!(
            ev.eval_string_template("${random_int(7, 7)}", &ctx)
                .unwrap(),
            json!(7)
        );
        let bad_int = ev
            .eval_string_template("${random_int(20, 10)}", &ctx)
            .expect_err("min > max must fail");
        assert_eq!(bad_int.code, "template.invalid_argument");

        // random_float bounds
        for _ in 0..20 {
            let v = ev
                .eval_string_template("${random_float(1.5, 5.5)}", &ctx)
                .unwrap();
            let f = v.as_f64().expect("random_float must return number");
            assert!((1.5..=5.5).contains(&f), "out of bounds: {f}");
        }
        let bad_float = ev
            .eval_string_template("${random_float(5.5, 1.5)}", &ctx)
            .expect_err("min > max must fail");
        assert_eq!(bad_float.code, "template.invalid_argument");

        // random_str charset and length
        let s = ev
            .eval_string_template("${random_str(12)}", &ctx)
            .unwrap();
        let s = s.as_str().expect("random_str must return string");
        assert_eq!(s.len(), 12);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(
            ev.eval_string_template("${random_str(0)}", &ctx).unwrap(),
            json!("")
        );
        let neg_str = ev
            .eval_string_template("${random_str(-1)}", &ctx)
            .expect_err("negative length must fail");
        assert_eq!(neg_str.code, "template.invalid_argument");

        // random_choice
        let chosen = ev
            .eval_string_template("${random_choice(['pending', 'paid', 'shipped'])}", &ctx)
            .unwrap();
        assert!(matches!(
            chosen.as_str(),
            Some("pending" | "paid" | "shipped")
        ));
        let empty_choice = ev
            .eval_string_template("${random_choice([])}", &ctx)
            .expect_err("empty random_choice must fail");
        assert_eq!(empty_choice.code, "template.invalid_argument");

        // random_sample
        let sample = ev
            .eval_string_template("${random_sample(['a', 'b', 'c', 'd'], 2)}", &ctx)
            .unwrap();
        let arr = sample.as_array().expect("random_sample must return array");
        assert_eq!(arr.len(), 2);
        let uniq: HashSet<&str> = arr.iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(uniq.len(), 2);
        for item in &uniq {
            assert!(["a", "b", "c", "d"].contains(item));
        }
        let bad_sample = ev
            .eval_string_template("${random_sample(['a', 'b'], 3)}", &ctx)
            .expect_err("k > len must fail");
        assert_eq!(bad_sample.code, "template.invalid_argument");

        // random_bool
        let b = ev
            .eval_string_template("${random_bool()}", &ctx)
            .unwrap();
        assert!(b.is_boolean());

        // random_weighted
        let weighted = ev
            .eval_string_template(
                "${random_weighted([{'value': 'ok', 'weight': 100}, {'value': 'err', 'weight': 0}])}",
                &ctx,
            )
            .unwrap();
        assert_eq!(weighted, json!("ok"));

        let mixed = ev
            .eval_string_template(
                "${random_weighted([{'value': 'a', 'weight': 1.5}, {'value': 'b', 'weight': 2.5}])}",
                &ctx,
            )
            .unwrap();
        assert!(matches!(mixed.as_str(), Some("a" | "b")));

        for invalid in [
            "${random_weighted([])}",
            "${random_weighted([{'value': 'a', 'weight': 0}])}",
            "${random_weighted([{'value': 'a', 'weight': -1}])}",
            "${random_weighted([{'value': 'a'}])}",
        ] {
            let err = ev
                .eval_string_template(invalid, &ctx)
                .expect_err("invalid weighted input must fail");
            assert_eq!(err.code, "template.invalid_argument");
        }

        // Deterministic seeding across two evaluators
        let ev_a = SandboxEvaluator::with_locale_and_seed(Some("zh_CN"), Some(999));
        let ev_b = SandboxEvaluator::with_locale_and_seed(Some("zh_CN"), Some(999));
        let expr = "${[random_int(1, 1000), random_str(16), random_bool(), uuid(), uuid_short()]}";
        assert_eq!(
            ev_a.eval_string_template(expr, &ctx).unwrap(),
            ev_b.eval_string_template(expr, &ctx).unwrap()
        );
    }

    #[test]
    fn id_functions_generate_valid_uuids_monotonic_snowflakes_and_scoped_incr() {
        let ev = eval();
        let ctx = json!({});

        // uuid()
        let u = ev.eval_string_template("${uuid()}", &ctx).unwrap();
        let u = u.as_str().unwrap();
        assert_eq!(u.len(), 36);
        let parts: Vec<&str> = u.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 4);
        assert_eq!(parts[2].len(), 4);
        assert!(parts[2].starts_with('4'));
        assert_eq!(parts[3].len(), 4);
        assert!(matches!(
            parts[3].chars().next(),
            Some('8' | '9' | 'a' | 'b')
        ));
        assert_eq!(parts[4].len(), 12);
        assert!(parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())));

        // uuid_short()
        let us = ev.eval_string_template("${uuid_short()}", &ctx).unwrap();
        let us = us.as_str().unwrap();
        assert_eq!(us.len(), 32);
        assert!(us
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        // snowflake() strictly monotonic across > 4096 rapid calls (forcing seq wrap)
        let mut prev: u64 = 0;
        for _ in 0..4_500 {
            let sf = ev.eval_string_template("${snowflake()}", &ctx).unwrap();
            let sf_str = sf.as_str().expect("snowflake must return string");
            assert!(
                (15..=20).contains(&sf_str.len()),
                "unexpected snowflake digit length: {sf_str}"
            );
            assert!(sf_str.chars().all(|c| c.is_ascii_digit()));
            let parsed: u64 = sf_str.parse().unwrap();
            assert!(
                parsed > prev,
                "snowflake not strictly monotonic: {parsed} <= {prev}"
            );
            prev = parsed;
        }

        // incr() per-key scoped counter
        assert_eq!(
            ev.eval_string_template("${incr('order_seq')}", &ctx).unwrap(),
            json!(1)
        );
        assert_eq!(
            ev.eval_string_template("${incr('order_seq')}", &ctx).unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${incr('user_seq')}", &ctx).unwrap(),
            json!(1)
        );
        assert_eq!(
            ev.eval_string_template("${incr('order_seq', 5)}", &ctx)
                .unwrap(),
            json!(7)
        );
    }

    #[test]
    fn time_functions_format_parse_and_add_in_utc() {
        let ev = eval();
        let ctx = json!({});

        let now_s = ev
            .eval_string_template("${now()}", &ctx)
            .unwrap()
            .as_i64()
            .unwrap();
        assert!(now_s >= 1_700_000_000);

        let now_ms = ev
            .eval_string_template("${now_ms()}", &ctx)
            .unwrap()
            .as_i64()
            .unwrap();
        assert!(now_ms >= 1_700_000_000_000);

        let iso = ev
            .eval_string_template("${now_iso()}", &ctx)
            .unwrap();
        let iso_str = iso.as_str().unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(iso_str).is_ok());

        assert_eq!(
            ev.eval_string_template("${date_format(1700000000, '%Y-%m-%d %H:%M:%S')}", &ctx)
                .unwrap(),
            json!("2023-11-14 22:13:20")
        );
        assert_eq!(
            ev.eval_string_template("${date_parse('2023-11-14 22:13:20', '%Y-%m-%d %H:%M:%S')}", &ctx)
                .unwrap(),
            json!(1_700_000_000)
        );
        assert_eq!(
            ev.eval_string_template("${date_add(1700000000, 3600)}", &ctx)
                .unwrap(),
            json!(1_700_003_600)
        );
        assert_eq!(
            ev.eval_string_template("${date_add(1700000000, -600)}", &ctx)
                .unwrap(),
            json!(1_699_999_400)
        );

        // Invalid strftime format or unparseable date must fail gracefully without panic
        let bad_fmt = ev
            .eval_string_template("${date_format(1700000000, '%Q')}", &ctx)
            .expect_err("invalid strftime specifier must fail");
        assert_eq!(bad_fmt.code, "template.invalid_argument");

        let bad_parse = ev
            .eval_string_template("${date_parse('not-a-date', '%Y-%m-%d')}", &ctx)
            .expect_err("invalid date string must fail");
        assert_eq!(bad_parse.code, "template.invalid_argument");
    }

    #[test]
    fn encode_and_jwt_functions_match_exact_vectors_and_validate_inputs() {
        let ev = eval();
        let ctx = json!({});

        assert_eq!(
            ev.eval_string_template("${md5('simmock')}", &ctx).unwrap(),
            json!("bb03705bcea58834d81e3a2596fc0174")
        );
        assert_eq!(
            ev.eval_string_template("${md5('')}", &ctx).unwrap(),
            json!("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(
            ev.eval_string_template("${sha1('simmock')}", &ctx).unwrap(),
            json!("6e98c509ea9cad512eb96a28f603a0188e744794")
        );
        assert_eq!(
            ev.eval_string_template("${sha1('abc')}", &ctx).unwrap(),
            json!("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        assert_eq!(
            ev.eval_string_template("${sha256('simmock')}", &ctx)
                .unwrap(),
            json!("361940abb704bb0cda76dc0b65579a058868a51e0892fefd4a2e2bfc4c2155ea")
        );
        assert_eq!(
            ev.eval_string_template("${sha256('abc')}", &ctx).unwrap(),
            json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            ev.eval_string_template("${base64_encode('simmock')}", &ctx)
                .unwrap(),
            json!("c2ltbW9jaw==")
        );
        assert_eq!(
            ev.eval_string_template("${base64_decode('c2ltbW9jaw==')}", &ctx)
                .unwrap(),
            json!("simmock")
        );
        assert_eq!(
            ev.eval_string_template("${url_encode('hello world&a=1~._-')}", &ctx)
                .unwrap(),
            json!("hello%20world%26a%3D1~._-")
        );
        assert_eq!(
            ev.eval_string_template("${url_decode('hello%20world%26a%3D1')}", &ctx)
                .unwrap(),
            json!("hello world&a=1")
        );
        assert_eq!(
            ev.eval_string_template("${hex_encode('abc')}", &ctx)
                .unwrap(),
            json!("616263")
        );
        assert_eq!(
            ev.eval_string_template("${hex_decode('616263')}", &ctx)
                .unwrap(),
            json!("abc")
        );

        let token = ev
            .eval_string_template(
                "${jwt_sign({'sub': 'usr_42', 'role': 'tester'}, 'demo-key')}",
                &ctx,
            )
            .unwrap();
        let token_str = token.as_str().expect("jwt_sign must return string");
        assert_eq!(token_str.split('.').count(), 3);

        let decoded = ev
            .eval_string_template(
                "${jwt_decode(jwt_sign({'sub': 'usr_42', 'role': 'tester'}, 'demo-key'))}",
                &ctx,
            )
            .unwrap();
        assert_eq!(decoded, json!({ "sub": "usr_42", "role": "tester" }));

        let hs512_decoded = ev
            .eval_string_template(
                "${jwt_decode(jwt_sign({'sub': 'usr_99'}, 'demo-key', 'HS512'))}",
                &ctx,
            )
            .unwrap();
        assert_eq!(hs512_decoded, json!({ "sub": "usr_99" }));

        for invalid in [
            "${base64_decode('!not-base64!')}",
            "${hex_decode('xyz')}",
            "${jwt_sign({'sub': '1'}, 'k', 'RS256')}",
            "${jwt_sign({'sub': '1'}, 'k', 'none')}",
            "${jwt_decode('only.two')}",
            "${jwt_decode('not-base64.not-base64.sig')}",
            "${jwt_decode('eyJhbGciOiJIUzI1NiJ9.dGVzdA.sig')}",
        ] {
            let err = ev
                .eval_string_template(invalid, &ctx)
                .expect_err("malformed encode/jwt input must fail");
            assert_eq!(err.code, "template.invalid_argument", "for {invalid}: {err}");
        }
    }

    #[test]
    fn utils_functions_and_budget_guards_work() {
        let ev = eval();
        let ctx = json!({
            "req": { "query": { "zero": 0, "empty": "", "flag": false, "nil": null } }
        });

        assert_eq!(
            ev.eval_string_template("${json_dumps({'k': 'val'})}", &ctx)
                .unwrap(),
            json!("{\"k\":\"val\"}")
        );
        assert_eq!(
            ev.eval_string_template("${json_parse('{\"count\":3}')}", &ctx)
                .unwrap(),
            json!({"count": 3})
        );
        let bad_json = ev
            .eval_string_template("${json_parse('{bad}')}", &ctx)
            .expect_err("invalid JSON must fail");
        assert_eq!(bad_json.code, "template.invalid_argument");

        // default() rescues undefined and null, preserves falsy 0 / "" / false
        assert_eq!(
            ev.eval_string_template("${default(req.query.page, 1)}", &ctx)
                .unwrap(),
            json!(1)
        );
        assert_eq!(
            ev.eval_string_template("${default(req.query.nil, 99)}", &ctx)
                .unwrap(),
            json!(99)
        );
        assert_eq!(
            ev.eval_string_template("${default(req.query.zero, 99)}", &ctx)
                .unwrap(),
            json!(0)
        );
        assert_eq!(
            ev.eval_string_template("${default(req.query.empty, 'x')}", &ctx)
                .unwrap(),
            json!("")
        );
        assert_eq!(
            ev.eval_string_template("${default(req.query.flag, true)}", &ctx)
                .unwrap(),
            json!(false)
        );

        // len()
        assert_eq!(
            ev.eval_string_template("${len([10, 20, 30])}", &ctx)
                .unwrap(),
            json!(3)
        );
        assert_eq!(
            ev.eval_string_template("${len({'a': 1, 'b': 2})}", &ctx)
                .unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${len('你好a')}", &ctx).unwrap(),
            json!(3)
        );

        // range()
        assert_eq!(
            ev.eval_string_template("${range(4)}", &ctx).unwrap(),
            json!([0, 1, 2, 3])
        );
        assert_eq!(
            ev.eval_string_template("${range(1, 5)}", &ctx).unwrap(),
            json!([1, 2, 3, 4])
        );
        assert_eq!(
            ev.eval_string_template("${range(10, 0, -3)}", &ctx)
                .unwrap(),
            json!([10, 7, 4, 1])
        );
        let zero_step = ev
            .eval_string_template("${range(0, 5, 0)}", &ctx)
            .expect_err("step 0 must fail");
        assert_eq!(zero_step.code, "template.invalid_argument");

        // sum / max / min
        assert_eq!(
            ev.eval_string_template("${sum([10, 25, 5])}", &ctx)
                .unwrap(),
            json!(40)
        );
        assert_eq!(
            ev.eval_string_template("${sum([])}", &ctx).unwrap(),
            json!(0)
        );
        assert_eq!(
            ev.eval_string_template("${sum([1, 2.5])}", &ctx).unwrap(),
            json!(3.5)
        );
        assert_eq!(
            ev.eval_string_template("${max([4, 9, 2])}", &ctx).unwrap(),
            json!(9)
        );
        assert_eq!(
            ev.eval_string_template("${min([4, 9, 2])}", &ctx).unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${max([4, 9.5, 2])}", &ctx)
                .unwrap(),
            json!(9.5)
        );
        for bad_agg in [
            "${max([])}",
            "${min([])}",
            "${sum(['x'])}",
            "${max([1, 'x'])}",
            "${min([1, true])}",
        ] {
            let err = ev
                .eval_string_template(bad_agg, &ctx)
                .expect_err("invalid numeric aggregate must fail");
            assert_eq!(err.code, "template.invalid_argument");
        }

        // Budget enforcement without OOM
        let huge_str = ev
            .eval_string_template("${random_str(10000000)}", &ctx)
            .expect_err("huge random_str must hit budget_exceeded");
        assert_eq!(huge_str.code, "template.budget_exceeded");

        let huge_range = ev
            .eval_string_template("${range(0, 10000000)}", &ctx)
            .expect_err("huge range must hit budget_exceeded");
        assert_eq!(huge_range.code, "template.budget_exceeded");

        let over_repeat = ev
            .eval_string_template("${range(0, 10001)}", &ctx)
            .expect_err("range > max_repeat_items must hit budget_exceeded");
        assert_eq!(over_repeat.code, "template.budget_exceeded");

        // Custom tighter budget
        let tight_ev = SandboxEvaluator::with_locale_seed_and_budget(
            Some("zh_CN"),
            Some(1),
            RenderBudget {
                max_output_bytes: 8,
                max_repeat_items: 3,
                ..RenderBudget::default()
            },
        );
        assert_eq!(
            tight_ev
                .eval_string_template("${random_str(9)}", &ctx)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );
        assert_eq!(
            tight_ev
                .eval_string_template("${range(4)}", &ctx)
                .unwrap_err()
                .code,
            "template.budget_exceeded"
        );
    }

    #[test]
    fn all_non_http_catalog_functions_and_golden_fixtures_pass() {
        let ev = eval();
        let raw_fixtures = include_str!("../../../golden_tests/fixtures/builtin_functions.json");
        let fixtures: Vec<JsonValue> = serde_json::from_str(raw_fixtures).unwrap();
        assert_eq!(fixtures.len(), 34);

        // Ensure every non-HTTP function in catalog is registered in the sandbox
        for doc in builtin_function_catalog()
            .iter()
            .filter(|d| d.category != "http")
        {
            let probe = format!("${{{}}}", doc.name);
            let res = ev.eval_string_template(&probe, &json!({}));
            assert!(
                res.is_ok(),
                "catalog function `{}` should be bound as a global, got: {res:?}",
                doc.name
            );
        }

        for case in fixtures {
            let id = case["id"].as_str().unwrap();
            let ctx = case.get("context").cloned().unwrap_or_else(|| json!({}));

            if let Some(expr) = case.get("expression").and_then(JsonValue::as_str) {
                let actual = ev
                    .eval_string_template(expr, &ctx)
                    .unwrap_or_else(|e| panic!("fixture {id} failed: {e}"));
                let expected = &case["expected"];
                assert_fixture_match(id, &actual, expected);
            } else if let Some(exprs) = case.get("expressions").and_then(JsonValue::as_array) {
                let expected_arr = case["expected"].as_array().unwrap();
                for (expr_val, exp_val) in exprs.iter().zip(expected_arr.iter()) {
                    let expr = expr_val.as_str().unwrap();
                    let actual = ev
                        .eval_string_template(expr, &ctx)
                        .unwrap_or_else(|e| panic!("fixture {id} failed: {e}"));
                    assert_fixture_match(id, &actual, exp_val);
                }
            }
        }
    }

    fn assert_fixture_match(id: &str, actual: &JsonValue, expected: &JsonValue) {
        let Some(spec) = expected.as_object() else {
            assert_eq!(actual, expected, "fixture {id} exact match failed");
            return;
        };

        if let Some(one_of) = spec.get("one_of").and_then(JsonValue::as_array) {
            assert!(
                one_of.contains(actual),
                "fixture {id}: {actual} not in {one_of:?}"
            );
            return;
        }

        match spec.get("type").and_then(JsonValue::as_str) {
            Some("integer") => {
                let n = actual
                    .as_i64()
                    .unwrap_or_else(|| panic!("fixture {id}: expected integer, got {actual}"));
                if let Some(min) = spec.get("min").and_then(JsonValue::as_i64) {
                    assert!(n >= min, "fixture {id}: {n} < {min}");
                }
                if let Some(max) = spec.get("max").and_then(JsonValue::as_i64) {
                    assert!(n <= max, "fixture {id}: {n} > {max}");
                }
            }
            Some("number") => {
                let f = actual
                    .as_f64()
                    .unwrap_or_else(|| panic!("fixture {id}: expected number, got {actual}"));
                if let Some(min) = spec.get("min").and_then(JsonValue::as_f64) {
                    assert!(f >= min, "fixture {id}: {f} < {min}");
                }
                if let Some(max) = spec.get("max").and_then(JsonValue::as_f64) {
                    assert!(f <= max, "fixture {id}: {f} > {max}");
                }
            }
            Some("string") => {
                let s = actual
                    .as_str()
                    .unwrap_or_else(|| panic!("fixture {id}: expected string, got {actual}"));
                if let Some(len) = spec.get("length").and_then(JsonValue::as_u64) {
                    assert_eq!(s.len() as u64, len, "fixture {id}: length mismatch for {s}");
                }
                if let Some(pat) = spec.get("pattern").and_then(JsonValue::as_str) {
                    match id {
                        "fn-random-str" => assert!(s.chars().all(|c| c.is_ascii_alphanumeric())),
                        "fn-id-uuid" => assert_eq!(s.len(), 36),
                        "fn-id-uuid-short" => assert_eq!(s.len(), 32),
                        "fn-id-snowflake" => {
                            assert!(
                                (15..=20).contains(&s.len())
                                    && s.chars().all(|c| c.is_ascii_digit())
                            )
                        }
                        "fn-time-now-iso" => {
                            assert!(chrono::DateTime::parse_from_rfc3339(s).is_ok())
                        }
                        _ => panic!("unhandled pattern {pat} for {id}"),
                    }
                }
            }
            Some("boolean") => assert!(actual.is_boolean(), "fixture {id}: expected boolean"),
            Some("array") => {
                let arr = actual
                    .as_array()
                    .unwrap_or_else(|| panic!("fixture {id}: expected array, got {actual}"));
                if let Some(len) = spec.get("length").and_then(JsonValue::as_u64) {
                    assert_eq!(arr.len() as u64, len, "fixture {id}: length mismatch");
                }
                if spec.get("unique").and_then(JsonValue::as_bool) == Some(true) {
                    let set: HashSet<String> = arr.iter().map(JsonValue::to_string).collect();
                    assert_eq!(set.len(), arr.len(), "fixture {id}: expected unique items");
                }
                if let Some(subset) = spec.get("subset_of").and_then(JsonValue::as_array) {
                    for item in arr {
                        assert!(
                            subset.contains(item),
                            "fixture {id}: {item} not in {subset:?}"
                        );
                    }
                }
            }
            _ => assert_eq!(actual, expected, "fixture {id} map literal match failed"),
        }
    }
}
