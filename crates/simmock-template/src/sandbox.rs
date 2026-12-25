//! Sandboxed `minijinja` evaluator, balanced `${...}` scanner, read-only containers,
//! and `simmock-faker` bridge for `simmock-template`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use minijinja::value::{Enumerator, Object, ObjectRepr, Value, ValueKind};
use minijinja::{Environment, Error as JinjaError, ErrorKind, State, UndefinedBehavior};
use simmock_faker::{
    find_method_doc, FakerArg, FakerEngine, FakerError, FakerValue, EMBEDDED_LOCALES,
};

use crate::budget::RenderBudget;
use crate::error::{
    decode_sentinel_from_str, encode_jinja_error, extract_bilingual_error, BilingualError,
    BILINGUAL_ERR_PREFIX,
};
use crate::functions::{register_builtin_functions, TemplateRuntimeState};
use crate::http::GuardedHttpClient;

/// Default `minijinja` fuel limit per evaluated expression to prevent CPU spin.
pub const DEFAULT_MINIJINJA_FUEL: u64 = 50_000;

const FORBIDDEN_CONTAINER_METHODS: &[&str] = &[
    "pop",
    "popitem",
    "clear",
    "append",
    "push",
    "insert",
    "remove",
    "sort",
    "reverse",
    "update",
    "setdefault",
    "extend",
];

fn is_forbidden_method(method: &str) -> bool {
    FORBIDDEN_CONTAINER_METHODS.contains(&method)
}

fn forbidden_method_error(method: &str) -> JinjaError {
    encode_jinja_error(
        ErrorKind::InvalidOperation,
        &BilingualError::template_forbidden_method(method),
    )
}

/// Read-only map wrapper exposed to templates so mutable dictionary methods are blocked.
#[derive(Debug, Clone)]
pub struct ReadOnlyMap {
    entries: Vec<(String, Value)>,
    index: HashMap<String, usize>,
}

impl ReadOnlyMap {
    /// Creates a [`ReadOnlyMap`] from a `serde_json` object, preserving entry order.
    #[must_use]
    pub fn from_json(map: &serde_json::Map<String, serde_json::Value>) -> Self {
        let mut entries = Vec::with_capacity(map.len());
        let mut index = HashMap::with_capacity(map.len());
        for (i, (k, v)) in map.iter().enumerate() {
            index.insert(k.clone(), i);
            entries.push((k.clone(), json_to_jinja(v)));
        }
        Self { entries, index }
    }

    fn get_str(&self, key: &str) -> Option<&Value> {
        self.index.get(key).map(|&idx| &self.entries[idx].1)
    }
}

impl Object for ReadOnlyMap {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get_value_by_str(key.as_str()?)
    }

    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        self.get_str(key).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        let pairs: Vec<(Value, Value)> = self
            .entries
            .iter()
            .map(|(k, v)| (Value::from(k.as_str()), v.clone()))
            .collect();
        Enumerator::KeyValueIter(Box::new(pairs.into_iter()))
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.entries.len())
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        if is_forbidden_method(method) {
            return Err(forbidden_method_error(method));
        }

        match method {
            "get" => map_get(args, |key| self.get_str(key).cloned()),
            "keys" => {
                ensure_zero_method_args("keys", args)?;
                let keys = self
                    .entries
                    .iter()
                    .map(|(k, _)| Value::from(k.as_str()))
                    .collect();
                Ok(Value::from_object(ReadOnlySeq::new(keys)))
            }
            "values" => {
                ensure_zero_method_args("values", args)?;
                let vals = self.entries.iter().map(|(_, v)| v.clone()).collect();
                Ok(Value::from_object(ReadOnlySeq::new(vals)))
            }
            "items" => {
                ensure_zero_method_args("items", args)?;
                let pairs = self
                    .entries
                    .iter()
                    .map(|(k, v)| {
                        Value::from_object(ReadOnlySeq::new(vec![
                            Value::from(k.as_str()),
                            v.clone(),
                        ]))
                    })
                    .collect();
                Ok(Value::from_object(ReadOnlySeq::new(pairs)))
            }
            _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
        }
    }
}

/// Non-enumerable, non-renderable namespace container for `env`, `vars`, and dynamic `vars.<set_slug>` sets.
#[derive(Debug, Clone)]
struct NamespaceMap {
    namespace: Cow<'static, str>,
    inner: ReadOnlyMap,
}

impl NamespaceMap {
    fn new(namespace: impl Into<Cow<'static, str>>, inner: ReadOnlyMap) -> Self {
        Self {
            namespace: namespace.into(),
            inner,
        }
    }

    fn new_owned(namespace: String, inner: ReadOnlyMap) -> Self {
        Self::new(Cow::Owned(namespace), inner)
    }

    fn from_env_json(map: &serde_json::Map<String, serde_json::Value>) -> Self {
        Self::new("env", ReadOnlyMap::from_json(map))
    }

    fn from_vars_json(map: &serde_json::Map<String, serde_json::Value>) -> Self {
        let mut entries = Vec::with_capacity(map.len());
        let mut index = HashMap::with_capacity(map.len());
        for (i, (k, v)) in map.iter().enumerate() {
            index.insert(k.clone(), i);
            let wrapped = match v {
                serde_json::Value::Object(set_map) => Value::from_object(
                    NamespaceMap::new_owned(format!("vars.{k}"), ReadOnlyMap::from_json(set_map)),
                ),
                _ => json_to_jinja(v),
            };
            entries.push((k.clone(), wrapped));
        }
        Self::new("vars", ReadOnlyMap { entries, index })
    }
}

impl Object for NamespaceMap {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.get_value_by_str(key.as_str()?)
    }

    fn get_value_by_str(self: &Arc<Self>, key: &str) -> Option<Value> {
        self.inner.get_str(key).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::NonEnumerable
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        if is_forbidden_method(method) {
            return Err(forbidden_method_error(method));
        }

        match method {
            "get" => map_get(args, |key| self.inner.get_str(key).cloned()),
            "keys" | "values" | "items" => Err(encode_jinja_error(
                ErrorKind::InvalidOperation,
                &BilingualError::template_namespace_not_renderable(&self.namespace),
            )),
            _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
        }
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let err = BilingualError::template_namespace_not_renderable(&self.namespace);
        match serde_json::to_string(&err) {
            Ok(json) => write!(f, "{BILINGUAL_ERR_PREFIX}{json}"),
            Err(_) => write!(f, "{err}"),
        }
    }
}

/// Read-only sequence wrapper exposed to templates so mutable list methods are blocked.
#[derive(Debug, Clone)]
pub struct ReadOnlySeq {
    items: Vec<Value>,
}

impl ReadOnlySeq {
    /// Creates a [`ReadOnlySeq`] from pre-converted `minijinja` values.
    #[must_use]
    pub fn new(items: Vec<Value>) -> Self {
        Self { items }
    }

    /// Creates a [`ReadOnlySeq`] from a `serde_json` slice.
    #[must_use]
    pub fn from_json(items: &[serde_json::Value]) -> Self {
        Self {
            items: items.iter().map(json_to_jinja).collect(),
        }
    }
}

impl Object for ReadOnlySeq {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Seq
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        let idx = key.as_usize()?;
        self.items.get(idx).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Seq(self.items.len())
    }

    fn enumerator_len(self: &Arc<Self>) -> Option<usize> {
        Some(self.items.len())
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        if is_forbidden_method(method) {
            return Err(forbidden_method_error(method));
        }

        match method {
            "count" => seq_count(&self.items, args),
            "index" => seq_index(&self.items, args),
            _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
        }
    }
}

fn map_get(
    args: &[Value],
    lookup: impl FnOnce(&str) -> Option<Value>,
) -> Result<Value, JinjaError> {
    if args.is_empty() || args.len() > 2 {
        return Err(encode_jinja_error(
            ErrorKind::InvalidOperation,
            &BilingualError::template_invalid_argument(
                "get",
                "期望 1 或 2 个参数 (key, default?)",
                "expected 1 or 2 arguments (key, default?)",
            ),
        ));
    }
    if args[0].is_undefined() {
        return Err(JinjaError::from(ErrorKind::UndefinedError));
    }
    if let Some(key) = args[0].as_str() {
        if let Some(found) = lookup(key) {
            return Ok(found);
        }
    }
    if args.len() == 2 {
        Ok(args[1].clone())
    } else {
        Ok(Value::from(()))
    }
}

fn seq_count(items: &[Value], args: &[Value]) -> Result<Value, JinjaError> {
    if args.len() != 1 {
        return Err(encode_jinja_error(
            ErrorKind::InvalidOperation,
            &BilingualError::template_invalid_argument(
                "count",
                "期望恰好 1 个参数",
                "expected exactly 1 argument",
            ),
        ));
    }
    if args[0].is_undefined() {
        return Err(JinjaError::from(ErrorKind::UndefinedError));
    }
    let target = &args[0];
    let count = items.iter().filter(|item| *item == target).count();
    Ok(Value::from(count as i64))
}

fn seq_index(items: &[Value], args: &[Value]) -> Result<Value, JinjaError> {
    if args.is_empty() || args.len() > 3 {
        return Err(encode_jinja_error(
            ErrorKind::InvalidOperation,
            &BilingualError::template_invalid_argument(
                "index",
                "期望 1 到 3 个参数 (value, start?, stop?)",
                "expected 1 to 3 arguments (value, start?, stop?)",
            ),
        ));
    }
    if args[0].is_undefined() {
        return Err(JinjaError::from(ErrorKind::UndefinedError));
    }
    let len = items.len();
    let start = match args.get(1) {
        Some(v) => clamp_slice_bound(v, len, "index")?,
        None => 0,
    };
    let stop = match args.get(2) {
        Some(v) => clamp_slice_bound(v, len, "index")?,
        None => len,
    };
    if start < stop {
        if let Some(rel) = items[start..stop].iter().position(|item| item == &args[0]) {
            return Ok(Value::from((start + rel) as i64));
        }
    }
    Err(encode_jinja_error(
        ErrorKind::InvalidOperation,
        &BilingualError::template_invalid_argument(
            "index",
            "序列中未找到目标元素",
            "value is not in sequence",
        ),
    ))
}

fn ensure_zero_method_args(method: &str, args: &[Value]) -> Result<(), JinjaError> {
    if args.is_empty() {
        return Ok(());
    }
    Err(encode_jinja_error(
        ErrorKind::TooManyArguments,
        &BilingualError::template_invalid_argument(
            method,
            format!("不接受参数，但收到 {} 个参数", args.len()),
            format!("expected 0 arguments, got {}", args.len()),
        ),
    ))
}

fn clamp_slice_bound(val: &Value, len: usize, func: &str) -> Result<usize, JinjaError> {
    if val.is_undefined() {
        return Err(JinjaError::from(ErrorKind::UndefinedError));
    }
    let idx = i64::try_from(val.clone()).map_err(|_| {
        encode_jinja_error(
            ErrorKind::InvalidOperation,
            &BilingualError::template_invalid_argument(
                func,
                "索引边界必须为整数",
                "slice bound must be an integer",
            ),
        )
    })?;
    if idx < 0 {
        let adjusted = (len as i128) + i128::from(idx);
        Ok(adjusted.max(0) as usize)
    } else {
        Ok(usize::try_from(idx).unwrap_or(usize::MAX).min(len))
    }
}

/// Deferred error object returned when a `faker` member is accessed without trailing `()`.
#[derive(Debug, Clone)]
pub struct DeferredFakerErrorObject(pub BilingualError);

impl DeferredFakerErrorObject {
    /// Returns the underlying structured [`BilingualError`].
    #[must_use]
    pub fn error(&self) -> &BilingualError {
        &self.0
    }
}

impl Object for DeferredFakerErrorObject {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, _key: &Value) -> Option<Value> {
        Some(Value::from(encode_jinja_error(
            ErrorKind::InvalidOperation,
            &self.0,
        )))
    }

    fn call(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        _args: &[Value],
    ) -> Result<Value, JinjaError> {
        Err(encode_jinja_error(ErrorKind::InvalidOperation, &self.0))
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        _method: &str,
        _args: &[Value],
    ) -> Result<Value, JinjaError> {
        Err(encode_jinja_error(ErrorKind::InvalidOperation, &self.0))
    }

    fn render(self: &Arc<Self>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match serde_json::to_string(&self.0) {
            Ok(json) => write!(f, "{BILINGUAL_ERR_PREFIX}{json}"),
            Err(_) => write!(f, "{}", self.0),
        }
    }
}

/// Locale-bound `faker` object supporting `${faker.method(...)}` and `${faker_<short>.method(...)}`.
#[derive(Debug, Clone)]
pub struct FakerObject {
    engine: Arc<Mutex<FakerEngine>>,
    locale_override: Option<String>,
}

impl FakerObject {
    /// Creates a [`FakerObject`] using the engine's active locale.
    #[must_use]
    pub fn new(engine: Arc<Mutex<FakerEngine>>) -> Self {
        Self {
            engine,
            locale_override: None,
        }
    }

    /// Creates a [`FakerObject`] pinned to a specific locale override.
    #[must_use]
    pub fn with_locale(engine: Arc<Mutex<FakerEngine>>, locale: impl Into<String>) -> Self {
        Self {
            engine,
            locale_override: Some(locale.into()),
        }
    }

    fn with_locked_engine<R>(
        &self,
        f: impl FnOnce(&mut FakerEngine) -> R,
    ) -> Result<R, JinjaError> {
        let mut guard = self.engine.lock().map_err(|_| {
            encode_jinja_error(
                ErrorKind::InvalidOperation,
                &BilingualError::template_invalid_argument(
                    "faker",
                    "Faker 引擎互斥锁已损坏",
                    "Faker engine mutex is poisoned",
                ),
            )
        })?;

        let prev_locale = self
            .locale_override
            .as_deref()
            .map(|loc| {
                let prev = guard.locale_code();
                guard.set_locale(Some(loc));
                prev
            });

        let result = f(&mut guard);

        if let Some(prev) = prev_locale {
            guard.set_locale(Some(prev));
        }

        Ok(result)
    }

    fn invoke_method(&self, method: &str, args: &[Value]) -> Result<Value, JinjaError> {
        for arg in args {
            if let Some(deferred) = arg.downcast_object_ref::<DeferredFakerErrorObject>() {
                return Err(encode_jinja_error(
                    ErrorKind::InvalidOperation,
                    deferred.error(),
                ));
            }
            if arg.is_undefined() {
                return Err(JinjaError::from(ErrorKind::UndefinedError));
            }
        }

        self.with_locked_engine(|engine| {
            let locale_code = engine.locale_code();
            let Some(doc) = find_method_doc(method) else {
                let err = BilingualError::from(FakerError::unknown_member(method, locale_code));
                return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
            };
            if doc.cn_only && locale_code != "zh_CN" {
                let err = BilingualError::from(FakerError::locale_concept_unsupported(
                    method,
                    locale_code,
                ));
                return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
            }

            let faker_args = convert_jinja_args_to_faker(method, args)?;
            let val = engine.call(method, &faker_args).map_err(|err| {
                encode_jinja_error(ErrorKind::InvalidOperation, &BilingualError::from(err))
            })?;
            Ok(faker_value_to_jinja(val))
        })?
    }

    fn member_without_parens(&self, key: &Value) -> Option<Value> {
        let member = key.as_str()?;
        let err = match self.with_locked_engine(|engine| {
            BilingualError::from(engine.missing_parens_error(member))
        }) {
            Ok(err) => err,
            Err(jinja_err) => return Some(Value::from(jinja_err)),
        };
        Some(Value::from_object(DeferredFakerErrorObject(err)))
    }
}

impl Object for FakerObject {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.member_without_parens(key)
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        self.invoke_method(method, args)
    }
}

/// Top-level `faker` binding supporting both `faker.method(...)` and `faker('locale').method(...)`.
#[derive(Debug, Clone)]
pub struct FakerCallFactory {
    default_object: FakerObject,
}

impl FakerCallFactory {
    /// Creates a new [`FakerCallFactory`] backed by the shared [`FakerEngine`].
    #[must_use]
    pub fn new(engine: Arc<Mutex<FakerEngine>>) -> Self {
        Self {
            default_object: FakerObject::new(engine),
        }
    }
}

impl Object for FakerCallFactory {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Plain
    }

    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        self.default_object.member_without_parens(key)
    }

    fn call(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        if args.len() != 1 {
            let err = BilingualError::from(FakerError::invalid_argument(
                "faker",
                format!("期望恰好 1 个语种字符串参数，但收到 {} 个", args.len()),
                format!("expected exactly 1 locale string argument, got {}", args.len()),
            ));
            return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
        }
        if args[0].is_undefined() {
            return Err(JinjaError::from(ErrorKind::UndefinedError));
        }
        let Some(locale) = args[0].as_str() else {
            let err = BilingualError::from(FakerError::invalid_argument(
                "faker",
                "语种参数必须为字符串",
                "locale argument must be a string",
            ));
            return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
        };
        Ok(Value::from_object(FakerObject::with_locale(
            Arc::clone(&self.default_object.engine),
            locale,
        )))
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[Value],
    ) -> Result<Value, JinjaError> {
        self.default_object.invoke_method(method, args)
    }
}

fn convert_jinja_args_to_faker(method: &str, args: &[Value]) -> Result<Vec<FakerArg>, JinjaError> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        let converted = match arg.kind() {
            ValueKind::String => FakerArg::String(arg.as_str().unwrap_or_default().to_owned()),
            ValueKind::Bool => FakerArg::Bool(arg.is_true()),
            ValueKind::None => FakerArg::Null,
            ValueKind::Number if arg.is_integer() => {
                let n = i64::try_from(arg.clone()).map_err(|_| {
                    encode_jinja_error(
                        ErrorKind::InvalidOperation,
                        &BilingualError::from(FakerError::invalid_argument(
                            method,
                            "整数参数超出 i64 范围",
                            "integer argument exceeds i64 range",
                        )),
                    )
                })?;
                FakerArg::Int(n)
            }
            other => {
                let err = BilingualError::from(FakerError::invalid_argument(
                    method,
                    format!("不支持的参数类型 `{other}`"),
                    format!("unsupported argument type `{other}`"),
                ));
                return Err(encode_jinja_error(ErrorKind::InvalidOperation, &err));
            }
        };
        out.push(converted);
    }
    Ok(out)
}

fn faker_value_to_jinja(val: FakerValue) -> Value {
    match val {
        FakerValue::String(s) => Value::from(s),
        FakerValue::Int(n) => Value::from(n),
        FakerValue::Float(f) => Value::from(f),
        FakerValue::Bytes(b) => Value::from_bytes(b),
    }
}

/// Converts a [`serde_json::Value`] into a read-only [`minijinja::Value`].
#[must_use]
pub fn json_to_jinja(val: &serde_json::Value) -> Value {
    match val {
        serde_json::Value::Null => Value::from(()),
        serde_json::Value::Bool(b) => Value::from(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else if let Some(f) = n.as_f64() {
                Value::from(f)
            } else {
                Value::from(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(arr) => Value::from_object(ReadOnlySeq::from_json(arr)),
        serde_json::Value::Object(map) => Value::from_object(ReadOnlyMap::from_json(map)),
    }
}

/// Converts a root template context [`serde_json::Value`] into a [`minijinja::Value`],
/// wrapping `env`, `vars`, and every dynamic object entry under `vars` as non-renderable
/// [`NamespaceMap`] containers.
pub(crate) fn context_to_jinja(val: &serde_json::Value) -> Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut entries = Vec::with_capacity(map.len());
            let mut index = HashMap::with_capacity(map.len());
            for (i, (k, v)) in map.iter().enumerate() {
                index.insert(k.clone(), i);
                let wrapped = match (k.as_str(), v) {
                    ("env", serde_json::Value::Object(env_map)) => {
                        Value::from_object(NamespaceMap::from_env_json(env_map))
                    }
                    ("vars", serde_json::Value::Object(vars_map)) => {
                        Value::from_object(NamespaceMap::from_vars_json(vars_map))
                    }
                    _ => json_to_jinja(v),
                };
                entries.push((k.clone(), wrapped));
            }
            Value::from_object(ReadOnlyMap { entries, index })
        }
        _ => json_to_jinja(val),
    }
}

/// Converts a [`minijinja::Value`] back into a native [`serde_json::Value`].
///
/// # Errors
///
/// Returns [`BilingualError`] when the value is undefined, invalid, non-finite float,
/// or a deferred Faker access error.
pub fn jinja_to_json(val: &Value) -> Result<serde_json::Value, BilingualError> {
    if let Some(deferred) = val.downcast_object_ref::<DeferredFakerErrorObject>() {
        return Err(deferred.error().clone());
    }
    if let Some(ns) = val.downcast_object_ref::<NamespaceMap>() {
        return Err(BilingualError::template_namespace_not_renderable(&ns.namespace));
    }

    match val.kind() {
        ValueKind::Undefined => Err(BilingualError::template_undefined_variable(
            "模板表达式求值结果为未定义变量",
            "Template expression evaluated to an undefined variable",
        )),
        ValueKind::None => Ok(serde_json::Value::Null),
        ValueKind::Bool => Ok(serde_json::Value::Bool(val.is_true())),
        ValueKind::Number => {
            if val.is_integer() {
                if let Ok(i) = i64::try_from(val.clone()) {
                    return Ok(serde_json::Value::Number(i.into()));
                }
                if let Ok(u) = u64::try_from(val.clone()) {
                    return Ok(serde_json::Value::Number(u.into()));
                }
            }
            let f = f64::try_from(val.clone()).map_err(|_| {
                BilingualError::template_invalid_argument(
                    "number",
                    "无法将模板数值转换为 JSON 数值",
                    "Failed to convert template number into JSON number",
                )
            })?;
            serde_json::Number::from_f64(f)
                .map(serde_json::Value::Number)
                .ok_or_else(|| {
                    BilingualError::template_invalid_argument(
                        "number",
                        "非法的浮点数值（NaN 或 Infinity）",
                        "Non-finite floating-point value (NaN or Infinity) is not valid JSON",
                    )
                })
        }
        ValueKind::String => {
            let s = val.as_str().unwrap_or_default();
            if let Some(decoded) = decode_sentinel_from_str(s) {
                return Err(decoded);
            }
            Ok(serde_json::Value::String(s.to_owned()))
        }
        ValueKind::Bytes => {
            let bytes = val.as_bytes().unwrap_or_default();
            Ok(serde_json::Value::Array(
                bytes.iter().map(|&b| serde_json::Value::from(b)).collect(),
            ))
        }
        ValueKind::Seq | ValueKind::Iterable => {
            let iter = val.try_iter().map_err(|e| extract_bilingual_error(&e))?;
            let mut items = Vec::new();
            for item in iter {
                items.push(jinja_to_json(&item)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        ValueKind::Map => {
            let iter = val.try_iter().map_err(|e| extract_bilingual_error(&e))?;
            let mut map = serde_json::Map::new();
            for key in iter {
                let key_str = key
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| key.to_string());
                let entry_val = val.get_item(&key).map_err(|e| extract_bilingual_error(&e))?;
                map.insert(key_str, jinja_to_json(&entry_val)?);
            }
            Ok(serde_json::Value::Object(map))
        }
        ValueKind::Plain => {
            let rendered = val.to_string();
            if let Some(decoded) = decode_sentinel_from_str(&rendered) {
                return Err(decoded);
            }
            Ok(serde_json::Value::String(rendered))
        }
        ValueKind::Invalid | _ => {
            let rendered = val.to_string();
            if let Some(decoded) = decode_sentinel_from_str(&rendered) {
                return Err(decoded);
            }
            Err(BilingualError::template_invalid_argument(
                "template",
                format!("模板求值产生无效或不支持的值：{rendered}"),
                format!("Template evaluation produced invalid or unsupported value: {rendered}"),
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplateSegment {
    Literal(String),
    Expr(String),
}

fn scan_template_segments(input: &str) -> Result<Vec<TemplateSegment>, BilingualError> {
    let bytes = input.as_bytes();
    let mut segments: Vec<TemplateSegment> = Vec::new();
    let mut literal_buf = String::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut run_end = i + 1;
            while run_end < bytes.len() && bytes[run_end] == b'$' {
                run_end += 1;
            }
            let dollar_count = run_end - i;

            if bytes.get(run_end) == Some(&b'{') {
                for _ in 0..(dollar_count / 2) {
                    literal_buf.push('$');
                }
                if dollar_count % 2 == 1 {
                    if !literal_buf.is_empty() {
                        segments.push(TemplateSegment::Literal(std::mem::take(&mut literal_buf)));
                    }
                    let (expr, next_idx) = scan_balanced_expr(input, run_end)?;
                    segments.push(TemplateSegment::Expr(expr.to_owned()));
                    i = next_idx;
                    continue;
                }
                i = run_end;
                continue;
            }

            literal_buf.push_str(&input[i..run_end]);
            i = run_end;
            continue;
        }

        let ch = input[i..]
            .chars()
            .next()
            .expect("i < bytes.len() guarantees valid char");
        literal_buf.push(ch);
        i += ch.len_utf8();
    }

    if !literal_buf.is_empty() {
        segments.push(TemplateSegment::Literal(literal_buf));
    }

    Ok(segments)
}

fn scan_balanced_expr(input: &str, open_brace_idx: usize) -> Result<(&str, usize), BilingualError> {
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
                let expr = &input[open_brace_idx + 1..pos];
                return Ok((expr, pos + 1));
            }
        }
        pos += 1;
    }

    Err(BilingualError::template_syntax_error(
        "模板表达式缺少闭合的 `}`",
        "Unclosed `${...}` template expression: missing closing `}`",
    ))
}

fn register_safe_filters(env: &mut Environment<'static>) {
    use minijinja::filters;

    env.add_filter("lower", filters::lower);
    env.add_filter("upper", filters::upper);
    env.add_filter("trim", filters::trim);
    env.add_filter("string", filters::string);
    env.add_filter("length", filters::length);
    env.add_filter("int", filters::int);
    env.add_filter("float", filters::float);
    env.add_filter("first", filters::first);
    env.add_filter("last", filters::last);
    env.add_filter("join", filters::join);
    env.add_filter("replace", filters::replace);
    env.add_filter("default", filters::default);
    env.add_filter("split", filters::split);
    env.add_filter("abs", filters::abs);
    env.add_filter("round", filters::round);
}

fn register_safe_tests(env: &mut Environment<'static>) {
    use minijinja::tests;

    env.add_test("undefined", tests::is_undefined);
    env.add_test("defined", tests::is_defined);
    env.add_test("none", tests::is_none);
    env.add_test("boolean", tests::is_boolean);
    env.add_test("odd", tests::is_odd);
    env.add_test("even", tests::is_even);
    env.add_test("divisibleby", tests::is_divisibleby);
    env.add_test("number", tests::is_number);
    env.add_test("integer", tests::is_integer);
    env.add_test("int", tests::is_integer);
    env.add_test("float", tests::is_float);
    env.add_test("string", tests::is_string);
    env.add_test("sequence", tests::is_sequence);
    env.add_test("iterable", tests::is_iterable);
    env.add_test("mapping", tests::is_mapping);
    env.add_test("startingwith", tests::is_startingwith);
    env.add_test("endingwith", tests::is_endingwith);
    env.add_test("lower", tests::is_lower);
    env.add_test("upper", tests::is_upper);
    env.add_test("eq", tests::is_eq);
    env.add_test("equalto", tests::is_eq);
    env.add_test("==", tests::is_eq);
    env.add_test("ne", tests::is_ne);
    env.add_test("!=", tests::is_ne);
    env.add_test("lt", tests::is_lt);
    env.add_test("lessthan", tests::is_lt);
    env.add_test("<", tests::is_lt);
    env.add_test("le", tests::is_le);
    env.add_test("<=", tests::is_le);
    env.add_test("gt", tests::is_gt);
    env.add_test("greaterthan", tests::is_gt);
    env.add_test(">", tests::is_gt);
    env.add_test("ge", tests::is_ge);
    env.add_test(">=", tests::is_ge);
    env.add_test("in", tests::is_in);
    env.add_test("true", tests::is_true);
    env.add_test("false", tests::is_false);
}

fn register_faker_globals(env: &mut Environment<'static>, faker: Arc<Mutex<FakerEngine>>) {
    env.add_global(
        "faker",
        Value::from_object(FakerCallFactory::new(Arc::clone(&faker))),
    );

    for locale in &EMBEDDED_LOCALES {
        let code = locale.code.as_ref();
        let full_name = format!("faker_{}", code.to_ascii_lowercase());
        env.add_global(
            full_name.clone(),
            Value::from_object(FakerObject::with_locale(Arc::clone(&faker), code)),
        );

        let short_name = format!("faker_{}", locale.short_code.as_ref().to_ascii_lowercase());
        if short_name != full_name {
            env.add_global(
                short_name,
                Value::from_object(FakerObject::with_locale(Arc::clone(&faker), code)),
            );
        }
    }
}

/// Sandboxed template evaluator handling `${...}` interpolation, `$${` escaping,
/// read-only containers, and `simmock-faker` bridge globals.
#[derive(Debug)]
pub struct SandboxEvaluator {
    env: Environment<'static>,
    faker: Arc<Mutex<FakerEngine>>,
    runtime_state: Arc<Mutex<TemplateRuntimeState>>,
}

impl Default for SandboxEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxEvaluator {
    /// Creates a [`SandboxEvaluator`] with default `FakerEngine` locale (`zh_CN`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_faker(Arc::new(Mutex::new(FakerEngine::new(None))))
    }

    /// Creates a [`SandboxEvaluator`] backed by an existing shared [`FakerEngine`].
    #[must_use]
    pub fn with_faker(faker: Arc<Mutex<FakerEngine>>) -> Self {
        Self::with_faker_and_state(faker, Arc::new(Mutex::new(TemplateRuntimeState::default())))
    }

    /// Creates a [`SandboxEvaluator`] backed by shared [`FakerEngine`] and [`TemplateRuntimeState`].
    #[must_use]
    pub fn with_faker_and_state(
        faker: Arc<Mutex<FakerEngine>>,
        runtime_state: Arc<Mutex<TemplateRuntimeState>>,
    ) -> Self {
        let env = Self::build_base_env_with_state(Arc::clone(&faker), Arc::clone(&runtime_state));
        Self {
            env,
            faker,
            runtime_state,
        }
    }

    /// Creates a [`SandboxEvaluator`] with an optional locale and deterministic RNG seed.
    #[must_use]
    pub fn with_locale_and_seed(locale: Option<&str>, seed: Option<u64>) -> Self {
        Self::with_locale_seed_and_budget(locale, seed, RenderBudget::default())
    }

    /// Creates a [`SandboxEvaluator`] with an optional locale, deterministic RNG seed, and [`RenderBudget`].
    #[must_use]
    pub fn with_locale_seed_and_budget(
        locale: Option<&str>,
        seed: Option<u64>,
        budget: RenderBudget,
    ) -> Self {
        let (engine, state) = match seed {
            Some(s) => (
                FakerEngine::with_seed(locale, s),
                TemplateRuntimeState::with_seed(s, budget),
            ),
            None => (FakerEngine::new(locale), TemplateRuntimeState::new(budget)),
        };
        Self::with_faker_and_state(Arc::new(Mutex::new(engine)), Arc::new(Mutex::new(state)))
    }

    /// Creates a [`SandboxEvaluator`] from a preconfigured [`minijinja::Environment`] and [`FakerEngine`].
    #[must_use]
    pub fn from_env(env: Environment<'static>, faker: Arc<Mutex<FakerEngine>>) -> Self {
        Self {
            env,
            faker,
            runtime_state: Arc::new(Mutex::new(TemplateRuntimeState::default())),
        }
    }

    /// Builds a base sandboxed [`minijinja::Environment`] with `UndefinedBehavior::Strict`,
    /// safe built-in filters, all `faker*` globals, and all non-HTTP built-in functions.
    #[must_use]
    pub fn build_base_env(faker: Arc<Mutex<FakerEngine>>) -> Environment<'static> {
        Self::build_base_env_with_state(
            faker,
            Arc::new(Mutex::new(TemplateRuntimeState::default())),
        )
    }

    /// Builds a base sandboxed [`minijinja::Environment`] wired to a shared [`TemplateRuntimeState`].
    #[must_use]
    pub fn build_base_env_with_state(
        faker: Arc<Mutex<FakerEngine>>,
        runtime_state: Arc<Mutex<TemplateRuntimeState>>,
    ) -> Environment<'static> {
        let mut env = Environment::empty();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_fuel(Some(DEFAULT_MINIJINJA_FUEL));
        env.set_unknown_method_callback(|_state, value, method, args| {
            let is_container = matches!(
                value.kind(),
                ValueKind::Map | ValueKind::Seq | ValueKind::Iterable
            );
            if is_container && is_forbidden_method(method) {
                return Err(forbidden_method_error(method));
            }
            match value.kind() {
                ValueKind::Map => match method {
                    "get" => map_get(args, |key| {
                        value
                            .get_item(&Value::from(key))
                            .ok()
                            .filter(|v| !v.is_undefined())
                    }),
                    "keys" => {
                        ensure_zero_method_args("keys", args)?;
                        let keys: Vec<Value> = value.try_iter()?.collect();
                        Ok(Value::from_object(ReadOnlySeq::new(keys)))
                    }
                    "values" => {
                        ensure_zero_method_args("values", args)?;
                        let mut vals = Vec::new();
                        for k in value.try_iter()? {
                            vals.push(value.get_item(&k)?);
                        }
                        Ok(Value::from_object(ReadOnlySeq::new(vals)))
                    }
                    "items" => {
                        ensure_zero_method_args("items", args)?;
                        let mut pairs = Vec::new();
                        for k in value.try_iter()? {
                            let v = value.get_item(&k)?;
                            pairs.push(Value::from_object(ReadOnlySeq::new(vec![k, v])));
                        }
                        Ok(Value::from_object(ReadOnlySeq::new(pairs)))
                    }
                    _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
                },
                ValueKind::Seq | ValueKind::Iterable => match method {
                    "count" => {
                        let items: Vec<Value> = value.try_iter()?.collect();
                        seq_count(&items, args)
                    }
                    "index" => {
                        let items: Vec<Value> = value.try_iter()?.collect();
                        seq_index(&items, args)
                    }
                    _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
                },
                _ => Err(JinjaError::from(ErrorKind::UnknownMethod)),
            }
        });
        register_safe_filters(&mut env);
        register_safe_tests(&mut env);
        register_faker_globals(&mut env, faker);
        register_builtin_functions(&mut env, runtime_state);
        env
    }

    /// Returns the shared [`TemplateRuntimeState`] handle.
    #[must_use]
    pub fn runtime_state(&self) -> &Arc<Mutex<TemplateRuntimeState>> {
        &self.runtime_state
    }

    /// Attaches a [`GuardedHttpClient`] to this evaluator's runtime state.
    #[must_use]
    pub fn with_http_client(self, client: GuardedHttpClient) -> Self {
        self.set_http_client(Some(client));
        self
    }

    /// Sets or clears the [`GuardedHttpClient`] on this evaluator's runtime state.
    pub fn set_http_client(&self, client: Option<GuardedHttpClient>) {
        if let Ok(mut guard) = self.runtime_state.lock() {
            guard.set_http_client(client);
        }
    }

    /// Returns an immutable reference to the underlying [`minijinja::Environment`].
    #[must_use]
    pub fn env(&self) -> &Environment<'static> {
        &self.env
    }

    /// Returns a mutable reference to the underlying [`minijinja::Environment`].
    pub fn env_mut(&mut self) -> &mut Environment<'static> {
        &mut self.env
    }

    /// Returns the shared [`FakerEngine`] handle.
    #[must_use]
    pub fn faker(&self) -> &Arc<Mutex<FakerEngine>> {
        &self.faker
    }

    /// Evaluates a bare expression against a pre-converted `minijinja` context value,
    /// returning the raw [`minijinja::Value`] after checking for undefined/deferred errors.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on empty expression, syntax errors, undefined variables,
    /// forbidden container methods, or Faker errors.
    pub fn eval_expression_with_jinja_ctx(
        &self,
        expr: &str,
        ctx: &Value,
    ) -> Result<Value, BilingualError> {
        if expr.trim().is_empty() {
            return Err(BilingualError::template_syntax_error(
                "模板表达式不能为空",
                "Template expression must not be empty",
            ));
        }

        let compiled = self
            .env
            .compile_expression_owned(expr.to_owned())
            .map_err(|e| attach_expr_context(extract_bilingual_error(&e), expr, ctx))?;
        let val = compiled
            .eval(ctx)
            .map_err(|e| attach_expr_context(extract_bilingual_error(&e), expr, ctx))?;

        if let Some(deferred) = val.downcast_object_ref::<DeferredFakerErrorObject>() {
            return Err(deferred.error().clone());
        }
        if val.is_undefined() {
            return Err(undefined_expr_error(expr, ctx));
        }
        if val.kind() == ValueKind::Invalid {
            let rendered = val.to_string();
            if let Some(decoded) = decode_sentinel_from_str(&rendered) {
                return Err(decoded);
            }
            return Err(BilingualError::template_invalid_argument(
                "template",
                format!("模板求值产生无效值：{rendered}"),
                format!("Template evaluation produced invalid value: {rendered}"),
            ));
        }

        Ok(val)
    }

    /// Evaluates a bare expression (without outer `${...}` delimiters) against a JSON context.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on syntax, undefined variable, forbidden method, or Faker errors.
    pub fn eval_expression(
        &self,
        expr: &str,
        ctx: &serde_json::Value,
    ) -> Result<serde_json::Value, BilingualError> {
        let jinja_ctx = context_to_jinja(ctx);
        let val = self.eval_expression_with_jinja_ctx(expr, &jinja_ctx)?;
        jinja_to_json(&val)
    }

    /// Evaluates a string template against a pre-converted `minijinja` context value.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on unclosed `${`, syntax errors, undefined variables,
    /// forbidden container methods, or Faker errors.
    pub fn eval_string_template_with_jinja_ctx(
        &self,
        template: &str,
        ctx: &Value,
    ) -> Result<serde_json::Value, BilingualError> {
        let segments = scan_template_segments(template)?;
        if let [TemplateSegment::Expr(expr)] = segments.as_slice() {
            let val = self.eval_expression_with_jinja_ctx(expr, ctx)?;
            return jinja_to_json(&val);
        }

        let mut out = String::new();
        for segment in segments {
            match segment {
                TemplateSegment::Literal(lit) => out.push_str(&lit),
                TemplateSegment::Expr(expr) => {
                    let val = self.eval_expression_with_jinja_ctx(&expr, ctx)?;
                    let json_val = jinja_to_json(&val)?;
                    match json_val {
                        serde_json::Value::String(s) => out.push_str(&s),
                        other => out.push_str(&other.to_string()),
                    }
                }
            }
        }
        Ok(serde_json::Value::String(out))
    }

    /// Evaluates a string template under explicit timeout deadline and output byte cap,
    /// checking budget before and after every interpolation segment and bounding any
    /// `http_*` built-in calls to the remaining render time.
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on syntax/evaluation errors or budget exhaustion.
    pub fn eval_string_template_with_jinja_ctx_budget(
        &self,
        template: &str,
        ctx: &Value,
        deadline: Instant,
        timeout_ms: u64,
        max_output_bytes: usize,
    ) -> Result<serde_json::Value, BilingualError> {
        struct DeadlineGuard {
            state: Arc<Mutex<TemplateRuntimeState>>,
            previous: Option<Instant>,
        }
        impl Drop for DeadlineGuard {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.state.lock() {
                    guard.set_render_deadline(self.previous);
                }
            }
        }

        let check_deadline = || -> Result<(), BilingualError> {
            if timeout_ms == 0 || Instant::now() >= deadline {
                return Err(BilingualError::template_budget_exceeded(
                    format!("模板渲染超时（超过 {timeout_ms} ms 预算）"),
                    format!("Template rendering timed out (exceeded {timeout_ms} ms budget)"),
                ));
            }
            Ok(())
        };

        check_deadline()?;
        let previous = self
            .runtime_state
            .lock()
            .ok()
            .and_then(|mut guard| {
                let prev = guard.render_deadline();
                guard.set_render_deadline(Some(deadline));
                prev
            });
        let _guard = DeadlineGuard {
            state: Arc::clone(&self.runtime_state),
            previous,
        };

        let segments = scan_template_segments(template)?;
        if let [TemplateSegment::Expr(expr)] = segments.as_slice() {
            check_deadline()?;
            let val = self.eval_expression_with_jinja_ctx(expr, ctx)?;
            check_deadline()?;
            return jinja_to_json(&val);
        }

        let mut out = String::new();
        for segment in segments {
            check_deadline()?;
            match segment {
                TemplateSegment::Literal(lit) => {
                    if out.len().saturating_add(lit.len()) > max_output_bytes {
                        return Err(BilingualError::template_budget_exceeded(
                            format!(
                                "模板渲染输出大小超过最大字节预算（{max_output_bytes} 字节）"
                            ),
                            format!(
                                "Template output size exceeds max_output_bytes budget ({max_output_bytes} bytes)"
                            ),
                        ));
                    }
                    out.push_str(&lit);
                }
                TemplateSegment::Expr(expr) => {
                    let val = self.eval_expression_with_jinja_ctx(&expr, ctx)?;
                    check_deadline()?;
                    let json_val = jinja_to_json(&val)?;
                    let piece = match json_val {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    if out.len().saturating_add(piece.len()) > max_output_bytes {
                        return Err(BilingualError::template_budget_exceeded(
                            format!(
                                "模板渲染输出大小超过最大字节预算（{max_output_bytes} 字节）"
                            ),
                            format!(
                                "Template output size exceeds max_output_bytes budget ({max_output_bytes} bytes)"
                            ),
                        ));
                    }
                    out.push_str(&piece);
                }
            }
        }
        check_deadline()?;
        Ok(serde_json::Value::String(out))
    }

    /// Evaluates a string template containing `${...}` interpolations and `$${` escapes.
    ///
    /// Pure single-expression strings (`"${expr}"`) preserve native JSON types; mixed strings
    /// render to [`serde_json::Value::String`].
    ///
    /// # Errors
    ///
    /// Returns [`BilingualError`] on unclosed `${`, syntax errors, undefined variables,
    /// forbidden container methods, or Faker errors.
    pub fn eval_string_template(
        &self,
        template: &str,
        ctx: &serde_json::Value,
    ) -> Result<serde_json::Value, BilingualError> {
        let jinja_ctx = context_to_jinja(ctx);
        self.eval_string_template_with_jinja_ctx(template, &jinja_ctx)
    }
}

fn expr_references_request(expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed == "request" {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let needle = b"request";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let left_ok = i == 0 || {
                let ch = bytes[i - 1];
                !(ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'.')
            };
            let right_ok = if i + needle.len() == bytes.len() {
                true
            } else {
                let ch = bytes[i + needle.len()];
                ch == b'.' || ch == b'[' || !(ch.is_ascii_alphanumeric() || ch == b'_')
            };
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn undefined_expr_error(expr: &str, ctx: &Value) -> BilingualError {
    let missing_request = expr_references_request(expr)
        && ctx.get_attr("request").map_or(true, |v| v.is_undefined());
    if missing_request {
        BilingualError::template_undefined_variable(
            format!(
                "未定义的模板变量或表达式：`{expr}`（当前上下文不存在 `request` 对象；`request.*` 仅在 Mock 响应、匹配条件、模板预览及接口前后置步骤中可用）"
            ),
            format!(
                "Undefined template variable or expression: `{expr}` (`request` is not available in this context; `request.*` is only available in Mock responses, match conditions, template previews, and API pre/post steps)"
            ),
        )
    } else {
        BilingualError::template_undefined_variable(
            format!(
                "未定义的模板变量或表达式：`{expr}`（请检查变量名是否存在，或使用 `default(..., '兜底值')` 兜底）"
            ),
            format!(
                "Undefined template variable or expression: `{expr}` (check that the variable exists or wrap it with `default(..., 'fallback')`)"
            ),
        )
    }
}

fn attach_expr_context(err: BilingualError, expr: &str, ctx: &Value) -> BilingualError {
    if err.code == "template.undefined_variable" {
        return undefined_expr_error(expr, ctx);
    }
    if (err.code == "template.syntax_error" || err.code == "template.invalid_argument")
        && !err.zh.contains(expr)
    {
        return BilingualError::new(
            err.code,
            format!("{}（表达式：`{expr}`）", err.zh),
            format!("{} (expression: `{expr}`)", err.en),
        );
    }
    err
}

#[cfg(test)]
mod tests {
    use minijinja::value::Value;
    use serde_json::{json, Value as JsonValue};

    use super::*;

    fn eval() -> SandboxEvaluator {
        SandboxEvaluator::with_locale_and_seed(Some("zh_CN"), Some(2026))
    }

    #[test]
    fn escaping_and_jinja_block_passthrough_work_as_specified() {
        let ev = eval();
        let ctx = json!({ "vars": { "token": "secret" }, "x": "VAL" });

        assert_eq!(
            ev.eval_string_template("Use $${vars.token} in header", &ctx)
                .unwrap(),
            json!("Use ${vars.token} in header")
        );
        assert_eq!(
            ev.eval_string_template("$$${x}", &ctx).unwrap(),
            json!("$VAL")
        );
        assert_eq!(
            ev.eval_string_template("$$$${x}", &ctx).unwrap(),
            json!("$${x}")
        );
        assert_eq!(
            ev.eval_string_template("price $$100", &ctx).unwrap(),
            json!("price $$100")
        );
        assert_eq!(
            ev.eval_string_template("{% if true %}hack{% endif %}", &ctx)
                .unwrap(),
            json!("{% if true %}hack{% endif %}")
        );
        assert_eq!(
            ev.eval_string_template("{# hidden #}", &ctx).unwrap(),
            json!("{# hidden #}")
        );
    }

    #[test]
    fn unclosed_interpolation_and_empty_expr_return_template_syntax_error() {
        let ev = eval();
        let err = ev
            .eval_string_template("hello ${1 + 2", &json!({}))
            .expect_err("unclosed interpolation must fail");
        assert_eq!(err.code, "template.syntax_error");

        let empty_err = ev
            .eval_string_template("${   }", &json!({}))
            .expect_err("empty interpolation must fail");
        assert_eq!(empty_err.code, "template.syntax_error");

        // Escaped $${ without closing } is literal text, not a syntax error
        assert_eq!(
            ev.eval_string_template("literal $${unclosed", &json!({}))
                .unwrap(),
            json!("literal ${unclosed")
        );

        // Balanced nested braces and string literals containing '}' and escaped quotes work
        assert_eq!(
            ev.eval_string_template(
                "${'}' ~ ({\"a}\": 1}.get('a}') | string) ~ \"\\\"}\"}",
                &json!({})
            )
            .unwrap(),
            json!("}1\"}")
        );
    }

    #[test]
    fn single_expression_preserves_native_json_types_while_mixed_renders_string() {
        let ev = eval();
        let ctx = json!({
            "items": ["alpha", "beta", "gamma"],
            "flag_a": true,
            "flag_b": false
        });

        assert_eq!(ev.eval_string_template("${1 + 2}", &ctx).unwrap(), json!(3));
        assert_eq!(
            ev.eval_string_template("${flag_a and not flag_b}", &ctx)
                .unwrap(),
            json!(true)
        );
        assert_eq!(
            ev.eval_string_template("${items[0:2]}", &ctx).unwrap(),
            json!(["alpha", "beta"])
        );
        assert_eq!(
            ev.eval_string_template("${none}", &ctx).unwrap(),
            JsonValue::Null
        );
        assert_eq!(
            ev.eval_string_template("${{'k': 'v'}}", &ctx).unwrap(),
            json!({"k": "v"})
        );
        assert_eq!(
            ev.eval_string_template("id=${1 + 2}", &ctx).unwrap(),
            json!("id=3")
        );
        assert_eq!(
            ev.eval_string_template("ok=${true}", &ctx).unwrap(),
            json!("ok=true")
        );
    }

    #[test]
    fn safe_filters_and_concat_work() {
        let ev = eval();
        let ctx = json!({ "req": { "query": { "tag": "  Checkout  " } }, "nums": [1, 2, 3] });

        assert_eq!(
            ev.eval_string_template("${req.query.tag | trim | lower}", &ctx)
                .unwrap(),
            json!("checkout")
        );
        assert_eq!(
            ev.eval_string_template("${'order-' ~ (42 | string)}", &ctx)
                .unwrap(),
            json!("order-42")
        );
        assert_eq!(
            ev.eval_string_template("${nums | join('-')}", &ctx)
                .unwrap(),
            json!("1-2-3")
        );
        assert_eq!(
            ev.eval_string_template("${nums | first}", &ctx).unwrap(),
            json!(1)
        );
        assert_eq!(
            ev.eval_string_template("${nums | last}", &ctx).unwrap(),
            json!(3)
        );
        assert_eq!(
            ev.eval_string_template("${'a-b-c' | replace('-', '_')}", &ctx)
                .unwrap(),
            json!("a_b_c")
        );
    }

    #[test]
    fn readonly_map_allows_safe_inspection_and_blocks_mutable_methods() {
        let ev = eval();
        let ctx = json!({
            "req": { "headers": { "x-region": "ap-east" } },
            "empty_headers": {},
            "meta": { "a": 1, "b": 2 }
        });

        assert_eq!(
            ev.eval_string_template("${req.headers.get('x-region', 'cn-north')}", &ctx)
                .unwrap(),
            json!("ap-east")
        );
        assert_eq!(
            ev.eval_string_template("${empty_headers.get('x-region', 'cn-north')}", &ctx)
                .unwrap(),
            json!("cn-north")
        );
        assert_eq!(
            ev.eval_string_template("${empty_headers.get('x-region')}", &ctx)
                .unwrap(),
            JsonValue::Null
        );
        assert_eq!(
            ev.eval_string_template("${meta.keys() | length}", &ctx)
                .unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${meta.values()}", &ctx).unwrap(),
            json!([1, 2])
        );
        assert_eq!(
            ev.eval_string_template("${meta.items()}", &ctx).unwrap(),
            json!([["a", 1], ["b", 2]])
        );
        assert_eq!(
            ev.eval_string_template("${'a' in meta}", &ctx).unwrap(),
            json!(true)
        );

        for forbidden in [
            "${meta.pop('a')}",
            "${meta.popitem()}",
            "${meta.clear()}",
            "${meta.update({'c': 3})}",
            "${meta.setdefault('c', 3)}",
        ] {
            let err = ev
                .eval_string_template(forbidden, &ctx)
                .expect_err("mutable map method must fail");
            assert_eq!(
                err.code, "template.forbidden_method",
                "unexpected error for {forbidden}: {err:?}"
            );
        }
    }

    #[test]
    fn readonly_seq_allows_slicing_count_index_and_blocks_mutable_methods() {
        let ev = eval();
        let ctx = json!({ "items": ["a", "b", "a", "c"] });

        assert_eq!(
            ev.eval_string_template("${items[0:2]}", &ctx).unwrap(),
            json!(["a", "b"])
        );
        assert_eq!(
            ev.eval_string_template("${items[-1]}", &ctx).unwrap(),
            json!("c")
        );
        assert_eq!(
            ev.eval_string_template("${items.count('a')}", &ctx)
                .unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${items.index('b')}", &ctx)
                .unwrap(),
            json!(1)
        );
        assert_eq!(
            ev.eval_string_template("${items.index('a', 1, 100)}", &ctx)
                .unwrap(),
            json!(2)
        );

        // Out-of-range indexing and missing index() fail safely without panicking
        let missing_idx_err = ev
            .eval_string_template("${items.index('missing')}", &ctx)
            .expect_err("missing item in index() must return structured error");
        assert_eq!(missing_idx_err.code, "template.invalid_argument");

        let oob_err = ev
            .eval_string_template("${items[99]}", &ctx)
            .expect_err("out-of-bounds index must return undefined variable");
        assert_eq!(oob_err.code, "template.undefined_variable");

        for forbidden in [
            "${items.pop()}",
            "${items.append('d')}",
            "${items.push('d')}",
            "${items.clear()}",
            "${items.insert(0, 'x')}",
            "${items.remove('a')}",
            "${items.sort()}",
            "${items.reverse()}",
            "${items.extend(['x'])}",
        ] {
            let err = ev
                .eval_string_template(forbidden, &ctx)
                .expect_err("mutable seq method must fail");
            assert_eq!(
                err.code, "template.forbidden_method",
                "unexpected error for {forbidden}: {err:?}"
            );
        }
    }

    #[test]
    fn strict_undefined_fails_bare_access_and_passes_undefined_to_custom_two_arg_helper() {
        let mut ev = eval();
        ev.env_mut()
            .add_function("test_default", |val: &Value, fallback: &Value| -> Value {
                if val.is_undefined() || val.is_none() {
                    fallback.clone()
                } else {
                    val.clone()
                }
            });

        let ctx = json!({
            "req": {
                "query": {},
                "body": {}
            }
        });

        let err = ev
            .eval_string_template("${req.body.missing_field}", &ctx)
            .expect_err("bare undefined field must fail");
        assert_eq!(err.code, "template.undefined_variable");

        let rescued = ev
            .eval_string_template("${test_default(req.query.page, 1)}", &ctx)
            .expect("custom 2-arg helper should receive Value::UNDEFINED cleanly");
        assert_eq!(rescued, json!(1));
    }

    #[test]
    fn faker_bridge_handles_calls_locales_missing_parens_and_concept_guards() {
        let ev = eval();
        let ctx = json!({});

        let name = ev.eval_string_template("${faker.name()}", &ctx).unwrap();
        assert!(name.as_str().is_some_and(|s| !s.is_empty()));

        // Verify all 12 full + 8 short faker globals are bound
        for binding in [
            "faker_zh_cn",
            "faker_zh_tw",
            "faker_en",
            "faker_en_us",
            "faker_en_gb",
            "faker_ja_jp",
            "faker_ko_kr",
            "faker_de_de",
            "faker_fr_fr",
            "faker_es_es",
            "faker_pt_br",
            "faker_ru_ru",
            "faker_zh",
            "faker_ja",
            "faker_ko",
            "faker_de",
            "faker_fr",
            "faker_es",
            "faker_pt",
            "faker_ru",
        ] {
            let out = ev
                .eval_string_template(&format!("${{{binding}.name()}}"), &ctx)
                .unwrap_or_else(|e| panic!("binding {binding} failed: {e}"));
            assert!(out.as_str().is_some_and(|s| !s.is_empty()));
        }

        // faker_en resolves to neutral 'en' (so CN-only method must report 'en')
        let en_cn_err = ev
            .eval_string_template("${faker_en.id_card_cn()}", &ctx)
            .expect_err("faker_en must not support CN-only id_card_cn");
        assert_eq!(en_cn_err.code, "faker.locale_concept_unsupported");
        assert!(en_cn_err.en.contains("`en`"));

        let missing_parens = ev
            .eval_string_template("${faker.name}", &ctx)
            .expect_err("faker.name without parens must fail");
        assert_eq!(missing_parens.code, "faker.missing_parens");

        let missing_parens_mixed = ev
            .eval_string_template("hi ${faker.name}", &ctx)
            .expect_err("faker.name inside mixed string must fail");
        assert_eq!(missing_parens_mixed.code, "faker.missing_parens");

        let missing_parens_concat = ev
            .eval_string_template("${'hi ' ~ faker.name}", &ctx)
            .expect_err("faker.name inside string concat must surface deferred error");
        assert_eq!(missing_parens_concat.code, "faker.missing_parens");

        let unknown_fn = ev
            .eval_string_template("${faker.unknown_fn()}", &ctx)
            .expect_err("unknown faker method must fail");
        assert_eq!(unknown_fn.code, "faker.unknown_member");

        let unknown_prop = ev
            .eval_string_template("${faker.unknown_prop}", &ctx)
            .expect_err("unknown faker property must fail");
        assert_eq!(unknown_prop.code, "faker.unknown_member");

        let unsupported_concept = ev
            .eval_string_template("${faker('ja_JP').id_card_cn()}", &ctx)
            .expect_err("CN-only method on ja_JP must fail");
        assert_eq!(unsupported_concept.code, "faker.locale_concept_unsupported");

        // Engine's default zh_CN locale is restored after scoped locale override call/error
        let cn_id = ev
            .eval_string_template("${faker.id_card_cn()}", &ctx)
            .expect("default zh_CN locale must remain intact after faker('ja_JP')");
        assert_eq!(cn_id.as_str().map(str::len), Some(18));

        // Direct eval_expression API preserves native JSON types
        assert_eq!(
            ev.eval_expression("a * 2 + 1", &json!({ "a": 5 })).unwrap(),
            json!(11)
        );
        assert_eq!(ev.eval_string_template("", &ctx).unwrap(), json!(""));

        // Bytes return value from faker.binary() converts cleanly to byte array
        let bin = ev
            .eval_string_template("${faker.binary(4)}", &ctx)
            .expect("faker.binary(4) must succeed");
        assert_eq!(bin.as_array().map(Vec::len), Some(4));

        // Deterministic seeding across two evaluators produces identical sequence
        let ev2 = eval();
        let ev3 = eval();
        assert_eq!(
            ev2.eval_string_template("${faker('en_US').email()}-${faker.id_card_cn()}", &ctx)
                .unwrap(),
            ev3.eval_string_template("${faker('en_US').email()}-${faker.id_card_cn()}", &ctx)
                .unwrap(),
        );

        // Rejects non-primitive/float faker args cleanly
        let bad_arg = ev
            .eval_string_template("${faker.text(1.5)}", &ctx)
            .expect_err("float argument to faker.text must fail");
        assert_eq!(bad_arg.code, "faker.invalid_argument");
    }

    #[test]
    fn sandbox_blocks_unregistered_globals_like_namespace_and_debug_and_literal_mutations() {
        let ev = eval();
        for blocked in ["${namespace}", "${debug}"] {
            let err = ev
                .eval_string_template(blocked, &json!({}))
                .expect_err("blocked global must not exist in sandbox");
            assert_eq!(err.code, "template.undefined_variable");
        }
        for blocked_call in ["${namespace()}", "${debug()}"] {
            let err = ev
                .eval_string_template(blocked_call, &json!({}))
                .expect_err("blocked global call must fail");
            assert_eq!(err.code, "template.invalid_argument");
        }

        // Literal containers also support read-only inspection and reject mutable methods
        assert_eq!(
            ev.eval_string_template("${[1, 2, 1].count(1)}", &json!({}))
                .unwrap(),
            json!(2)
        );
        assert_eq!(
            ev.eval_string_template("${{'a': 1}.get('b', 'fallback')}", &json!({}))
                .unwrap(),
            json!("fallback")
        );
        for forbidden_literal in ["${[1, 2].pop()}", "${{'a': 1}.clear()}"] {
            let err = ev
                .eval_string_template(forbidden_literal, &json!({}))
                .expect_err("mutable method on literal container must fail");
            assert_eq!(err.code, "template.forbidden_method");
        }
    }

    #[test]
    fn unicode_chinese_identifiers_render_and_validate_boundaries() {
        let mut engine = crate::engine::TemplateEngine::new()
            .with_locale("zh_CN")
            .with_seed(2026);
        let ctx = json!({
            "vars": {
                "global": {
                    "阿萨德阿萨德": "全局中文值",
                    "用户_id1": "u_001",
                    "非法-名": "bracket_ok"
                },
                "order_ctx": {
                    "集合中文变量": "集合中文值"
                }
            }
        });

        let json_tpl = json!({
            "g": "${vars.global.阿萨德阿萨德}",
            "s": "${vars.order_ctx.集合中文变量}",
            "mixed": "${vars.global.用户_id1}"
        });
        assert_eq!(
            engine.render_json(&json_tpl, &ctx).unwrap(),
            json!({
                "g": "全局中文值",
                "s": "集合中文值",
                "mixed": "u_001"
            })
        );

        assert_eq!(
            engine
                .render_text(
                    "g=${vars.global.阿萨德阿萨德};s=${vars.order_ctx.集合中文变量};m=${vars.global.用户_id1}",
                    &ctx
                )
                .unwrap(),
            "g=全局中文值;s=集合中文值;m=u_001"
        );

        let ast_tpl = json!({
            "$set": {
                "中文临时": "ok"
            },
            "out": "${中文临时}",
            "items": ["${repeat(2, as='项')}", "${项}"]
        });
        assert_eq!(
            engine.render_json(&ast_tpl, &ctx).unwrap(),
            json!({
                "out": "ok",
                "items": [0, 1]
            })
        );

        let undef_err = engine
            .render_text("${vars.global.不存在变量}", &ctx)
            .expect_err("undefined Chinese identifier must return undefined_variable");
        assert_eq!(undef_err.code, "template.undefined_variable");

        let syntax_err = engine
            .render_text("${vars.global.非法@名}", &ctx)
            .expect_err("identifier containing `@` must fail syntax check");
        assert_eq!(syntax_err.code, "template.syntax_error");

        assert_eq!(
            engine.render_text("${vars.global['非法-名']}", &ctx).unwrap(),
            "bracket_ok"
        );
    }

    #[test]
    fn vars_namespaces_cannot_be_rendered_directly_but_members_still_resolve() {
        let mut engine = crate::engine::TemplateEngine::new()
            .with_locale("zh_CN")
            .with_seed(2026);
        let ctx = json!({
            "vars": {
                "global": {
                    "aacs": "123",
                    "obj_var": { "k": 1 },
                    "items": "var_named_items"
                },
                "test": {
                    "test_v": "tv"
                },
                "aacs": "123"
            }
        });

        for tpl in [
            json!({ "ok": "${vars.global}" }),
            json!({ "ok": "${vars.test}" }),
            json!({ "ok": "${vars}" }),
            json!({ "ok": "${vars['global']}" }),
            json!({ "$if": "${vars.global}", "$then": 1, "$else": 2 }),
        ] {
            let err = engine
                .render_json(&tpl, &ctx)
                .expect_err("direct namespace JSON render must fail");
            assert_eq!(
                err.code, "template.namespace_not_renderable",
                "unexpected error for {tpl}: {err:?}"
            );
        }

        for expr in [
            "${vars.global}",
            "prefix-${vars.global}",
            "${vars.global | string}",
            "${vars.global.keys()}",
            "${vars.global.values()}",
            "${vars.global.items()}",
            "${vars.test}",
            "${vars}",
        ] {
            let err = engine
                .render_text(expr, &ctx)
                .expect_err("direct namespace text render must fail");
            assert_eq!(
                err.code, "template.namespace_not_renderable",
                "unexpected error for {expr}: {err:?}"
            );
        }

        let forbidden_err = engine
            .render_text("${vars.global.pop('aacs')}", &ctx)
            .expect_err("mutable method on NamespaceMap must return forbidden_method");
        assert_eq!(forbidden_err.code, "template.forbidden_method");

        assert_eq!(engine.render_text("${vars.global.aacs}", &ctx).unwrap(), "123");
        assert_eq!(engine.render_text("${vars.test.test_v}", &ctx).unwrap(), "tv");
        assert_eq!(
            engine.render_text("${vars.global.get('aacs', 'fb')}", &ctx).unwrap(),
            "123"
        );
        assert_eq!(
            engine
                .render_text("${vars.global.missing | default('fb')}", &ctx)
                .unwrap(),
            "fb"
        );
        assert_eq!(
            engine
                .render_json(&json!({ "obj": "${vars.global.obj_var}" }), &ctx)
                .unwrap(),
            json!({ "obj": { "k": 1 } })
        );
        assert_eq!(
            engine.render_text("${vars.global.items}", &ctx).unwrap(),
            "var_named_items"
        );
    }

    #[test]
    fn undefined_variable_errors_include_expr_and_request_hint() {
        let mut engine = crate::TemplateEngine::new();
        let ctx_without_request = json!({
            "vars": {
                "global": {}
            }
        });
        let req_err = engine
            .render_text("${request.method}", &ctx_without_request)
            .expect_err("request.method without request context must fail");
        assert_eq!(req_err.code, "template.undefined_variable");
        assert!(req_err.zh.contains("`request.method`"), "zh={}", req_err.zh);
        assert!(req_err.zh.contains("request.*"), "zh={}", req_err.zh);
        assert!(req_err.en.contains("`request.method`"), "en={}", req_err.en);
        assert!(req_err.en.contains("request.*"), "en={}", req_err.en);

        let var_err = engine
            .render_text("${vars.global.missing}", &ctx_without_request)
            .expect_err("missing global var must fail");
        assert_eq!(var_err.code, "template.undefined_variable");
        assert!(var_err.zh.contains("`vars.global.missing`"), "zh={}", var_err.zh);
        assert!(var_err.en.contains("`vars.global.missing`"), "en={}", var_err.en);
    }

    #[test]
    fn env_namespace_is_isolated_and_non_renderable() {
        let mut engine = crate::engine::TemplateEngine::new()
            .with_locale("zh_CN")
            .with_seed(2026);
        let ctx = json!({
            "env": {
                "BASE_URL": "https://env.example.com",
                "API_KEY": "env-only"
            },
            "vars": {
                "global": {
                    "g_key": "global-val"
                }
            }
        });

        assert_eq!(
            engine.render_text("${env.BASE_URL}", &ctx).unwrap(),
            "https://env.example.com"
        );
        assert_eq!(
            engine.render_text("${env.get('API_KEY', 'fb')}", &ctx).unwrap(),
            "env-only"
        );

        for expr in ["${env}", "prefix-${env}", "${env.keys()}", "${env.values()}", "${env.items()}"] {
            let err = engine
                .render_text(expr, &ctx)
                .expect_err("direct env namespace render must fail");
            assert_eq!(
                err.code, "template.namespace_not_renderable",
                "unexpected error for {expr}: {err:?}"
            );
            assert!(err.en.contains("${env.<var>}"), "en={}", err.en);
            assert!(err.zh.contains("${env.变量名}"), "zh={}", err.zh);
        }

        let json_err = engine
            .render_json(&json!({ "e": "${env}" }), &ctx)
            .expect_err("direct env JSON render must fail");
        assert_eq!(json_err.code, "template.namespace_not_renderable");
        assert!(json_err.en.contains("${env.<var>}"), "en={}", json_err.en);
        assert!(json_err.zh.contains("${env.变量名}"), "zh={}", json_err.zh);

        for hidden in ["${vars.BASE_URL}", "${vars.global.BASE_URL}", "${vars.API_KEY}"] {
            let err = engine
                .render_text(hidden, &ctx)
                .expect_err("env keys must not leak into vars.*");
            assert_eq!(err.code, "template.undefined_variable", "expr={hidden}");
        }
    }

    #[test]
    fn dynamic_bank_set_namespaces_and_no_interface() {
        let mut engine = crate::engine::TemplateEngine::new()
            .with_locale("zh_CN")
            .with_seed(2026);
        let ctx = json!({
            "vars": {
                "global": {
                    "shared": "g-val"
                },
                "test": {
                    "token": "test-tok"
                },
                "uat": {
                    "token": "uat-tok"
                }
            }
        });

        let test_tok = engine.render_text("${vars.test.token}", &ctx).unwrap();
        let uat_tok = engine.render_text("${vars.uat.token}", &ctx).unwrap();
        assert_eq!(test_tok, "test-tok");
        assert_eq!(uat_tok, "uat-tok");
        assert_ne!(test_tok, uat_tok);

        let ns_err = engine
            .render_text("${vars.test}", &ctx)
            .expect_err("dynamic bank set namespace must not be directly renderable");
        assert_eq!(ns_err.code, "template.namespace_not_renderable");
        assert!(ns_err.zh.contains("vars.test"), "zh={}", ns_err.zh);
        assert!(ns_err.en.contains("vars.test"), "en={}", ns_err.en);
        assert!(ns_err.zh.contains("${vars.<集合名>.<变量名>}"), "zh={}", ns_err.zh);
        assert!(ns_err.en.contains("${vars.<set_slug>.<var_name>}"), "en={}", ns_err.en);

        let ns_keys_err = engine
            .render_text("${vars.uat.keys()}", &ctx)
            .expect_err("enumerating dynamic bank set namespace must fail");
        assert_eq!(ns_keys_err.code, "template.namespace_not_renderable");
        assert!(ns_keys_err.zh.contains("vars.uat"), "zh={}", ns_keys_err.zh);

        let vars_err = engine
            .render_text("${vars}", &ctx)
            .expect_err("root vars namespace must not be directly renderable");
        assert_eq!(vars_err.code, "template.namespace_not_renderable");
        assert!(vars_err.zh.contains("${vars.<集合名>.<变量名>}"), "zh={}", vars_err.zh);
        assert!(vars_err.en.contains("${vars.<set_slug>.<var_name>}"), "en={}", vars_err.en);
        assert!(!vars_err.zh.contains("vars.interface"), "zh={}", vars_err.zh);
        assert!(!vars_err.en.contains("vars.interface"), "en={}", vars_err.en);

        for removed in ["${vars.interface.x}", "${vars.interface}"] {
            let err = engine
                .render_text(removed, &ctx)
                .expect_err("vars.interface must not be treated as a built-in namespace");
            assert_eq!(
                err.code, "template.undefined_variable",
                "unexpected error for {removed}: {err:?}"
            );
        }
    }
}
