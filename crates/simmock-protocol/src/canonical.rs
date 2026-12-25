//! Deterministic canonical JSON serialization and SHA-256 hashing for SimMock contracts.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use simmock_template::BilingualError;

use crate::model::{PersonalSpaceEnvelope, SimMockProjectEnvelope};

/// Computes a deterministic lowercase 64-character SHA-256 hex digest for any
/// serializable contract value.
///
/// All JSON object keys are recursively sorted in lexicographical order and
/// serialized compactly without insignificant whitespace so key ordering and
/// formatting differences never change the resulting hash.
pub fn canonical_sha256<T: Serialize>(value: &T) -> Result<String, BilingualError> {
    let json_value = serde_json::to_value(value).map_err(|err| {
        BilingualError::new(
            "protocol.canonical_serialize_failed",
            format!("规范化哈希序列化失败：{err}"),
            format!("Failed to serialize value for canonical hashing: {err}"),
        )
    })?;

    let mut canonical_bytes = Vec::with_capacity(1024);
    write_canonical_json(&json_value, &mut canonical_bytes).map_err(|err| {
        BilingualError::new(
            "protocol.canonical_serialize_failed",
            format!("规范化 JSON 编码失败：{err}"),
            format!("Failed to encode canonical JSON: {err}"),
        )
    })?;

    let digest = Sha256::digest(&canonical_bytes);
    Ok(hex::encode(digest))
}

/// Computes the deterministic canonical SHA-256 digest for a [`SimMockProjectEnvelope`].
///
/// Clears the transient `exported_at` timestamp prior to canonical hashing so
/// identical project payloads exported at different times yield the same hash.
pub fn project_canonical_sha256(
    envelope: &SimMockProjectEnvelope,
) -> Result<String, BilingualError> {
    let mut normalized = envelope.clone();
    normalized.exported_at.clear();
    canonical_sha256(&normalized)
}

/// Computes the deterministic canonical SHA-256 digest for a [`PersonalSpaceEnvelope`].
///
/// Clears transient `updated_at` and device-local `binary_file_path` fields before hashing.
pub fn personal_space_canonical_sha256(
    space: &PersonalSpaceEnvelope,
) -> Result<String, BilingualError> {
    let mut normalized = space.clone();
    normalized.updated_at.clear();
    for req in &mut normalized.requests {
        req.binary_file_path = None;
    }
    canonical_sha256(&normalized)
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) -> Result<(), serde_json::Error> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_writer(out, value)
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        Value::Object(map) => {
            // Collect into BTreeMap so key order is strictly deterministic even if
            // another workspace dependency enables `serde_json/preserve_order`.
            let sorted: BTreeMap<&str, &Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (key, val)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key)?;
                out.push(b':');
                write_canonical_json(val, out)?;
            }
            out.push(b'}');
            Ok(())
        }
    }
}
