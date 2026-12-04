//! Strongly-typed argument and value representations for `simmock-faker`.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Dynamic argument passed into `FakerEngine::call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum FakerArg {
    /// UTF-8 string argument.
    String(String),
    /// Signed 64-bit integer argument.
    Int(i64),
    /// Boolean argument.
    Bool(bool),
    /// Explicit null / omitted optional argument.
    Null,
}

impl FakerArg {
    /// Returns the inner string slice if this argument is [`FakerArg::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner integer if this argument is [`FakerArg::Int`].
    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the inner boolean if this argument is [`FakerArg::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns `true` when this argument is [`FakerArg::Null`].
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl From<String> for FakerArg {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for FakerArg {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<i64> for FakerArg {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<bool> for FakerArg {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// Generated synthetic value returned by `FakerEngine::call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum FakerValue {
    /// UTF-8 string output.
    String(String),
    /// Signed 64-bit integer output (for example `unix_timestamp`).
    Int(i64),
    /// 64-bit floating-point output (for example `latitude`, `longitude`).
    Float(f64),
    /// Raw byte sequence output (for example `binary`).
    Bytes(Vec<u8>),
}

impl FakerValue {
    /// Returns the inner string slice when this value is [`FakerValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner integer when this value is [`FakerValue::Int`].
    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the inner float when this value is [`FakerValue::Float`].
    #[must_use]
    pub const fn as_float(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// Returns the inner byte slice when this value is [`FakerValue::Bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Consumes this value and converts it into a UTF-8 string representation.
    ///
    /// - `String` returns the owned string without reallocation.
    /// - `Int` and `Float` format using decimal notation.
    /// - `Bytes` formats as lowercase hexadecimal.
    #[must_use]
    pub fn into_string(self) -> String {
        match self {
            Self::String(s) => s,
            other => other.to_string(),
        }
    }
}

impl fmt::Display for FakerValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => f.write_str(s),
            Self::Int(n) => write!(f, "{n}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::Bytes(bytes) => {
                for byte in bytes {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

impl From<String> for FakerValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for FakerValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<i64> for FakerValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<f64> for FakerValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<Vec<u8>> for FakerValue {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{FakerArg, FakerValue};

    #[test]
    fn faker_arg_accessors_and_conversions() {
        let s = FakerArg::from("cmcc");
        assert_eq!(s.as_str(), Some("cmcc"));
        assert_eq!(s.as_int(), None);
        assert!(!s.is_null());

        let n = FakerArg::from(19_i64);
        assert_eq!(n.as_int(), Some(19));
        assert_eq!(n.as_str(), None);

        let b = FakerArg::from(true);
        assert_eq!(b.as_bool(), Some(true));

        assert!(FakerArg::Null.is_null());
    }

    #[test]
    fn faker_value_accessors_and_display() {
        let text = FakerValue::from("hello");
        assert_eq!(text.as_str(), Some("hello"));
        assert_eq!(text.to_string(), "hello");
        assert_eq!(text.into_string(), "hello");

        let int_val = FakerValue::from(1_700_000_000_i64);
        assert_eq!(int_val.as_int(), Some(1_700_000_000));
        assert_eq!(int_val.as_str(), None);
        assert_eq!(int_val.into_string(), "1700000000");

        let float_val = FakerValue::from(31.23);
        assert_eq!(float_val.as_float(), Some(31.23));
        assert_eq!(float_val.into_string(), "31.23");

        let bytes_val = FakerValue::from(vec![0x0a, 0xff, 0x10]);
        assert_eq!(bytes_val.as_bytes(), Some(&[0x0a, 0xff, 0x10][..]));
        assert_eq!(bytes_val.to_string(), "0aff10");
        assert_eq!(bytes_val.into_string(), "0aff10");
    }
}
