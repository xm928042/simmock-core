//! Unified multi-format HTTP request body parser for matching and template context assembly.
//!
//! Supported formats:
//! - `empty`
//! - `json` (`application/json`, `*+json`)
//! - `form_urlencoded` (`application/x-www-form-urlencoded`)
//! - `multipart_form_data` (`multipart/form-data`, text fields + file metadata only; never loads binary payloads as text)
//! - `xml` (`application/xml`, `text/xml`, `*+xml`, safe pure-Rust parser ignoring DOCTYPE/ENTITY)
//! - `text` (plain text / fallback for `$raw` matching)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Maximum number of multipart parts parsed per request (DoS guard).
pub const MAX_MULTIPART_PARTS: usize = 256;

/// Maximum byte size decoded for a single multipart text field (2 MiB).
pub const MAX_MULTIPART_TEXT_FIELD_BYTES: usize = 2 * 1024 * 1024;

/// Maximum byte length preserved in [`ParsedRequestBody::raw_text`] for multipart bodies (64 KiB).
pub const MAX_MULTIPART_RAW_PREVIEW_BYTES: usize = 64 * 1024;

/// Maximum XML element nesting depth allowed during parsing (DoS guard).
pub const MAX_XML_DEPTH: usize = 64;

/// Maximum total XML elements allowed during parsing (DoS guard).
pub const MAX_XML_NODES: usize = 4_096;

/// Detected HTTP request body format used by both `simmock-matcher` and `simmock-template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParsedBodyFormat {
    /// Empty or whitespace-only request body.
    #[default]
    Empty,
    /// Valid JSON document.
    Json,
    /// `application/x-www-form-urlencoded` key/value pairs.
    FormUrlencoded,
    /// `multipart/form-data` text fields and file metadata objects.
    MultipartFormData,
    /// Well-formed XML document mapped into a JSON tree (`@attr`, `#text`, repeated sibling arrays).
    Xml,
    /// Plain text or fallback when structured parsing fails.
    Text,
}

impl ParsedBodyFormat {
    /// Canonical lowercase snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Json => "json",
            Self::FormUrlencoded => "form_urlencoded",
            Self::MultipartFormData => "multipart_form_data",
            Self::Xml => "xml",
            Self::Text => "text",
        }
    }

    /// Returns `true` when scalar string values may match numeric/boolean expectations loosely.
    #[must_use]
    pub const fn is_stringly_typed(self) -> bool {
        matches!(
            self,
            Self::FormUrlencoded | Self::MultipartFormData | Self::Xml
        )
    }
}

/// Result of parsing raw HTTP request bytes alongside request headers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParsedRequestBody {
    /// Detected body format.
    pub format: ParsedBodyFormat,
    /// Structured JSON representation used by `simmock-matcher` field/JSONPath rules.
    pub structured: Option<Value>,
    /// Form fields exposed to `${request.form.*}` (covers urlencoded and multipart).
    pub form: BTreeMap<String, String>,
    /// Bounded UTF-8 lossy raw body representation (used by `$raw` and `request.raw_body`).
    pub raw_text: String,
    /// Normalized lowercase media type from `Content-Type` without parameters (e.g. `application/x-www-form-urlencoded`).
    pub content_type: Option<String>,
    /// Optional non-fatal parse fallback note (e.g. `invalid_json`, `malformed_multipart_boundary`, `invalid_xml`).
    pub parse_note: Option<String>,
}

impl ParsedRequestBody {
    /// Returns the JSON body value intended for `TemplateRequestContext::body_json`.
    ///
    /// Only returns `Some` when the payload is genuinely JSON so existing `request.body`
    /// semantics for non-JSON requests remain 100% backward compatible.
    #[must_use]
    pub fn json_body_for_template(&self) -> Option<Value> {
        if self.format == ParsedBodyFormat::Json {
            self.structured.clone()
        } else {
            None
        }
    }
}

/// Extracts the raw `Content-Type` header value (case-insensitive).
fn raw_content_type_header(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

/// Normalizes a `Content-Type` header to its lowercase media type without `; ...` parameters.
#[must_use]
pub fn normalize_media_type(content_type_header: &str) -> Option<String> {
    let media = content_type_header
        .split(';')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let lower = media.to_ascii_lowercase();
    let bounded: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '+' | '.'))
        .take(128)
        .collect();
    (!bounded.is_empty()).then_some(bounded)
}

/// Extracts a named parameter (e.g. `boundary`, `name`, `filename`) from a MIME header value.
fn extract_mime_param(header_value: &str, param_name: &str) -> Option<String> {
    let mut parts = header_value.split(';');
    let _ = parts.next();
    for raw_part in parts {
        let part = raw_part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case(param_name) {
            continue;
        }
        let val = v.trim();
        if let Some(quoted) = val.strip_prefix('"') {
            let mut out = String::new();
            let mut escaped = false;
            for ch in quoted.chars() {
                if escaped {
                    out.push(ch);
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == '"' {
                    break;
                }
                out.push(ch);
            }
            return Some(out);
        }
        return Some(val.to_owned());
    }
    None
}

/// Returns `true` when `headers` contains a `Content-Type` header starting with `multipart/form-data`.
#[must_use]
pub fn is_multipart_form_headers(headers: &BTreeMap<String, String>) -> bool {
    raw_content_type_header(headers)
        .and_then(normalize_media_type)
        .is_some_and(|mt| mt == "multipart/form-data")
}

/// Parses an `application/x-www-form-urlencoded` payload into a `BTreeMap<String, String>`.
#[must_use]
pub fn parse_urlencoded_form(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

fn form_map_to_json(map: &BTreeMap<String, String>) -> Value {
    let mut obj = Map::with_capacity(map.len());
    for (k, v) in map {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn split_multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Option<Vec<&'a [u8]>> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut cursor = find_subslice(body, delim_bytes)?;
    cursor += delim_bytes.len();

    loop {
        if body[cursor..].starts_with(b"--") {
            break;
        }
        if body[cursor..].starts_with(b"\r\n") {
            cursor += 2;
        } else if body[cursor..].starts_with(b"\n") {
            cursor += 1;
        } else {
            return None;
        }

        let remaining = &body[cursor..];
        let next_pos = find_subslice(remaining, delim_bytes)?;
        let mut part = &remaining[..next_pos];
        if let Some(stripped) = part.strip_suffix(b"\r\n") {
            part = stripped;
        } else if let Some(stripped) = part.strip_suffix(b"\n") {
            part = stripped;
        }
        parts.push(part);
        if parts.len() > MAX_MULTIPART_PARTS {
            return None;
        }
        cursor += next_pos + delim_bytes.len();
    }

    (!parts.is_empty()).then_some(parts)
}

fn split_part_headers_and_body(part: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = find_subslice(part, b"\r\n\r\n") {
        return Some((&part[..pos], &part[pos + 4..]));
    }
    if let Some(pos) = find_subslice(part, b"\n\n") {
        return Some((&part[..pos], &part[pos + 2..]));
    }
    None
}

/// Parses a `multipart/form-data` payload into `(form_map, structured_json)`.
///
/// File parts (those with a `filename` parameter) store only metadata (`filename`, `content_type`, `size`)
/// inside `structured_json` and `filename` inside `form_map` so binary data is never decoded into text.
#[must_use]
pub fn parse_multipart_form_bytes(
    content_type_header: &str,
    body_bytes: &[u8],
) -> Option<(BTreeMap<String, String>, Value)> {
    let boundary = extract_mime_param(content_type_header, "boundary")?;
    let boundary = boundary.trim();
    if boundary.is_empty() || boundary.len() > 200 {
        return None;
    }

    let raw_parts = split_multipart_parts(body_bytes, boundary)?;
    let mut form_map = BTreeMap::new();
    let mut obj = Map::new();

    for part in raw_parts {
        let (hdr_bytes, part_body) = split_part_headers_and_body(part)?;
        let hdr_text = String::from_utf8_lossy(hdr_bytes);
        let mut disposition: Option<String> = None;
        let mut part_content_type: Option<String> = None;
        for line in hdr_text.lines() {
            let line = line.trim_end_matches('\r');
            if let Some((name, val)) = line.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                if lower == "content-disposition" {
                    disposition = Some(val.trim().to_owned());
                } else if lower == "content-type" {
                    part_content_type = normalize_media_type(val);
                }
            }
        }
        let disp = disposition?;
        let field_name = extract_mime_param(&disp, "name")?;
        if field_name.is_empty() {
            continue;
        }
        if let Some(filename) = extract_mime_param(&disp, "filename") {
            let ct = part_content_type.unwrap_or_else(|| "application/octet-stream".to_owned());
            form_map.insert(field_name.clone(), filename.clone());
            obj.insert(
                field_name,
                json!({
                    "filename": filename,
                    "content_type": ct,
                    "size": part_body.len(),
                }),
            );
        } else {
            let bounded = if part_body.len() > MAX_MULTIPART_TEXT_FIELD_BYTES {
                &part_body[..MAX_MULTIPART_TEXT_FIELD_BYTES]
            } else {
                part_body
            };
            let text_val = String::from_utf8_lossy(bounded).into_owned();
            form_map.insert(field_name.clone(), text_val.clone());
            obj.insert(field_name, Value::String(text_val));
        }
    }

    Some((form_map, Value::Object(obj)))
}

/// Convenience helper parsing `multipart/form-data` from header map and raw bytes into `BTreeMap<String, String>`.
#[must_use]
pub fn parse_multipart_form(
    headers: &BTreeMap<String, String>,
    raw_body: &str,
) -> BTreeMap<String, String> {
    let Some(ct) = raw_content_type_header(headers) else {
        return BTreeMap::new();
    };
    parse_multipart_form_bytes(ct, raw_body.as_bytes())
        .map(|(form, _)| form)
        .unwrap_or_default()
}

fn looks_like_urlencoded(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('<')
        || !trimmed.contains('=')
    {
        return false;
    }
    trimmed.split('&').all(|pair| {
        let Some((k, _)) = pair.split_once('=') else {
            return false;
        };
        !k.is_empty()
            && !k.chars().any(char::is_whitespace)
            && !pair.chars().any(|c| c == '"' || c == '{' || c == '}')
    })
}

/// Parses an HTTP request body using `Content-Type` first, then falling back to
/// `JSON -> XML -> x-www-form-urlencoded -> Text` sniffing.
#[must_use]
pub fn parse_request_body(headers: &BTreeMap<String, String>, body_bytes: &[u8]) -> ParsedRequestBody {
    let raw_ct = raw_content_type_header(headers);
    let content_type = raw_ct.and_then(normalize_media_type);

    if body_bytes.is_empty() || body_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return ParsedRequestBody {
            format: ParsedBodyFormat::Empty,
            structured: None,
            form: BTreeMap::new(),
            raw_text: String::new(),
            content_type,
            parse_note: None,
        };
    }

    let make_raw_text = |bytes: &[u8], limit: Option<usize>| -> String {
        let slice = match limit {
            Some(max) if bytes.len() > max => &bytes[..max],
            _ => bytes,
        };
        let s = String::from_utf8_lossy(slice).into_owned();
        match limit {
            Some(max) if bytes.len() > max => truncate_utf8_bytes(&s, max),
            _ => s,
        }
    };

    if let Some(ref mt) = content_type {
        if mt == "multipart/form-data" {
            let ct_header = raw_ct.unwrap_or_default();
            if let Some((form, structured)) = parse_multipart_form_bytes(ct_header, body_bytes) {
                return ParsedRequestBody {
                    format: ParsedBodyFormat::MultipartFormData,
                    structured: Some(structured),
                    form,
                    raw_text: make_raw_text(body_bytes, Some(MAX_MULTIPART_RAW_PREVIEW_BYTES)),
                    content_type,
                    parse_note: None,
                };
            }
            return ParsedRequestBody {
                format: ParsedBodyFormat::Text,
                structured: None,
                form: BTreeMap::new(),
                raw_text: make_raw_text(body_bytes, Some(MAX_MULTIPART_RAW_PREVIEW_BYTES)),
                content_type,
                parse_note: Some("malformed_multipart_boundary".to_owned()),
            };
        }

        if mt == "application/x-www-form-urlencoded" {
            let raw_text = make_raw_text(body_bytes, None);
            let form = parse_urlencoded_form(&raw_text);
            let structured = form_map_to_json(&form);
            return ParsedRequestBody {
                format: ParsedBodyFormat::FormUrlencoded,
                structured: Some(structured),
                form,
                raw_text,
                content_type,
                parse_note: None,
            };
        }

        if mt == "application/json" || mt.ends_with("+json") {
            let raw_text = make_raw_text(body_bytes, None);
            return match serde_json::from_slice::<Value>(body_bytes) {
                Ok(val) => ParsedRequestBody {
                    format: ParsedBodyFormat::Json,
                    structured: Some(val),
                    form: BTreeMap::new(),
                    raw_text,
                    content_type,
                    parse_note: None,
                },
                Err(_) => ParsedRequestBody {
                    format: ParsedBodyFormat::Text,
                    structured: None,
                    form: BTreeMap::new(),
                    raw_text,
                    content_type,
                    parse_note: Some("invalid_json".to_owned()),
                },
            };
        }

        if mt == "application/xml" || mt == "text/xml" || mt.ends_with("+xml") {
            let raw_text = make_raw_text(body_bytes, None);
            return match parse_xml_to_json(&raw_text) {
                Ok(val) => ParsedRequestBody {
                    format: ParsedBodyFormat::Xml,
                    structured: Some(val),
                    form: BTreeMap::new(),
                    raw_text,
                    content_type,
                    parse_note: None,
                },
                Err(note) => ParsedRequestBody {
                    format: ParsedBodyFormat::Text,
                    structured: None,
                    form: BTreeMap::new(),
                    raw_text,
                    content_type,
                    parse_note: Some(note.to_owned()),
                },
            };
        }

        if mt == "text/plain" {
            return ParsedRequestBody {
                format: ParsedBodyFormat::Text,
                structured: None,
                form: BTreeMap::new(),
                raw_text: make_raw_text(body_bytes, None),
                content_type,
                parse_note: None,
            };
        }
    }

    // No Content-Type or unrecognized media type: sniff JSON -> XML -> urlencoded -> Text.
    let raw_text = make_raw_text(body_bytes, None);
    let trimmed = raw_text.trim();

    if let Ok(val) = serde_json::from_slice::<Value>(body_bytes) {
        return ParsedRequestBody {
            format: ParsedBodyFormat::Json,
            structured: Some(val),
            form: BTreeMap::new(),
            raw_text,
            content_type,
            parse_note: None,
        };
    }

    if trimmed.starts_with('<') {
        if let Ok(val) = parse_xml_to_json(&raw_text) {
            return ParsedRequestBody {
                format: ParsedBodyFormat::Xml,
                structured: Some(val),
                form: BTreeMap::new(),
                raw_text,
                content_type,
                parse_note: None,
            };
        }
    }

    if looks_like_urlencoded(trimmed) {
        let form = parse_urlencoded_form(trimmed);
        if !form.is_empty() {
            let structured = form_map_to_json(&form);
            return ParsedRequestBody {
                format: ParsedBodyFormat::FormUrlencoded,
                structured: Some(structured),
                form,
                raw_text,
                content_type,
                parse_note: None,
            };
        }
    }

    ParsedRequestBody {
        format: ParsedBodyFormat::Text,
        structured: None,
        form: BTreeMap::new(),
        raw_text,
        content_type,
        parse_note: None,
    }
}

// ---------------------------------------------------------------------------
// Safe pure-Rust XML -> JSON parser (no DTD/ENTITY expansion, bounded depth/nodes)
// ---------------------------------------------------------------------------

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> XmlParser<'a> {
    fn new(input: &'a str) -> Self {
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            input,
            pos: 0,
            nodes: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_prolog_and_comments(&mut self) -> Result<(), &'static str> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<?") {
                let Some(end) = self.rest().find("?>") else {
                    return Err("invalid_xml");
                };
                self.pos += end + 2;
            } else if self.rest().starts_with("<!--") {
                let Some(end) = self.rest().find("-->") else {
                    return Err("invalid_xml");
                };
                self.pos += end + 3;
            } else if self.rest().starts_with("<!DOCTYPE")
                || self.rest().starts_with("<!doctype")
            {
                // Safely skip DOCTYPE declaration without expanding any entities (XXE/Billion Laughs guard).
                let mut depth = 0usize;
                let mut in_quote: Option<char> = None;
                let start = self.pos;
                let mut found_end = false;
                for (off, ch) in self.rest().char_indices() {
                    if let Some(q) = in_quote {
                        if ch == q {
                            in_quote = None;
                        }
                        continue;
                    }
                    match ch {
                        '"' | '\'' => in_quote = Some(ch),
                        '[' => depth += 1,
                        ']' => depth = depth.saturating_sub(1),
                        '>' if depth == 0 => {
                            self.pos = start + off + 1;
                            found_end = true;
                            break;
                        }
                        _ => {}
                    }
                }
                if !found_end {
                    return Err("invalid_xml");
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, &'static str> {
        let mut end = 0usize;
        for (idx, ch) in self.rest().char_indices() {
            let valid = if idx == 0 {
                ch.is_alphabetic() || ch == '_' || ch == ':'
            } else {
                ch.is_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.')
            };
            if valid {
                end = idx + ch.len_utf8();
            } else {
                break;
            }
        }
        if end == 0 {
            return Err("invalid_xml");
        }
        let name = self.rest()[..end].to_owned();
        self.pos += end;
        Ok(name)
    }

    fn parse_attr_value(&mut self) -> Result<String, &'static str> {
        let quote = self.rest().chars().next().ok_or("invalid_xml")?;
        if quote != '"' && quote != '\'' {
            return Err("invalid_xml");
        }
        self.pos += 1;
        let Some(end) = self.rest().find(quote) else {
            return Err("invalid_xml");
        };
        let raw = &self.rest()[..end];
        self.pos += end + 1;
        Ok(decode_xml_entities(raw))
    }

    fn parse_element(&mut self, depth: usize) -> Result<(String, Value), &'static str> {
        if depth > MAX_XML_DEPTH {
            return Err("xml_depth_limit");
        }
        self.nodes += 1;
        if self.nodes > MAX_XML_NODES {
            return Err("xml_node_limit");
        }
        if !self.rest().starts_with('<') {
            return Err("invalid_xml");
        }
        self.pos += 1;
        let tag = self.parse_name()?;

        let mut map = Map::new();
        let mut has_attrs = false;
        let self_closing;
        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                self_closing = true;
                break;
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                self_closing = false;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err("invalid_xml");
            }
            self.pos += 1;
            self.skip_ws();
            let attr_val = self.parse_attr_value()?;
            map.insert(format!("@{attr_name}"), Value::String(attr_val));
            has_attrs = true;
        }

        if self_closing {
            return Ok((
                tag,
                if has_attrs {
                    Value::Object(map)
                } else {
                    Value::String(String::new())
                },
            ));
        }

        let mut text_buf = String::new();
        let mut has_children = false;

        loop {
            if self.rest().is_empty() {
                return Err("invalid_xml");
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close_tag = self.parse_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') || close_tag != tag {
                    return Err("invalid_xml");
                }
                self.pos += 1;
                break;
            }
            if self.rest().starts_with("<!--") {
                let Some(end) = self.rest().find("-->") else {
                    return Err("invalid_xml");
                };
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<![CDATA[") {
                self.pos += 9;
                let Some(end) = self.rest().find("]]>") else {
                    return Err("invalid_xml");
                };
                text_buf.push_str(&self.rest()[..end]);
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<?") {
                let Some(end) = self.rest().find("?>") else {
                    return Err("invalid_xml");
                };
                self.pos += end + 2;
                continue;
            }
            if self.rest().starts_with('<') {
                has_children = true;
                let (child_name, child_val) = self.parse_element(depth + 1)?;
                match map.get_mut(&child_name) {
                    Some(Value::Array(arr)) => arr.push(child_val),
                    Some(existing) => {
                        let prev = existing.take();
                        *existing = Value::Array(vec![prev, child_val]);
                    }
                    None => {
                        map.insert(child_name, child_val);
                    }
                }
            } else {
                let next_lt = self.rest().find('<').unwrap_or(self.rest().len());
                let raw_text = &self.rest()[..next_lt];
                text_buf.push_str(&decode_xml_entities(raw_text));
                self.pos += next_lt;
            }
        }

        let value = if !has_attrs && !has_children {
            Value::String(text_buf.trim().to_owned())
        } else {
            let trimmed = text_buf.trim();
            if !trimmed.is_empty() {
                map.insert("#text".to_owned(), Value::String(trimmed.to_owned()));
            }
            Value::Object(map)
        };
        Ok((tag, value))
    }
}

fn decode_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
            rest = &after[semi + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// Parses an XML string into a JSON object retaining the root element name one level deep.
///
/// External entities and `DOCTYPE` declarations are ignored safely.
pub fn parse_xml_to_json(raw: &str) -> Result<Value, &'static str> {
    let mut parser = XmlParser::new(raw);
    parser.skip_prolog_and_comments()?;
    let (root_tag, root_val) = parser.parse_element(1)?;
    parser.skip_prolog_and_comments()?;
    if !parser.rest().is_empty() {
        return Err("invalid_xml");
    }
    let mut root = Map::new();
    root.insert(root_tag, root_val);
    Ok(Value::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ct_headers(ct: &str) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert("Content-Type".to_owned(), ct.to_owned());
        h
    }

    #[test]
    fn parses_json_and_invalid_json_fallback() {
        let ok = parse_request_body(
            &ct_headers("application/json; charset=utf-8"),
            br#"{"user":{"id":1}}"#,
        );
        assert_eq!(ok.format, ParsedBodyFormat::Json);
        assert_eq!(ok.structured, Some(json!({"user":{"id":1}})));
        assert_eq!(ok.json_body_for_template(), Some(json!({"user":{"id":1}})));
        assert!(ok.parse_note.is_none());

        let bad = parse_request_body(&ct_headers("application/json"), b"{bad json");
        assert_eq!(bad.format, ParsedBodyFormat::Text);
        assert!(bad.structured.is_none());
        assert_eq!(bad.parse_note.as_deref(), Some("invalid_json"));
        assert_eq!(bad.raw_text, "{bad json");
    }

    #[test]
    fn parses_urlencoded_with_utf8_duplicates_and_sniffing() {
        let parsed = parse_request_body(
            &ct_headers("application/x-www-form-urlencoded"),
            "requisitionNo=RK202405000&name=%E4%B8%AD%E6%96%87&a=1&a=2".as_bytes(),
        );
        assert_eq!(parsed.format, ParsedBodyFormat::FormUrlencoded);
        assert_eq!(
            parsed.structured,
            Some(json!({"requisitionNo":"RK202405000","name":"中文","a":"2"}))
        );
        assert_eq!(parsed.form.get("a").map(String::as_str), Some("2"));
        assert!(parsed.json_body_for_template().is_none());

        let sniffed = parse_request_body(&BTreeMap::new(), b"requisitionNo=RK202405000&type=1");
        assert_eq!(sniffed.format, ParsedBodyFormat::FormUrlencoded);
        assert_eq!(
            sniffed.form.get("requisitionNo").map(String::as_str),
            Some("RK202405000")
        );
    }

    #[test]
    fn parses_multipart_text_and_file_metadata_without_binary_body() {
        let body = concat!(
            "--simmockB\r\n",
            "Content-Disposition: form-data; name=\"requisitionNo\"\r\n\r\n",
            "RK202405000\r\n",
            "--simmockB\r\n",
            "Content-Disposition: form-data; name=\"attachment\"; filename=\"doc.bin\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n",
            "BINARY_BYTES_12345\r\n",
            "--simmockB--\r\n"
        );
        let parsed = parse_request_body(
            &ct_headers("multipart/form-data; boundary=\"simmockB\""),
            body.as_bytes(),
        );
        assert_eq!(parsed.format, ParsedBodyFormat::MultipartFormData);
        assert_eq!(
            parsed.form.get("requisitionNo").map(String::as_str),
            Some("RK202405000")
        );
        assert_eq!(
            parsed.form.get("attachment").map(String::as_str),
            Some("doc.bin")
        );
        assert_eq!(
            parsed.structured,
            Some(json!({
                "requisitionNo": "RK202405000",
                "attachment": {
                    "filename": "doc.bin",
                    "content_type": "application/octet-stream",
                    "size": 18
                }
            }))
        );

        let malformed = parse_request_body(
            &ct_headers("multipart/form-data"),
            b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--x--",
        );
        assert_eq!(malformed.format, ParsedBodyFormat::Text);
        assert_eq!(
            malformed.parse_note.as_deref(),
            Some("malformed_multipart_boundary")
        );
    }

    #[test]
    fn parses_multipart_with_lf_only_and_rejects_excess_parts() {
        let lf_body = "--b1\nContent-Disposition: form-data; name=\"k\"\n\nv\n--b1--\n";
        let parsed = parse_request_body(
            &ct_headers("multipart/form-data; boundary=b1"),
            lf_body.as_bytes(),
        );
        assert_eq!(parsed.format, ParsedBodyFormat::MultipartFormData);
        assert_eq!(parsed.form.get("k").map(String::as_str), Some("v"));

        let mut many = String::new();
        for i in 0..=MAX_MULTIPART_PARTS {
            many.push_str(&format!(
                "--b2\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\n1\r\n"
            ));
        }
        many.push_str("--b2--\r\n");
        let rejected = parse_request_body(
            &ct_headers("multipart/form-data; boundary=b2"),
            many.as_bytes(),
        );
        assert_eq!(rejected.format, ParsedBodyFormat::Text);
        assert_eq!(
            rejected.parse_note.as_deref(),
            Some("malformed_multipart_boundary")
        );
    }

    #[test]
    fn parses_xml_attributes_repeated_tags_cdata_entities_and_guards_dos() {
        let xml = r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY lol "lol"> ]>
<order id="42">
  <!-- comment -->
  <note><![CDATA[A & B <raw>]]></note>
  <title>Fish &amp; Chips &#65;</title>
  <item sku="S1">one</item>
  <item sku="S2">two</item>
</order>"#;
        let parsed = parse_request_body(&ct_headers("application/xml"), xml.as_bytes());
        assert_eq!(parsed.format, ParsedBodyFormat::Xml);
        assert_eq!(
            parsed.structured,
            Some(json!({
                "order": {
                    "@id": "42",
                    "note": "A & B <raw>",
                    "title": "Fish & Chips A",
                    "item": [
                        { "@sku": "S1", "#text": "one" },
                        { "@sku": "S2", "#text": "two" }
                    ]
                }
            }))
        );

        let deep_open = "<a>".repeat(MAX_XML_DEPTH + 2);
        let deep_close = "</a>".repeat(MAX_XML_DEPTH + 2);
        let deep = format!("{deep_open}{deep_close}");
        let deep_res = parse_request_body(&ct_headers("text/xml"), deep.as_bytes());
        assert_eq!(deep_res.format, ParsedBodyFormat::Text);
        assert_eq!(deep_res.parse_note.as_deref(), Some("xml_depth_limit"));
    }

    #[test]
    fn empty_and_plain_text_bodies_behave_cleanly() {
        let empty = parse_request_body(&ct_headers("application/json"), b"   \n\t ");
        assert_eq!(empty.format, ParsedBodyFormat::Empty);
        assert!(empty.structured.is_none());

        let plain = parse_request_body(&ct_headers("text/plain"), b"2026-12-22 ERROR boom");
        assert_eq!(plain.format, ParsedBodyFormat::Text);
        assert!(plain.structured.is_none());
        assert_eq!(plain.raw_text, "2026-12-22 ERROR boom");
    }
}
