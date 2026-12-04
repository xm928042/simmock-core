//! Dialect-aware parameterized SQL template compiler for Data Bank operations.
//!
//! Scans SQL templates using dialect-accurate lexical rules (strings, quoted identifiers,
//! PostgreSQL dollar-quoted strings, line comments, and block comments) and compiles only
//! unquoted `${...}` template expressions into native bind placeholders (`?` for MySQL/SQLite,
//! `$1`, `$2`, ... for PostgreSQL) with strongly typed [`SqlBindValue`] parameters.

use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::TemplateEngine;

use crate::bank_guard::SqlDialect;
use crate::error::{self, BilingualError};

/// Strongly typed SQL bind parameter produced from template evaluation or explicit arguments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SqlBindValue {
    /// SQL `NULL`.
    Null,
    /// SQL boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int(i64),
    /// 64-bit floating-point value.
    Float(f64),
    /// UTF-8 text value.
    String(String),
    /// Structured JSON array or object value.
    Json(serde_json::Value),
}

impl SqlBindValue {
    /// Converts a [`serde_json::Value`] into a typed [`SqlBindValue`].
    #[must_use]
    pub fn from_json(value: serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    if let Ok(i) = i64::try_from(u) {
                        Self::Int(i)
                    } else {
                        Self::Float(u as f64)
                    }
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::String(n.to_string())
                }
            }
            serde_json::Value::String(s) => Self::String(s),
            other @ (serde_json::Value::Array(_) | serde_json::Value::Object(_)) => {
                Self::Json(other)
            }
        }
    }
}

/// Result of compiling a parameterized SQL template for a target [`SqlDialect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CompiledSqlQuery {
    /// Target SQL dialect used for placeholder generation and lexical scanning.
    pub dialect: SqlDialect,
    /// Parameterized SQL text ready for prepared statement execution.
    pub sql: String,
    /// Ordered bind parameters aligned with the placeholders in [`Self::sql`].
    pub params: Vec<SqlBindValue>,
}

/// Compiles a SQL template with `${...}` expressions and optional static explicit parameters
/// into a dialect-native parameterized [`CompiledSqlQuery`].
///
/// # Errors
///
/// Returns `runner.sql_compile_failed` when the template is empty, contains unclosed quotes,
/// comments, or `${...}` expressions, evaluates an invalid/undefined template expression, or
/// has mismatched static placeholders vs `explicit_params`.
pub fn compile_parameterized_sql(
    sql_template: &str,
    dialect: SqlDialect,
    engine: &mut TemplateEngine,
    context: &serde_json::Value,
    explicit_params: &[serde_json::Value],
) -> Result<CompiledSqlQuery, BilingualError> {
    if sql_template.trim().is_empty() {
        return Err(error::sql_compile_failed(
            "SQL 模板不能为空",
            "SQL template must not be empty",
        ));
    }

    let bytes = sql_template.as_bytes();
    let len = bytes.len();
    let mut out_sql = String::with_capacity(len);
    let mut params: Vec<SqlBindValue> = match dialect {
        SqlDialect::Postgres => explicit_params
            .iter()
            .cloned()
            .map(SqlBindValue::from_json)
            .collect(),
        SqlDialect::Mysql | SqlDialect::Sqlite => Vec::with_capacity(explicit_params.len()),
    };
    let mut explicit_idx: usize = 0;
    let mut idx: usize = 0;

    while idx < len {
        let byte = bytes[idx];

        // 1. Single-line `--` comment (MySQL requires following whitespace, control char, or EOF).
        if byte == b'-' && idx + 1 < len && bytes[idx + 1] == b'-' {
            let starts_comment = match dialect {
                SqlDialect::Mysql => {
                    idx + 2 == len
                        || bytes[idx + 2].is_ascii_whitespace()
                        || bytes[idx + 2].is_ascii_control()
                }
                SqlDialect::Postgres | SqlDialect::Sqlite => true,
            };
            if starts_comment {
                let start = idx;
                idx += 2;
                while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                    idx += 1;
                }
                out_sql.push_str(&sql_template[start..idx]);
                continue;
            }
        }

        // 2. MySQL single-line `#` comment.
        if dialect == SqlDialect::Mysql && byte == b'#' {
            let start = idx;
            idx += 1;
            while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                idx += 1;
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 3. Block comment `/* ... */` (nested for Postgres, non-nested for MySQL/SQLite).
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            let start = idx;
            let nested = dialect == SqlDialect::Postgres;
            idx += 2;
            let mut depth: usize = 1;
            while idx < len && depth > 0 {
                if nested && bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && idx + 1 < len && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            if depth > 0 {
                return Err(error::sql_compile_failed(
                    "存在未闭合的 SQL 块注释 `/* ... */`",
                    "unclosed SQL block comment `/* ... */`",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 4. PostgreSQL escape string literal `E'...'` / `e'...'` preceded by non-ident char.
        if dialect == SqlDialect::Postgres
            && matches!(byte, b'E' | b'e')
            && idx + 1 < len
            && bytes[idx + 1] == b'\''
            && !is_preceded_by_ident(sql_template, idx)
        {
            let start = idx;
            idx += 2;
            if !scan_quoted_literal(sql_template, &mut idx, b'\'', true) {
                return Err(error::sql_compile_failed(
                    "存在未闭合的 PostgreSQL 转义字符串字面量 `E'...'`",
                    "unclosed PostgreSQL escape string literal `E'...'`",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 5. Single-quoted string literal `'...'`.
        if byte == b'\'' {
            let start = idx;
            idx += 1;
            let allow_backslash = dialect == SqlDialect::Mysql;
            if !scan_quoted_literal(sql_template, &mut idx, b'\'', allow_backslash) {
                return Err(error::sql_compile_failed(
                    "存在未闭合的单引号字符串字面量",
                    "unclosed single-quoted string literal",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 6. Double-quoted string / identifier `"..."`.
        if byte == b'"' {
            let start = idx;
            idx += 1;
            let allow_backslash = dialect == SqlDialect::Mysql;
            if !scan_quoted_literal(sql_template, &mut idx, b'"', allow_backslash) {
                return Err(error::sql_compile_failed(
                    "存在未闭合的双引号标识符或字符串",
                    "unclosed double-quoted identifier or string",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 7. Backtick-quoted identifier `` `...` `` (MySQL & SQLite).
        if matches!(dialect, SqlDialect::Mysql | SqlDialect::Sqlite) && byte == b'`' {
            let start = idx;
            idx += 1;
            if !scan_quoted_literal(sql_template, &mut idx, b'`', false) {
                return Err(error::sql_compile_failed(
                    "存在未闭合的反引号标识符",
                    "unclosed backtick-quoted identifier",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 8. Bracket-quoted identifier `[...]` (SQLite).
        if dialect == SqlDialect::Sqlite && byte == b'[' {
            let start = idx;
            idx += 1;
            let mut closed = false;
            while idx < len {
                if bytes[idx] == b']' {
                    idx += 1;
                    closed = true;
                    break;
                }
                idx += 1;
            }
            if !closed {
                return Err(error::sql_compile_failed(
                    "存在未闭合的方括号标识符 `[...]`",
                    "unclosed bracket-quoted identifier `[...]`",
                ));
            }
            out_sql.push_str(&sql_template[start..idx]);
            continue;
        }

        // 9. `$` handling: `$${...}` escape, `${...}` expression, PG `$tag$...$tag$`, PG `$N`.
        if byte == b'$' {
            let mut run_end = idx + 1;
            while run_end < len && bytes[run_end] == b'$' {
                run_end += 1;
            }

            if run_end < len && bytes[run_end] == b'{' {
                let dollar_count = run_end - idx;
                for _ in 0..(dollar_count / 2) {
                    out_sql.push('$');
                }
                if dollar_count % 2 == 1 {
                    let (expr, next_idx) = scan_balanced_expr(sql_template, run_end)?;
                    if expr.trim().is_empty() {
                        return Err(error::sql_compile_failed(
                            "SQL 模板中的 `${}` 表达式不能为空",
                            "empty `${}` expression in SQL template",
                        ));
                    }
                    let placeholder = &sql_template[run_end - 1..next_idx];
                    let rendered = engine
                        .render_json(&serde_json::Value::String(placeholder.to_owned()), context)
                        .map_err(|err| {
                            error::sql_compile_failed(
                                format!(
                                    "模板表达式 `{placeholder}` 求值失败（{}）：{}",
                                    err.code, err.zh
                                ),
                                format!(
                                    "template expression `{}` evaluation failed ({}): {}",
                                    error::sanitize_ascii(placeholder),
                                    error::sanitize_ascii(&err.code),
                                    error::sanitize_ascii(&err.en),
                                ),
                            )
                        })?;
                    params.push(SqlBindValue::from_json(rendered));
                    match dialect {
                        SqlDialect::Mysql | SqlDialect::Sqlite => out_sql.push('?'),
                        SqlDialect::Postgres => {
                            let _ = write!(out_sql, "${}", params.len());
                        }
                    }
                    idx = next_idx;
                } else {
                    out_sql.push('{');
                    idx = run_end + 1;
                }
                continue;
            }

            if dialect == SqlDialect::Postgres && !is_preceded_by_ident(sql_template, idx) {
                if let Some(delimiter) = parse_dollar_quote_delimiter(&sql_template[idx..]) {
                    let content_start = idx + delimiter.len();
                    let Some(rel_end) = sql_template[content_start..].find(delimiter) else {
                        return Err(error::sql_compile_failed(
                            format!("存在未闭合的 PostgreSQL 美元引号字面量 `{delimiter}`"),
                            format!("unclosed PostgreSQL dollar-quoted literal `{delimiter}`"),
                        ));
                    };
                    let end = content_start + rel_end + delimiter.len();
                    out_sql.push_str(&sql_template[idx..end]);
                    idx = end;
                    continue;
                }

                if idx + 1 < len && bytes[idx + 1].is_ascii_digit() {
                    let digit_start = idx + 1;
                    let mut digit_end = digit_start;
                    while digit_end < len && bytes[digit_end].is_ascii_digit() {
                        digit_end += 1;
                    }
                    let digits = &sql_template[digit_start..digit_end];
                    let valid = digits
                        .parse::<usize>()
                        .ok()
                        .is_some_and(|n| n >= 1 && n <= explicit_params.len());
                    if !valid {
                        return Err(error::sql_compile_failed(
                            format!(
                                "PostgreSQL 静态占位符 `${digits}` 超出显式参数范围（共 {} 个显式参数）",
                                explicit_params.len()
                            ),
                            format!(
                                "PostgreSQL static placeholder `${digits}` is out of range for {} explicit parameter(s)",
                                explicit_params.len()
                            ),
                        ));
                    }
                    out_sql.push_str(&sql_template[idx..digit_end]);
                    idx = digit_end;
                    continue;
                }
            }

            out_sql.push('$');
            idx += 1;
            continue;
        }

        // 10. Static `?` placeholder alignment for MySQL and SQLite.
        if matches!(dialect, SqlDialect::Mysql | SqlDialect::Sqlite) && byte == b'?' {
            let Some(explicit_val) = explicit_params.get(explicit_idx) else {
                return Err(error::sql_compile_failed(
                    format!(
                        "静态占位符 `?` 数量超出提供的显式参数数量（共 {} 个显式参数）",
                        explicit_params.len()
                    ),
                    format!(
                        "static `?` placeholder count exceeds provided explicit_params length ({})",
                        explicit_params.len()
                    ),
                ));
            };
            explicit_idx += 1;
            params.push(SqlBindValue::from_json(explicit_val.clone()));
            out_sql.push('?');
            idx += 1;
            continue;
        }

        // 11. Preserve any other character verbatim (UTF-8 safe).
        let Some(ch) = sql_template[idx..].chars().next() else {
            break;
        };
        out_sql.push(ch);
        idx += ch.len_utf8();
    }

    if matches!(dialect, SqlDialect::Mysql | SqlDialect::Sqlite)
        && explicit_idx < explicit_params.len()
    {
        return Err(error::sql_compile_failed(
            format!(
                "显式参数数量（{}）多于 SQL 中的静态 `?` 占位符数量（{}）",
                explicit_params.len(),
                explicit_idx
            ),
            format!(
                "explicit_params count ({}) exceeds static `?` placeholder count ({}) in SQL",
                explicit_params.len(),
                explicit_idx
            ),
        ));
    }

    Ok(CompiledSqlQuery {
        dialect,
        sql: out_sql,
        params,
    })
}

fn is_preceded_by_ident(sql: &str, idx: usize) -> bool {
    sql[..idx]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
}

fn scan_quoted_literal(
    sql: &str,
    idx: &mut usize,
    quote: u8,
    allow_backslash_escape: bool,
) -> bool {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    while *idx < len {
        let byte = bytes[*idx];
        if allow_backslash_escape && byte == b'\\' {
            *idx += 1;
            if *idx < len {
                if let Some(escaped) = sql[*idx..].chars().next() {
                    *idx += escaped.len_utf8();
                }
            }
        } else if byte == quote {
            if *idx + 1 < len && bytes[*idx + 1] == quote {
                *idx += 2;
            } else {
                *idx += 1;
                return true;
            }
        } else {
            *idx += 1;
        }
    }
    false
}

fn parse_dollar_quote_delimiter(slice: &str) -> Option<&str> {
    let bytes = slice.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' {
        return None;
    }
    if bytes[1] == b'$' {
        return Some(&slice[..2]);
    }
    if !(bytes[1].is_ascii_alphabetic() || bytes[1] == b'_') {
        return None;
    }
    let mut end = 2usize;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    if end < bytes.len() && bytes[end] == b'$' {
        Some(&slice[..=end])
    } else {
        None
    }
}

fn scan_balanced_expr(
    input: &str,
    open_brace_idx: usize,
) -> Result<(&str, usize), BilingualError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = open_brace_idx + 1;
    let mut depth: usize = 1;
    let mut in_quote: Option<u8> = None;

    while pos < len {
        let b = bytes[pos];
        if let Some(quote) = in_quote {
            if b == b'\\' {
                pos += 1;
                if pos < len {
                    if let Some(escaped) = input[pos..].chars().next() {
                        pos += escaped.len_utf8();
                    }
                }
                continue;
            }
            if b == quote {
                in_quote = None;
            }
            pos += 1;
        } else if b == b'\'' || b == b'"' {
            in_quote = Some(b);
            pos += 1;
        } else if b == b'{' {
            depth += 1;
            pos += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                let expr = &input[open_brace_idx + 1..pos];
                return Ok((expr, pos + 1));
            }
            pos += 1;
        } else {
            pos += 1;
        }
    }

    Err(error::sql_compile_failed(
        "SQL 模板存在未闭合的 `${...}` 表达式",
        "unclosed `${...}` expression in SQL template",
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::bank_guard::{validate_sql_access_for_dialect, SqlStatementKind};

    fn test_engine() -> TemplateEngine {
        TemplateEngine::new().with_seed(42)
    }

    #[test]
    fn compiles_typed_bindings_for_mysql_sqlite_and_postgres() {
        let mut engine = test_engine();
        let ctx = json!({
            "vars": {
                "null_val": null,
                "active": true,
                "id": 42,
                "amount": 19.75,
                "name": "alice",
                "meta": { "role": "admin", "tags": ["a", "b"] },
                "list": [1, 2, 3],
                "huge_u64": u64::MAX
            }
        });
        let sql = "SELECT * FROM orders WHERE deleted_at IS NOT ${vars.null_val} \
                   AND active = ${vars.active} AND id = ${vars.id} AND amount >= ${vars.amount} \
                   AND name = ${vars.name} AND meta = ${vars.meta} AND list = ${vars.list} \
                   AND big = ${vars.huge_u64}";

        let expected_params = vec![
            SqlBindValue::Null,
            SqlBindValue::Bool(true),
            SqlBindValue::Int(42),
            SqlBindValue::Float(19.75),
            SqlBindValue::String("alice".to_owned()),
            SqlBindValue::Json(json!({ "role": "admin", "tags": ["a", "b"] })),
            SqlBindValue::Json(json!([1, 2, 3])),
            SqlBindValue::Float(u64::MAX as f64),
        ];

        for dialect in [SqlDialect::Mysql, SqlDialect::Sqlite] {
            let compiled = compile_parameterized_sql(sql, dialect, &mut engine, &ctx, &[])
                .expect("should compile for MySQL/SQLite");
            assert_eq!(compiled.dialect, dialect);
            assert_eq!(
                compiled.sql,
                "SELECT * FROM orders WHERE deleted_at IS NOT ? \
                 AND active = ? AND id = ? AND amount >= ? \
                 AND name = ? AND meta = ? AND list = ? \
                 AND big = ?"
            );
            assert_eq!(compiled.params, expected_params);
        }

        let pg = compile_parameterized_sql(sql, SqlDialect::Postgres, &mut engine, &ctx, &[])
            .expect("should compile for Postgres");
        assert_eq!(pg.dialect, SqlDialect::Postgres);
        assert_eq!(
            pg.sql,
            "SELECT * FROM orders WHERE deleted_at IS NOT $1 \
             AND active = $2 AND id = $3 AND amount >= $4 \
             AND name = $5 AND meta = $6 AND list = $7 \
             AND big = $8"
        );
        assert_eq!(pg.params, expected_params);
    }

    #[test]
    fn sql_injection_payload_compiles_to_single_bind_param_and_passes_read_only_gate() {
        let mut engine = test_engine();
        let payload = "admin' OR '1'='1; DROP TABLE users";
        let ctx = json!({ "vars": { "user": payload } });
        let sql = "SELECT id, email FROM users WHERE username = ${vars.user}";

        for (dialect, expected_sql) in [
            (
                SqlDialect::Mysql,
                "SELECT id, email FROM users WHERE username = ?",
            ),
            (
                SqlDialect::Sqlite,
                "SELECT id, email FROM users WHERE username = ?",
            ),
            (
                SqlDialect::Postgres,
                "SELECT id, email FROM users WHERE username = $1",
            ),
        ] {
            let compiled = compile_parameterized_sql(sql, dialect, &mut engine, &ctx, &[])
                .expect("injection payload should safely compile");
            assert_eq!(compiled.sql, expected_sql);
            assert_eq!(
                compiled.params,
                vec![SqlBindValue::String(payload.to_owned())]
            );

            let analysis = validate_sql_access_for_dialect(&compiled.sql, dialect, false)
                .expect("parameterized SQL must pass read-only gate");
            assert_eq!(analysis.kind, SqlStatementKind::ReadOnly);
        }
    }

    #[test]
    fn preserves_template_syntax_inside_quotes_identifiers_comments_and_dollar_quotes() {
        let mut engine = test_engine();
        let ctx = json!({ "vars": { "x": 99 } });

        // Single quotes, double quotes, line comments, block comments across all dialects
        let common_sql =
            "SELECT '${vars.x}', \"${vars.x}\" -- ${vars.x}\n/* ${vars.x} */ FROM t WHERE id = ${vars.x}";
        let mysql =
            compile_parameterized_sql(common_sql, SqlDialect::Mysql, &mut engine, &ctx, &[])
                .expect("mysql quotes/comments");
        assert_eq!(
            mysql.sql,
            "SELECT '${vars.x}', \"${vars.x}\" -- ${vars.x}\n/* ${vars.x} */ FROM t WHERE id = ?"
        );
        assert_eq!(mysql.params, vec![SqlBindValue::Int(99)]);

        // MySQL backslash escapes inside single/double quotes, backticks, `#` comment, and `--` without space
        let mysql_specific = "SELECT 'a\\'${vars.x}', \"b\\\"${vars.x}\", `${vars.x}` # ${vars.x}\nFROM t WHERE v = 1--${vars.x}";
        let mysql2 =
            compile_parameterized_sql(mysql_specific, SqlDialect::Mysql, &mut engine, &ctx, &[])
                .expect("mysql dialect specifics");
        assert_eq!(
            mysql2.sql,
            "SELECT 'a\\'${vars.x}', \"b\\\"${vars.x}\", `${vars.x}` # ${vars.x}\nFROM t WHERE v = 1--?"
        );
        assert_eq!(mysql2.params, vec![SqlBindValue::Int(99)]);

        // SQLite backticks and bracket identifiers `[...]`, plus `''` escape (no backslash escape)
        let sqlite_specific =
            "SELECT 'a''${vars.x}', `${vars.x}`, [${vars.x}] FROM t WHERE id = ${vars.x}";
        let sqlite =
            compile_parameterized_sql(sqlite_specific, SqlDialect::Sqlite, &mut engine, &ctx, &[])
                .expect("sqlite dialect specifics");
        assert_eq!(
            sqlite.sql,
            "SELECT 'a''${vars.x}', `${vars.x}`, [${vars.x}] FROM t WHERE id = ?"
        );
        assert_eq!(sqlite.params, vec![SqlBindValue::Int(99)]);

        // Postgres dollar-quoted strings ($tag$...$tag$ and $$...$$), E'...' escapes, and nested block comments
        let pg_specific = "SELECT $body$hello ${vars.x} $1$body$, $$plain ${vars.x}$$, \
                           E'esc\\'${vars.x}', e'low\\'${vars.x}', \
                           /* outer /* inner ${vars.x} */ still comment ${vars.x} */ \
                           col FROM t WHERE id = ${vars.x}";
        let pg =
            compile_parameterized_sql(pg_specific, SqlDialect::Postgres, &mut engine, &ctx, &[])
                .expect("postgres dialect specifics");
        assert_eq!(
            pg.sql,
            "SELECT $body$hello ${vars.x} $1$body$, $$plain ${vars.x}$$, \
             E'esc\\'${vars.x}', e'low\\'${vars.x}', \
             /* outer /* inner ${vars.x} */ still comment ${vars.x} */ \
             col FROM t WHERE id = $1"
        );
        assert_eq!(pg.params, vec![SqlBindValue::Int(99)]);
    }

    #[test]
    fn dialect_differences_for_backslashes_nested_comments_and_pg_ident_dollars() {
        let mut engine = test_engine();
        let ctx = json!({ "vars": { "x": 7 } });

        // Standard `'foo\'` closes in Postgres & SQLite (no backslash escape), but is unclosed in MySQL
        let backslash_sql = "SELECT 'foo\\' || ${vars.x}";
        let pg =
            compile_parameterized_sql(backslash_sql, SqlDialect::Postgres, &mut engine, &ctx, &[])
                .expect("PG standard single quote does not escape backslash");
        assert_eq!(pg.sql, "SELECT 'foo\\' || $1");
        assert_eq!(pg.params, vec![SqlBindValue::Int(7)]);

        let sqlite =
            compile_parameterized_sql(backslash_sql, SqlDialect::Sqlite, &mut engine, &ctx, &[])
                .expect("SQLite single quote does not escape backslash");
        assert_eq!(sqlite.sql, "SELECT 'foo\\' || ?");
        assert_eq!(sqlite.params, vec![SqlBindValue::Int(7)]);

        let mysql_err =
            compile_parameterized_sql(backslash_sql, SqlDialect::Mysql, &mut engine, &ctx, &[])
                .expect_err("MySQL single quote escapes closing quote after backslash");
        assert_eq!(mysql_err.code, "runner.sql_compile_failed");

        // Non-nested block comments close at first `*/` in MySQL & SQLite, but remain open in Postgres
        let nested_comment_sql = "SELECT /* outer /* inner */ ${vars.x}";
        for dialect in [SqlDialect::Mysql, SqlDialect::Sqlite] {
            let compiled =
                compile_parameterized_sql(nested_comment_sql, dialect, &mut engine, &ctx, &[])
                    .expect("MySQL/SQLite block comments are non-nested");
            assert_eq!(compiled.sql, "SELECT /* outer /* inner */ ?");
            assert_eq!(compiled.params, vec![SqlBindValue::Int(7)]);
        }
        let pg_nested_err = compile_parameterized_sql(
            nested_comment_sql,
            SqlDialect::Postgres,
            &mut engine,
            &ctx,
            &[],
        )
        .expect_err("Postgres nested block comment must be rejected when unclosed");
        assert_eq!(pg_nested_err.code, "runner.sql_compile_failed");

        // Postgres identifiers containing `$` (e.g., `col$1`, `a$b$c`) and `col_e'...'` (not `E'...'`)
        let pg_ident = compile_parameterized_sql(
            "SELECT col$1, a$b$c, col_e'\\' || ${vars.x} FROM t",
            SqlDialect::Postgres,
            &mut engine,
            &ctx,
            &[],
        )
        .expect("PG identifiers with `$` or trailing `e` before quote must not misparse");
        assert_eq!(pg_ident.sql, "SELECT col$1, a$b$c, col_e'\\' || $1 FROM t");
        assert_eq!(pg_ident.params, vec![SqlBindValue::Int(7)]);
    }

    #[test]
    fn unescapes_double_dollar_and_handles_nested_braces_and_quoted_braces_in_expr() {
        let mut engine = test_engine();
        let ctx = json!({
            "vars": {
                "fallback": "ok"
            }
        });

        for dialect in [SqlDialect::Mysql, SqlDialect::Sqlite, SqlDialect::Postgres] {
            let escaped = compile_parameterized_sql(
                "SELECT $${literal}, $${another} FROM t",
                dialect,
                &mut engine,
                &ctx,
                &[],
            )
            .expect("escaped $${...} should succeed");
            assert_eq!(escaped.sql, "SELECT ${literal}, ${another} FROM t");
            assert!(escaped.params.is_empty());
        }

        // Nested braces (dict literal) and quoted closing brace inside `${...}`
        let complex = compile_parameterized_sql(
            "SELECT * FROM t WHERE a = ${ {'k': {'v': 7}}.k.v } AND b = ${vars.missing | default('}')}",
            SqlDialect::Postgres,
            &mut engine,
            &ctx,
            &[],
        )
        .expect("nested braces and quoted braces in expression should succeed");
        assert_eq!(complex.sql, "SELECT * FROM t WHERE a = $1 AND b = $2");
        assert_eq!(
            complex.params,
            vec![SqlBindValue::Int(7), SqlBindValue::String("}".to_owned())]
        );
    }

    #[test]
    fn rejects_empty_unclosed_malformed_and_undefined_expressions() {
        let mut engine = test_engine();
        let ctx = json!({ "vars": { "ok": 1 } });

        let bad_cases = [
            ("empty sql", "   \n\t  ", SqlDialect::Mysql),
            ("unclosed expr", "SELECT ${vars.ok", SqlDialect::Mysql),
            ("empty expr", "SELECT ${}", SqlDialect::Postgres),
            ("whitespace expr", "SELECT ${   }", SqlDialect::Sqlite),
            ("unclosed single quote", "SELECT 'abc", SqlDialect::Mysql),
            (
                "unclosed double quote",
                "SELECT \"abc",
                SqlDialect::Postgres,
            ),
            ("unclosed backtick", "SELECT `abc", SqlDialect::Mysql),
            ("unclosed bracket", "SELECT [abc", SqlDialect::Sqlite),
            (
                "unclosed dollar quote",
                "SELECT $tag$abc",
                SqlDialect::Postgres,
            ),
            ("unclosed block comment", "SELECT /* comment", SqlDialect::Mysql),
            (
                "unclosed nested block comment",
                "SELECT /* outer /* inner */",
                SqlDialect::Postgres,
            ),
            (
                "unclosed pg escape string",
                "SELECT E'abc\\'",
                SqlDialect::Postgres,
            ),
            (
                "undefined variable",
                "SELECT * FROM t WHERE id = ${vars.does_not_exist}",
                SqlDialect::Postgres,
            ),
            (
                "non-ascii undefined variable",
                "SELECT * FROM t WHERE id = ${vars.不存在}",
                SqlDialect::Mysql,
            ),
            (
                "bad template syntax",
                "SELECT * FROM t WHERE id = ${1 +}",
                SqlDialect::Mysql,
            ),
        ];

        for (label, sql, dialect) in bad_cases {
            let err = compile_parameterized_sql(sql, dialect, &mut engine, &ctx, &[])
                .expect_err(&format!("case `{label}` must fail"));
            assert_eq!(
                err.code, "runner.sql_compile_failed",
                "unexpected error code for case `{label}`: {err:?}"
            );
            assert!(
                err.en.is_ascii(),
                "English error must be strictly ASCII for `{label}`: {}",
                err.en
            );
        }
    }

    #[test]
    fn combines_explicit_params_with_dynamic_expressions_for_mysql_sqlite_and_postgres() {
        let mut engine = test_engine();
        let ctx = json!({
            "vars": {
                "name": "bob",
                "score": 88.5
            }
        });

        // MySQL & SQLite interleaved `?` and `${...}` (plus `?` inside quotes/comments ignored)
        let interleaved_sql =
            "SELECT '?' /* ? */ FROM users WHERE tenant = ? AND name = ${vars.name} AND score > ? AND tag = ${vars.score}";
        for dialect in [SqlDialect::Mysql, SqlDialect::Sqlite] {
            let compiled = compile_parameterized_sql(
                interleaved_sql,
                dialect,
                &mut engine,
                &ctx,
                &[json!(100), json!(50)],
            )
            .expect("interleaved explicit + dynamic params must succeed");
            assert_eq!(
                compiled.sql,
                "SELECT '?' /* ? */ FROM users WHERE tenant = ? AND name = ? AND score > ? AND tag = ?"
            );
            assert_eq!(
                compiled.params,
                vec![
                    SqlBindValue::Int(100),
                    SqlBindValue::String("bob".to_owned()),
                    SqlBindValue::Int(50),
                    SqlBindValue::Float(88.5),
                ]
            );

            // Too few explicit params
            let too_few = compile_parameterized_sql(
                "SELECT * FROM t WHERE a = ? AND b = ?",
                dialect,
                &mut engine,
                &ctx,
                &[json!(1)],
            )
            .expect_err("too few explicit params must fail");
            assert_eq!(too_few.code, "runner.sql_compile_failed");
            assert!(too_few.en.is_ascii());

            // Too many explicit params
            let too_many = compile_parameterized_sql(
                "SELECT * FROM t WHERE a = ? AND b = ${vars.name}",
                dialect,
                &mut engine,
                &ctx,
                &[json!(1), json!(2)],
            )
            .expect_err("unconsumed extra explicit params must fail");
            assert_eq!(too_many.code, "runner.sql_compile_failed");
            assert!(too_many.en.is_ascii());
        }

        // PostgreSQL explicit `$1` + dynamic `${...}` -> `$2`, `$3`, including repeated `$1` and dynamic-before-static
        let pg = compile_parameterized_sql(
            "SELECT '$99' FROM users WHERE name = ${vars.name} AND (tenant = $1 OR backup_tenant = $1) AND score = ${vars.score}",
            SqlDialect::Postgres,
            &mut engine,
            &ctx,
            &[json!(7)],
        )
        .expect("postgres explicit + dynamic params must succeed");
        assert_eq!(
            pg.sql,
            "SELECT '$99' FROM users WHERE name = $2 AND (tenant = $1 OR backup_tenant = $1) AND score = $3"
        );
        assert_eq!(
            pg.params,
            vec![
                SqlBindValue::Int(7),
                SqlBindValue::String("bob".to_owned()),
                SqlBindValue::Float(88.5),
            ]
        );

        // PostgreSQL out-of-range `$0`, `$99`, and `$2` when only 1 explicit param exists
        for bad_pg in [
            "SELECT * FROM t WHERE id = $0",
            "SELECT * FROM t WHERE id = $99",
            "SELECT * FROM t WHERE a = ${vars.name} AND b = $2",
        ] {
            let err = compile_parameterized_sql(
                bad_pg,
                SqlDialect::Postgres,
                &mut engine,
                &ctx,
                &[json!(7)],
            )
            .expect_err(&format!("invalid pg placeholder `{bad_pg}` must fail"));
            assert_eq!(err.code, "runner.sql_compile_failed");
            assert!(err.en.is_ascii());
        }

        // PostgreSQL JSONB `?` operator is preserved, not treated as a bind placeholder
        let pg_jsonb = compile_parameterized_sql(
            "SELECT * FROM docs WHERE payload ? ${vars.name}",
            SqlDialect::Postgres,
            &mut engine,
            &ctx,
            &[],
        )
        .expect("postgres JSONB `?` operator must remain intact");
        assert_eq!(pg_jsonb.sql, "SELECT * FROM docs WHERE payload ? $1");
        assert_eq!(
            pg_jsonb.params,
            vec![SqlBindValue::String("bob".to_owned())]
        );
    }

    #[test]
    fn sql_bind_value_serde_tag_format_matches_contract() {
        assert_eq!(
            serde_json::to_value(SqlBindValue::Null).unwrap(),
            json!({ "type": "null" })
        );
        assert_eq!(
            serde_json::to_value(SqlBindValue::Bool(true)).unwrap(),
            json!({ "type": "bool", "value": true })
        );
        assert_eq!(
            serde_json::to_value(SqlBindValue::Int(-5)).unwrap(),
            json!({ "type": "int", "value": -5 })
        );
        assert_eq!(
            serde_json::to_value(SqlBindValue::Float(2.5)).unwrap(),
            json!({ "type": "float", "value": 2.5 })
        );
        assert_eq!(
            serde_json::to_value(SqlBindValue::String("hi".to_owned())).unwrap(),
            json!({ "type": "string", "value": "hi" })
        );
        assert_eq!(
            serde_json::to_value(SqlBindValue::Json(json!({ "k": 1 }))).unwrap(),
            json!({ "type": "json", "value": { "k": 1 } })
        );
    }
}
