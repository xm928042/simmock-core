//! Lexical read-only safety gates for SQL and Redis Data Bank operations.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
// Explicitly link Data Bank driver crates wired in this crate for the connector modules.
use redis as _;
use sqlx as _;

use crate::error::{self, BilingualError};

/// Classification of a single SQL statement as read-only or state-mutating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlStatementKind {
    /// Statement is safe to execute in read-only mode.
    ReadOnly,
    /// Statement performs writes, locks, DDL, session mutation, or non-read-only work.
    Write,
}

/// Lexical analysis result for a single SQL statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SqlAnalysis {
    /// Leading SQL keyword normalized to ASCII uppercase (empty if first token is not a word).
    pub leading_keyword: String,
    /// Read-only vs write classification.
    pub kind: SqlStatementKind,
}

/// Analyzes a single SQL statement lexically without executing it.
///
/// Rejects empty / comment-only SQL, unterminated comments or string literals,
/// MySQL executable conditional comments (`/*! ... */`), and multi-statement SQL
/// containing tokens after a `;` terminator.
pub fn analyze_sql_statement(sql: &str) -> Result<SqlAnalysis, BilingualError> {
    let tokens = tokenize_sql(sql)?;
    let stmt_tokens = extract_single_statement(&tokens)?;
    Ok(classify_statement(stmt_tokens))
}

/// Validates SQL syntax gate and enforces read-only access when `is_write == false`.
pub fn validate_sql_access(sql: &str, is_write: bool) -> Result<SqlAnalysis, BilingualError> {
    let analysis = analyze_sql_statement(sql)?;
    if !is_write && analysis.kind == SqlStatementKind::Write {
        let kw_zh = if analysis.leading_keyword.is_empty() {
            "非关键字开头"
        } else {
            analysis.leading_keyword.as_str()
        };
        let kw_en = if analysis.leading_keyword.is_empty() {
            "non-keyword leading token".to_owned()
        } else {
            error::sanitize_ascii(&analysis.leading_keyword)
        };
        return Err(error::write_not_allowed(
            format!("检测到写或受限 SQL 语句（前置词元：`{kw_zh}`），需显式启用 is_write"),
            format!(
                "detected write or restricted SQL statement (leading token: `{kw_en}`); enable is_write explicitly"
            ),
        ));
    }
    Ok(analysis)
}

/// Validates a Redis command name and enforces the strict read-only allowlist when `is_write == false`.
///
/// Returns the normalized ASCII uppercase command name on success.
pub fn validate_redis_command(
    command: &str,
    args: &[String],
    is_write: bool,
) -> Result<String, BilingualError> {
    if command.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(error::invalid_redis_command(
            "Redis 命令名禁止包含 CR/LF/NUL 控制字符",
            "Redis command name must not contain CR/LF/NUL control characters",
        ));
    }

    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(error::invalid_redis_command(
            "Redis 命令名不能为空",
            "Redis command name must not be empty",
        ));
    }

    if !trimmed.is_ascii()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(error::invalid_redis_command(
            format!("Redis 命令名 `{trimmed}` 包含空白、控制字符或非 ASCII 字符"),
            format!(
                "Redis command name `{}` contains whitespace, control, or non-ASCII characters",
                error::sanitize_ascii(trimmed)
            ),
        ));
    }

    let normalized = trimmed.to_ascii_uppercase();
    if !is_write && !is_read_only_redis_command(&normalized, args) {
        return Err(error::write_not_allowed(
            format!("Redis 命令 `{normalized}` 不在只读白名单内，需显式启用 is_write"),
            format!(
                "Redis command `{normalized}` is not in the read-only allowlist; enable is_write explicitly"
            ),
        ));
    }

    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    Quoted,
    Semicolon,
    LParen,
    RParen,
    Dot,
    Other,
}

const READ_ONLY_LEADING_KEYWORDS: &[&str] = &["SELECT", "WITH", "SHOW", "EXPLAIN"];

const SQL_WRITE_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "COPY",
    "VACUUM",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "SET",
    "LOCK",
    "UNLOCK",
    "DO",
    "LOAD",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "PREPARE",
    "DEALLOCATE",
    "HANDLER",
    "INTO",
];

const READ_ONLY_REDIS_COMMANDS: &[&str] = &[
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
    "SUBSTR",
    "GETBIT",
    "BITCOUNT",
    "BITPOS",
    "EXISTS",
    "TYPE",
    "TTL",
    "PTTL",
    "EXPIRETIME",
    "PEXPIRETIME",
    "KEYS",
    "SCAN",
    "RANDOMKEY",
    "DBSIZE",
    "PING",
    "ECHO",
    "TIME",
    "INFO",
    "HGET",
    "HMGET",
    "HGETALL",
    "HEXISTS",
    "HLEN",
    "HKEYS",
    "HVALS",
    "HSCAN",
    "HSTRLEN",
    "HRANDFIELD",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    "SMEMBERS",
    "SISMEMBER",
    "SMISMEMBER",
    "SCARD",
    "SRANDMEMBER",
    "SDIFF",
    "SINTER",
    "SUNION",
    "SSCAN",
    "ZRANGE",
    "ZREVRANGE",
    "ZRANGEBYSCORE",
    "ZREVRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZSCORE",
    "ZMSCORE",
    "ZRANK",
    "ZREVRANK",
    "ZCARD",
    "ZCOUNT",
    "ZLEXCOUNT",
    "ZSCAN",
    "XLEN",
    "XRANGE",
    "XREVRANGE",
    "XINFO",
    "GEOPOS",
    "GEODIST",
    "GEOHASH",
    "GEOSEARCH",
    "PFCOUNT",
    "JSON.GET",
    "JSON.MGET",
    "JSON.TYPE",
    "JSON.STRLEN",
    "JSON.ARRLEN",
    "JSON.OBJLEN",
    "JSON.OBJKEYS",
];

fn is_read_only_redis_command(normalized_cmd: &str, args: &[String]) -> bool {
    if READ_ONLY_REDIS_COMMANDS.contains(&normalized_cmd) {
        return true;
    }

    match normalized_cmd {
        "OBJECT" => args
            .first()
            .map(|arg| arg.trim().to_ascii_uppercase())
            .is_some_and(|sub| matches!(sub.as_str(), "ENCODING" | "REFCOUNT" | "IDLETIME" | "FREQ")),
        "MEMORY" => args
            .first()
            .map(|arg| arg.trim().to_ascii_uppercase())
            .is_some_and(|sub| sub == "USAGE"),
        _ => false,
    }
}

fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, BilingualError> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut idx = 0usize;

    while idx < len {
        let byte = bytes[idx];

        // ASCII whitespace fast path.
        if byte.is_ascii_whitespace() {
            idx += 1;
            continue;
        }

        // Single-line `--` comment.
        if byte == b'-' && idx + 1 < len && bytes[idx + 1] == b'-' {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }

        // MySQL single-line `#` comment.
        if byte == b'#' {
            idx += 1;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }

        // Block comment `/* ... */` (supports PostgreSQL nested comments; rejects MySQL `/*! ... */`).
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            if idx + 2 < len && bytes[idx + 2] == b'!' {
                return Err(error::sql_compile_failed(
                    "出于安全限制，不支持 MySQL 可执行条件注释 `/*! ... */`",
                    "MySQL executable conditional comments `/*! ... */` are forbidden for safety",
                ));
            }
            idx += 2;
            let mut depth = 1usize;
            while idx < len && depth > 0 {
                if bytes[idx] == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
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
            continue;
        }

        // Single-quoted string literal `'...'` (supports both `''` and `\'`/`\\` escapes).
        if byte == b'\'' {
            idx += 1;
            let mut closed = false;
            while idx < len {
                if bytes[idx] == b'\\' {
                    if idx + 1 < len && matches!(bytes[idx + 1], b'\\' | b'\'') {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else if bytes[idx] == b'\'' {
                    if idx + 1 < len && bytes[idx + 1] == b'\'' {
                        idx += 2;
                    } else {
                        idx += 1;
                        closed = true;
                        break;
                    }
                } else {
                    idx += 1;
                }
            }
            if !closed {
                return Err(error::sql_compile_failed(
                    "存在未闭合的单引号字符串字面量",
                    "unclosed single-quoted string literal",
                ));
            }
            tokens.push(SqlToken::Quoted);
            continue;
        }

        // Double-quoted identifier `"..."` (supports `""` escape).
        if byte == b'"' {
            idx += 1;
            let mut closed = false;
            while idx < len {
                if bytes[idx] == b'"' {
                    if idx + 1 < len && bytes[idx + 1] == b'"' {
                        idx += 2;
                    } else {
                        idx += 1;
                        closed = true;
                        break;
                    }
                } else {
                    idx += 1;
                }
            }
            if !closed {
                return Err(error::sql_compile_failed(
                    "存在未闭合的双引号标识符",
                    "unclosed double-quoted identifier",
                ));
            }
            tokens.push(SqlToken::Quoted);
            continue;
        }

        // Backtick-quoted identifier `` `...` `` (supports `` `` `` escape).
        if byte == b'`' {
            idx += 1;
            let mut closed = false;
            while idx < len {
                if bytes[idx] == b'`' {
                    if idx + 1 < len && bytes[idx + 1] == b'`' {
                        idx += 2;
                    } else {
                        idx += 1;
                        closed = true;
                        break;
                    }
                } else {
                    idx += 1;
                }
            }
            if !closed {
                return Err(error::sql_compile_failed(
                    "存在未闭合的反引号标识符",
                    "unclosed backtick-quoted identifier",
                ));
            }
            tokens.push(SqlToken::Quoted);
            continue;
        }

        // PostgreSQL dollar-quoted string `$tag$...$tag$` (never confused with `$1` / `${...}`).
        if byte == b'$' {
            if let Some(delimiter) = parse_dollar_quote_delimiter(&sql[idx..]) {
                let content_start = idx + delimiter.len();
                let Some(rel_end) = sql[content_start..].find(delimiter) else {
                    return Err(error::sql_compile_failed(
                        format!("存在未闭合的 PostgreSQL 美元引号字面量 `{delimiter}`"),
                        format!("unclosed PostgreSQL dollar-quoted literal `{delimiter}`"),
                    ));
                };
                idx = content_start + rel_end + delimiter.len();
                tokens.push(SqlToken::Quoted);
                continue;
            }
            idx += 1;
            tokens.push(SqlToken::Other);
            continue;
        }

        // Single-character punctuation tokens.
        match byte {
            b';' => {
                idx += 1;
                tokens.push(SqlToken::Semicolon);
                continue;
            }
            b'(' => {
                idx += 1;
                tokens.push(SqlToken::LParen);
                continue;
            }
            b')' => {
                idx += 1;
                tokens.push(SqlToken::RParen);
                continue;
            }
            b'.' => {
                idx += 1;
                tokens.push(SqlToken::Dot);
                continue;
            }
            _ => {}
        }

        // Numeric literal digits.
        if byte.is_ascii_digit() {
            while idx < len && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            tokens.push(SqlToken::Other);
            continue;
        }

        // Unicode-aware whitespace / identifier / symbol fallback.
        let Some(ch) = sql[idx..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            idx += ch.len_utf8();
            continue;
        }
        if ch.is_alphabetic() || ch == '_' {
            let start = idx;
            idx += ch.len_utf8();
            while let Some(next_ch) = sql[idx..].chars().next() {
                if next_ch.is_alphanumeric() || next_ch == '_' {
                    idx += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(SqlToken::Word(sql[start..idx].to_ascii_uppercase()));
            continue;
        }

        idx += ch.len_utf8();
        tokens.push(SqlToken::Other);
    }

    Ok(tokens)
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

fn extract_single_statement(tokens: &[SqlToken]) -> Result<&[SqlToken], BilingualError> {
    let stmt_tokens = if let Some(semi_idx) =
        tokens.iter().position(|tok| matches!(tok, SqlToken::Semicolon))
    {
        if tokens[semi_idx + 1..]
            .iter()
            .any(|tok| !matches!(tok, SqlToken::Semicolon))
        {
            return Err(error::sql_multi_statement_forbidden(
                "检测到分号后存在额外 SQL 词元，请拆分为独立步骤执行",
                "detected additional SQL tokens after semicolon; split into separate steps",
            ));
        }
        &tokens[..semi_idx]
    } else {
        tokens
    };

    if stmt_tokens.is_empty() {
        return Err(error::sql_compile_failed(
            "SQL 语句为空或仅包含注释",
            "SQL statement is empty or contains only comments",
        ));
    }

    Ok(stmt_tokens)
}

fn classify_statement(stmt_tokens: &[SqlToken]) -> SqlAnalysis {
    let leading_keyword = match stmt_tokens.first() {
        Some(SqlToken::Word(word)) => word.clone(),
        _ => String::new(),
    };

    if !READ_ONLY_LEADING_KEYWORDS.contains(&leading_keyword.as_str()) {
        return SqlAnalysis {
            leading_keyword,
            kind: SqlStatementKind::Write,
        };
    }

    // `SHOW` statements (e.g. `SHOW CREATE TABLE`, `SHOW GRANTS`, `SHOW VARIABLES`) never mutate state,
    // and multi-statement `;` smuggling has already been rejected above.
    if leading_keyword == "SHOW" {
        return SqlAnalysis {
            leading_keyword,
            kind: SqlStatementKind::ReadOnly,
        };
    }

    // Scan the entire token stream at any parenthesis depth for mutating or locking constructs.
    for (idx, token) in stmt_tokens.iter().enumerate() {
        let SqlToken::Word(word) = token else {
            continue;
        };

        // Qualified column/member access (e.g. `t.update`, `t.set`) is never a write clause.
        if idx > 0 && matches!(stmt_tokens[idx - 1], SqlToken::Dot) {
            continue;
        }

        if SQL_WRITE_KEYWORDS.contains(&word.as_str()) {
            return SqlAnalysis {
                leading_keyword,
                kind: SqlStatementKind::Write,
            };
        }

        // Distinguish SQL string function `REPLACE(a, b, c)` from DML `REPLACE INTO ...`.
        if word == "REPLACE" && !matches!(stmt_tokens.get(idx + 1), Some(SqlToken::LParen)) {
            return SqlAnalysis {
                leading_keyword,
                kind: SqlStatementKind::Write,
            };
        }

        // Locking reads: `FOR UPDATE`, `FOR SHARE`, `FOR KEY SHARE`, `FOR NO KEY UPDATE`.
        if word == "FOR" && is_locking_for_clause(stmt_tokens, idx) {
            return SqlAnalysis {
                leading_keyword,
                kind: SqlStatementKind::Write,
            };
        }
    }

    SqlAnalysis {
        leading_keyword,
        kind: SqlStatementKind::ReadOnly,
    }
}

fn is_locking_for_clause(tokens: &[SqlToken], for_idx: usize) -> bool {
    match tokens.get(for_idx + 1) {
        Some(SqlToken::Word(next)) if matches!(next.as_str(), "UPDATE" | "SHARE") => true,
        Some(SqlToken::Word(next)) if next == "KEY" => {
            matches!(tokens.get(for_idx + 2), Some(SqlToken::Word(w)) if w == "SHARE")
        }
        Some(SqlToken::Word(next)) if next == "NO" => {
            matches!(tokens.get(for_idx + 2), Some(SqlToken::Word(w)) if w == "KEY")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bilingual_code(err: &BilingualError, expected_code: &str) {
        assert_eq!(err.code, expected_code, "unexpected error: {err:?}");
        assert!(!err.zh.trim().is_empty(), "empty zh in {err:?}");
        assert!(!err.en.trim().is_empty(), "empty en in {err:?}");
        assert!(err.en.is_ascii(), "en must be pure ASCII: `{}`", err.en);
        assert!(
            !err.zh.is_ascii(),
            "zh must contain Chinese characters: `{}`",
            err.zh
        );
    }

    #[test]
    fn sql_allows_read_only_select_with_show_and_explain() {
        let cases = [
            ("SELECT 1", "SELECT"),
            ("  select id, name from users where id = $1 ;  ", "SELECT"),
            ("SELECT REPLACE(phone, '-', '') FROM users", "SELECT"),
            ("SELECT t.update, t.set, \"DELETE\", `insert` FROM users t", "SELECT"),
            ("SELECT SUBSTRING(name FROM 1 FOR 3) FROM users", "SELECT"),
            (
                "/* lead comment /* nested DELETE */ still comment */\n-- UPDATE users\n# DROP TABLE users\nSELECT 'DELETE FROM users; DROP TABLE x' AS s, $tag$ INSERT INTO y; $tag$ AS pg FROM dual;",
                "SELECT",
            ),
            (
                "SELECT 'it''s ok', 'escaped \\' quote', 'slash\\\\' FROM t",
                "SELECT",
            ),
            (
                "WITH active AS (SELECT id FROM users WHERE active = true) SELECT * FROM active",
                "WITH",
            ),
            ("SHOW TABLES", "SHOW"),
            ("SHOW CREATE TABLE users", "SHOW"),
            ("SHOW GRANTS FOR current_user", "SHOW"),
            ("EXPLAIN SELECT * FROM users", "EXPLAIN"),
            ("EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM users", "EXPLAIN"),
            ("EXPLAIN QUERY PLAN SELECT id FROM users", "EXPLAIN"),
            ("SELECT * FROM users WHERE id = $1 AND code = $2; -- trailing comment", "SELECT"),
        ];

        for (sql, expected_lead) in cases {
            let analysis = validate_sql_access(sql, false)
                .unwrap_or_else(|e| panic!("expected read-only pass for `{sql}`, got {e:?}"));
            assert_eq!(analysis.leading_keyword, expected_lead, "sql={sql}");
            assert_eq!(analysis.kind, SqlStatementKind::ReadOnly, "sql={sql}");
        }
    }

    #[test]
    fn sql_blocks_write_statements_ctes_locking_and_into_when_read_only() {
        let write_cases = [
            "INSERT INTO users(name) VALUES ('alice')",
            "UPDATE users SET name = 'bob' WHERE id = 1",
            "DELETE FROM users WHERE id = 1",
            "MERGE INTO dst USING src ON dst.id = src.id WHEN MATCHED THEN UPDATE SET x = 1",
            "REPLACE INTO users(id, name) VALUES (1, 'a')",
            "CREATE TABLE t (id INT)",
            "ALTER TABLE t ADD COLUMN c TEXT",
            "DROP TABLE users",
            "TRUNCATE TABLE users",
            "GRANT SELECT ON users TO guest",
            "REVOKE SELECT ON users FROM guest",
            "CALL reset_data()",
            "EXEC sp_cleanup",
            "EXECUTE my_plan",
            "COPY users TO '/tmp/out.csv'",
            "VACUUM FULL",
            "ATTACH DATABASE '/tmp/other.db' AS other",
            "DETACH DATABASE other",
            "PRAGMA journal_mode = WAL",
            "SET search_path TO public",
            "LOCK TABLE users IN EXCLUSIVE MODE",
            "UNLOCK TABLES",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "DO $$ BEGIN PERFORM 1; END $$",
            "LOAD DATA INFILE '/tmp/x' INTO TABLE users",
            // Writable CTEs
            "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d",
            "WITH ins AS (INSERT INTO audit(msg) VALUES ('x') RETURNING id) SELECT * FROM ins",
            "WITH upd AS (UPDATE users SET flag = 1 RETURNING id) SELECT * FROM upd",
            "WITH cte AS (SELECT 1 AS id) DELETE FROM users WHERE id IN (SELECT id FROM cte)",
            // SELECT ... INTO / OUTFILE / DUMPFILE
            "SELECT * INTO backup_users FROM users",
            "SELECT * FROM users INTO OUTFILE '/tmp/dump.txt'",
            "SELECT * FROM users INTO DUMPFILE '/tmp/dump.bin'",
            // Locking reads
            "SELECT * FROM users WHERE id = 1 FOR UPDATE",
            "SELECT * FROM users WHERE id = 1 FOR SHARE",
            "SELECT * FROM users WHERE id = 1 FOR NO KEY UPDATE",
            "SELECT * FROM users WHERE id = 1 FOR KEY SHARE",
            "SELECT * FROM users WHERE id = 1 LOCK IN SHARE MODE",
            // EXPLAIN wrapping write statements
            "EXPLAIN INSERT INTO users VALUES (1)",
            "EXPLAIN ANALYZE DELETE FROM users",
            "EXPLAIN (ANALYZE) UPDATE users SET active = false",
            "EXPLAIN WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
            // Non-keyword leading token (fail-closed)
            "(SELECT 1)",
            // Non-ASCII leading token (must stay fail-closed and emit pure ASCII English)
            "更新 用户 SET 名称 = '测试'",
        ];

        for sql in write_cases {
            let analysis = analyze_sql_statement(sql)
                .unwrap_or_else(|e| panic!("expected analysis ok for `{sql}`, got {e:?}"));
            assert_eq!(analysis.kind, SqlStatementKind::Write, "sql={sql}");

            let err = validate_sql_access(sql, false)
                .expect_err(&format!("expected read-only rejection for `{sql}`"));
            assert_bilingual_code(&err, "runner.write_not_allowed");

            // Same single statement must be allowed when is_write == true.
            let allowed = validate_sql_access(sql, true)
                .unwrap_or_else(|e| panic!("expected write-mode pass for `{sql}`, got {e:?}"));
            assert_eq!(allowed.kind, SqlStatementKind::Write, "sql={sql}");
        }
    }

    #[test]
    fn sql_rejects_multi_statement_even_when_write_enabled() {
        let multi_cases = [
            "SELECT 1; SELECT 2",
            "SELECT 1; DROP TABLE users",
            "INSERT INTO t VALUES (1); DELETE FROM t",
            "; SELECT 1",
            "SELECT 1; /* comment */ UPDATE t SET a = 1",
        ];

        for sql in multi_cases {
            for is_write in [false, true] {
                let err = validate_sql_access(sql, is_write).expect_err(&format!(
                    "expected multi-statement rejection for `{sql}` (is_write={is_write})"
                ));
                assert_bilingual_code(&err, "runner.sql_multi_statement_forbidden");
            }
        }
    }

    #[test]
    fn sql_rejects_empty_and_unclosed_lexical_constructs() {
        let invalid_cases = [
            "",
            "   \n\t  ",
            "-- only a comment",
            "# mysql comment only",
            "/* block comment only */",
            ";",
            "  ;  -- trailing only",
            "SELECT 'unclosed string",
            "SELECT \"unclosed ident",
            "SELECT `unclosed backtick",
            "SELECT /* unclosed block comment",
            "SELECT /* outer /* inner */ still unclosed",
            "SELECT $$unclosed dollar quote",
            "SELECT $tag$unclosed tagged dollar quote$other$",
            "SELECT 1 /*!50000 ; DROP TABLE users */",
        ];

        for sql in invalid_cases {
            let err = analyze_sql_statement(sql)
                .expect_err(&format!("expected compile failure for `{sql}`"));
            assert_bilingual_code(&err, "runner.sql_compile_failed");
        }
    }

    #[test]
    fn redis_validates_command_syntax_and_rejects_injection() {
        let bad_commands = [
            "",
            "   ",
            "GET foo",
            "GET\tfoo",
            "GET\r\nSET a b",
            "GET\r\n",
            "\nGET",
            "GET\0",
            "获取",
        ];

        for cmd in bad_commands {
            for is_write in [false, true] {
                let err = validate_redis_command(cmd, &[], is_write).expect_err(&format!(
                    "expected invalid command for `{cmd:?}` (is_write={is_write})"
                ));
                assert_bilingual_code(&err, "runner.invalid_redis_command");
            }
        }
    }

    #[test]
    fn redis_enforces_strict_read_only_allowlist_and_subcommands() {
        let read_only_cases: &[(&str, &[&str], &str)] = &[
            ("get", &["user:1"], "GET"),
            ("  mget  ", &["k1", "k2"], "MGET"),
            ("strlen", &["k1"], "STRLEN"),
            ("getrange", &["k1", "0", "4"], "GETRANGE"),
            ("substr", &["k1", "0", "4"], "SUBSTR"),
            ("exists", &["k1"], "EXISTS"),
            ("ttl", &["k1"], "TTL"),
            ("pttl", &["k1"], "PTTL"),
            ("ping", &[], "PING"),
            ("hgetall", &["hash:1"], "HGETALL"),
            ("lrange", &["list:1", "0", "-1"], "LRANGE"),
            ("smembers", &["set:1"], "SMEMBERS"),
            ("zrange", &["zset:1", "0", "-1"], "ZRANGE"),
            ("xrange", &["stream:1", "-", "+"], "XRANGE"),
            ("xinfo", &["STREAM", "stream:1"], "XINFO"),
            ("geodist", &["geo:1", "a", "b"], "GEODIST"),
            ("pfcount", &["hll:1"], "PFCOUNT"),
            ("json.get", &["doc:1", "$"], "JSON.GET"),
            ("object", &["encoding", "k1"], "OBJECT"),
            ("OBJECT", &["REFCOUNT", "k1"], "OBJECT"),
            ("OBJECT", &["IDLETIME", "k1"], "OBJECT"),
            ("OBJECT", &["freq", "k1"], "OBJECT"),
            ("memory", &["usage", "k1"], "MEMORY"),
        ];

        for (cmd, args, expected) in read_only_cases {
            let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            let normalized = validate_redis_command(cmd, &arg_vec, false)
                .unwrap_or_else(|e| panic!("expected read-only pass for {cmd} {args:?}: {e:?}"));
            assert_eq!(normalized, *expected);
        }

        let blocked_in_read_only: &[(&str, &[&str], &str)] = &[
            ("set", &["k1", "val1"], "SET"),
            ("del", &["k1"], "DEL"),
            ("incr", &["counter"], "INCR"),
            ("expire", &["k1", "60"], "EXPIRE"),
            ("hset", &["h1", "f", "v"], "HSET"),
            ("lpush", &["l1", "v"], "LPUSH"),
            ("sadd", &["s1", "v"], "SADD"),
            ("zadd", &["z1", "1", "a"], "ZADD"),
            ("flushdb", &[], "FLUSHDB"),
            ("flushall", &[], "FLUSHALL"),
            ("eval", &["return 1", "0"], "EVAL"),
            ("script", &["FLUSH"], "SCRIPT"),
            ("config", &["SET", "save", ""], "CONFIG"),
            ("shutdown", &[], "SHUTDOWN"),
            ("json.set", &["doc:1", "$", "{}"], "JSON.SET"),
            ("object", &[], "OBJECT"),
            ("object", &["HELP"], "OBJECT"),
            ("memory", &[], "MEMORY"),
            ("memory", &["PURGE"], "MEMORY"),
            ("memory", &["MALLOC-STATS"], "MEMORY"),
        ];

        for (cmd, args, expected) in blocked_in_read_only {
            let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            let err = validate_redis_command(cmd, &arg_vec, false).expect_err(&format!(
                "expected read-only rejection for {cmd} {args:?}"
            ));
            assert_bilingual_code(&err, "runner.write_not_allowed");

            // Allowed when is_write == true.
            let normalized = validate_redis_command(cmd, &arg_vec, true)
                .unwrap_or_else(|e| panic!("expected write-mode pass for {cmd} {args:?}: {e:?}"));
            assert_eq!(normalized, *expected);
        }
    }

    #[test]
    fn data_bank_driver_features_are_linked() {
        let _sqlite = sqlx::sqlite::SqliteConnectOptions::new();
        let _mysql = sqlx::mysql::MySqlConnectOptions::new();
        let _postgres = sqlx::postgres::PgConnectOptions::new();
        let _redis = redis::Client::open("redis://127.0.0.1:6379/").expect("parse redis url");
    }
}
