//! Lexical read-only safety gates for SQL and Redis Data Bank operations.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{self, BilingualError};

/// Target SQL dialect for lexical analysis and read-only safety validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialect {
    /// MySQL / MariaDB SQL dialect.
    Mysql,
    /// PostgreSQL SQL dialect.
    Postgres,
    /// SQLite SQL dialect.
    Sqlite,
}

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

/// Analyzes a single SQL statement conservatively across all supported SQL dialects.
///
/// Uses fail-closed cross-dialect aggregation over PostgreSQL, MySQL (default backslash,
/// `NO_BACKSLASH_ESCAPES`, and `ANSI_QUOTES` modes), and SQLite:
/// - If any profile detects multi-statement SQL -> returns `runner.sql_multi_statement_forbidden`.
/// - If any profile hits a hard lexical error (`/*!` / `/*M!` executable conditional comments or
///   unclosed block comment) -> returns `runner.sql_compile_failed` even if another dialect saw `Write`.
/// - If any profile classifies the statement as `Write` -> returns `Ok(SqlStatementKind::Write)`.
/// - If any profile hits an unclosed literal or empty statement -> returns `runner.sql_compile_failed`.
/// - Only returns `Ok(SqlStatementKind::ReadOnly)` when every profile parses it as read-only.
pub fn analyze_sql_statement(sql: &str) -> Result<SqlAnalysis, BilingualError> {
    let profiles = [
        POSTGRES_PROFILE,
        MYSQL_BACKSLASH_PROFILE,
        MYSQL_NO_BACKSLASH_PROFILE,
        MYSQL_ANSI_QUOTES_PROFILE,
        SQLITE_PROFILE,
    ];
    let outcomes: Vec<ProfileOutcome> = profiles
        .into_iter()
        .map(|profile| analyze_with_profile(sql, profile))
        .collect();
    combine_profile_outcomes(&outcomes, false)
}

/// Analyzes a single SQL statement using dialect-accurate lexical rules.
///
/// For `SqlDialect::Mysql`, validates under all three server `sql_mode` quoting combinations
/// (default backslash, `NO_BACKSLASH_ESCAPES`, and `ANSI_QUOTES`) and takes the fail-closed
/// outcome so mode differentials cannot smuggle writes or stacked statements.
pub fn analyze_sql_statement_for_dialect(
    sql: &str,
    dialect: SqlDialect,
) -> Result<SqlAnalysis, BilingualError> {
    match dialect {
        SqlDialect::Postgres => analyze_with_profile(sql, POSTGRES_PROFILE).into_result(),
        SqlDialect::Sqlite => analyze_with_profile(sql, SQLITE_PROFILE).into_result(),
        SqlDialect::Mysql => {
            let outcomes = [
                analyze_with_profile(sql, MYSQL_BACKSLASH_PROFILE),
                analyze_with_profile(sql, MYSQL_NO_BACKSLASH_PROFILE),
                analyze_with_profile(sql, MYSQL_ANSI_QUOTES_PROFILE),
            ];
            combine_profile_outcomes(&outcomes, true)
        }
    }
}

/// Validates SQL conservatively across all dialects and enforces read-only access when `is_write == false`.
pub fn validate_sql_access(sql: &str, is_write: bool) -> Result<SqlAnalysis, BilingualError> {
    let analysis = analyze_sql_statement(sql)?;
    enforce_sql_write_gate(analysis, is_write)
}

/// Validates SQL for a specific dialect and enforces read-only access when `is_write == false`.
pub fn validate_sql_access_for_dialect(
    sql: &str,
    dialect: SqlDialect,
    is_write: bool,
) -> Result<SqlAnalysis, BilingualError> {
    let analysis = analyze_sql_statement_for_dialect(sql, dialect)?;
    enforce_sql_write_gate(analysis, is_write)
}

fn enforce_sql_write_gate(
    analysis: SqlAnalysis,
    is_write: bool,
) -> Result<SqlAnalysis, BilingualError> {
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

#[derive(Debug, Clone, Copy)]
struct LexerProfile {
    dash_comment_requires_space: bool,
    hash_comment: bool,
    nested_block_comments: bool,
    single_quote_backslash_escape: bool,
    double_quote_backslash_escape: bool,
    pg_escape_string: bool,
    pg_dollar_quotes: bool,
    backtick_quotes: bool,
    bracket_quotes: bool,
}

const POSTGRES_PROFILE: LexerProfile = LexerProfile {
    dash_comment_requires_space: false,
    hash_comment: false,
    nested_block_comments: true,
    single_quote_backslash_escape: false,
    double_quote_backslash_escape: false,
    pg_escape_string: true,
    pg_dollar_quotes: true,
    backtick_quotes: false,
    bracket_quotes: false,
};

const MYSQL_BACKSLASH_PROFILE: LexerProfile = LexerProfile {
    dash_comment_requires_space: true,
    hash_comment: true,
    nested_block_comments: false,
    single_quote_backslash_escape: true,
    double_quote_backslash_escape: true,
    pg_escape_string: false,
    pg_dollar_quotes: false,
    backtick_quotes: true,
    bracket_quotes: false,
};

const MYSQL_NO_BACKSLASH_PROFILE: LexerProfile = LexerProfile {
    dash_comment_requires_space: true,
    hash_comment: true,
    nested_block_comments: false,
    single_quote_backslash_escape: false,
    double_quote_backslash_escape: false,
    pg_escape_string: false,
    pg_dollar_quotes: false,
    backtick_quotes: true,
    bracket_quotes: false,
};

const MYSQL_ANSI_QUOTES_PROFILE: LexerProfile = LexerProfile {
    dash_comment_requires_space: true,
    hash_comment: true,
    nested_block_comments: false,
    single_quote_backslash_escape: true,
    double_quote_backslash_escape: false,
    pg_escape_string: false,
    pg_dollar_quotes: false,
    backtick_quotes: true,
    bracket_quotes: false,
};

const SQLITE_PROFILE: LexerProfile = LexerProfile {
    dash_comment_requires_space: false,
    hash_comment: false,
    nested_block_comments: false,
    single_quote_backslash_escape: false,
    double_quote_backslash_escape: false,
    pg_escape_string: false,
    pg_dollar_quotes: false,
    backtick_quotes: true,
    bracket_quotes: true,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    QuotedIdent,
    StringLiteral,
    Semicolon,
    LParen,
    RParen,
    Dot,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpannedToken {
    token: SqlToken,
    start: usize,
    end: usize,
}

enum ProfileOutcome {
    Analyzed(SqlAnalysis),
    MultiStatement(BilingualError),
    HardCompileError(BilingualError),
    Empty(BilingualError),
    UnclosedLiteral {
        err: BilingualError,
        partial_write: Option<SqlAnalysis>,
    },
}

impl ProfileOutcome {
    fn into_result(self) -> Result<SqlAnalysis, BilingualError> {
        match self {
            Self::Analyzed(analysis) => Ok(analysis),
            Self::MultiStatement(err) | Self::HardCompileError(err) | Self::Empty(err) => Err(err),
            Self::UnclosedLiteral { err, .. } => Err(err),
        }
    }
}

fn combine_profile_outcomes(
    outcomes: &[ProfileOutcome],
    allow_partial_unclosed_fallback: bool,
) -> Result<SqlAnalysis, BilingualError> {
    // Priority 1: Multi-statement smuggling under any profile always fails closed.
    for outcome in outcomes {
        if let ProfileOutcome::MultiStatement(err) = outcome {
            return Err(err.clone());
        }
    }

    // Priority 2: Hard compile errors (`/*!` / `/*M!` executable conditional comments,
    // unclosed block comments) always fail closed — even when another dialect saw `Write`.
    for outcome in outcomes {
        if let ProfileOutcome::HardCompileError(err) = outcome {
            return Err(err.clone());
        }
    }

    // Priority 3: Any confirmed or partial-token Write under any profile classifies as Write.
    for outcome in outcomes {
        match outcome {
            ProfileOutcome::Analyzed(analysis) if analysis.kind == SqlStatementKind::Write => {
                return Ok(analysis.clone());
            }
            ProfileOutcome::UnclosedLiteral {
                partial_write: Some(analysis),
                ..
            } => {
                return Ok(analysis.clone());
            }
            _ => {}
        }
    }

    // Priority 4 (strict cross-dialect mode): Any unclosed literal or empty statement fails closed
    // so dialect-specific unterminated constructs (`$$...`, `` `... ``, `[...`) cannot slip past.
    if !allow_partial_unclosed_fallback {
        for outcome in outcomes {
            match outcome {
                ProfileOutcome::UnclosedLiteral { err, .. } | ProfileOutcome::Empty(err) => {
                    return Err(err.clone());
                }
                _ => {}
            }
        }
    }

    // Priority 5: ReadOnly analysis (in MySQL multi-mode, a clean ReadOnly under one mode
    // tolerates a harmless unclosed quote under another escape mode, e.g. `'escaped \' quote'`).
    for outcome in outcomes {
        if let ProfileOutcome::Analyzed(analysis) = outcome {
            return Ok(analysis.clone());
        }
    }

    // Priority 6: All remaining profiles failed with unclosed literal or empty SQL.
    for outcome in outcomes {
        match outcome {
            ProfileOutcome::UnclosedLiteral { err, .. } | ProfileOutcome::Empty(err) => {
                return Err(err.clone());
            }
            _ => {}
        }
    }

    Err(error::sql_compile_failed(
        "SQL 语句为空或仅包含注释",
        "SQL statement is empty or contains only comments",
    ))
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

const FORBIDDEN_READ_ONLY_FUNCTIONS: &[&str] = &[
    "PG_TERMINATE_BACKEND",
    "PG_CANCEL_BACKEND",
    "PG_RELOAD_CONF",
    "PG_ROTATE_LOGFILE",
    "PG_SLEEP",
    "PG_SLEEP_FOR",
    "PG_SLEEP_UNTIL",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_LS_DIR",
    "PG_STAT_FILE",
    "PG_WRITE_FILE",
    "LO_IMPORT",
    "LO_EXPORT",
    "LO_FROM_BYTEA",
    "LO_PUT",
    "LO_UNLINK",
    "LO_CREATE",
    "SET_CONFIG",
    "CURRENT_SETTING",
    "DBLINK",
    "DBLINK_EXEC",
    "DBLINK_CONNECT",
    "DBLINK_OPEN",
    "QUERY_TO_XML",
    "QUERY_TO_XMLSCHEMA",
    "LOAD_FILE",
    "SLEEP",
    "BENCHMARK",
    "SYS_EXEC",
    "SYS_EVAL",
    "READFILE",
    "WRITEFILE",
    "LOAD_EXTENSION",
    "FTS3_TOKENIZER",
];

const RESTRICTED_SYSTEM_IDENTIFIERS: &[&str] = &[
    "INFORMATION_SCHEMA",
    "PG_CATALOG",
    "PG_STAT_ACTIVITY",
    "PG_SETTINGS",
    "PG_ROLES",
    "PG_SHADOW",
    "PG_AUTHID",
    "PG_USER",
    "PERFORMANCE_SCHEMA",
    "SQLITE_MASTER",
    "SQLITE_TEMP_MASTER",
    "SQLITE_SCHEMA",
    "SQLITE_TEMP_SCHEMA",
];

const RESTRICTED_SYSTEM_SCHEMAS_QUALIFIED: &[&str] = &["MYSQL", "SYS"];

const READ_ONLY_REDIS_COMMANDS: &[&str] = &[
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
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
        "OBJECT" => args.first().is_some_and(|arg| {
            arg.is_ascii()
                && !arg.chars().any(|c| c.is_whitespace() || c.is_ascii_control())
                && matches!(
                    arg.to_ascii_uppercase().as_str(),
                    "ENCODING" | "REFCOUNT" | "IDLETIME" | "FREQ"
                )
        }),
        "MEMORY" => args.first().is_some_and(|arg| {
            arg.is_ascii()
                && !arg.chars().any(|c| c.is_whitespace() || c.is_ascii_control())
                && arg.eq_ignore_ascii_case("USAGE")
        }),
        _ => false,
    }
}

enum LexError {
    Hard {
        err: BilingualError,
        partial_tokens: Vec<SpannedToken>,
    },
    Unclosed {
        err: BilingualError,
        partial_tokens: Vec<SpannedToken>,
    },
}

fn analyze_with_profile(sql: &str, profile: LexerProfile) -> ProfileOutcome {
    match tokenize_sql(sql, profile) {
        Ok(tokens) => match extract_single_statement(&tokens) {
            Ok(stmt_tokens) => ProfileOutcome::Analyzed(classify_statement(sql, stmt_tokens)),
            Err(err) if err.code == "runner.sql_multi_statement_forbidden" => {
                ProfileOutcome::MultiStatement(err)
            }
            Err(err) => ProfileOutcome::Empty(err),
        },
        Err(LexError::Hard {
            err,
            partial_tokens,
        }) => {
            if let Err(multi_err) = extract_single_statement(&partial_tokens) {
                if multi_err.code == "runner.sql_multi_statement_forbidden" {
                    return ProfileOutcome::MultiStatement(multi_err);
                }
            }
            ProfileOutcome::HardCompileError(err)
        }
        Err(LexError::Unclosed {
            err,
            partial_tokens,
        }) => {
            // Check whether partial tokens collected prior to the unclosed quote already reveal
            // a multi-statement `;` or a write construct (e.g. `SELECT '\'; DROP TABLE t --'`).
            match extract_single_statement(&partial_tokens) {
                Err(multi_err) if multi_err.code == "runner.sql_multi_statement_forbidden" => {
                    ProfileOutcome::MultiStatement(multi_err)
                }
                Ok(stmt_tokens) => {
                    let analysis = classify_statement(sql, stmt_tokens);
                    let partial_write =
                        (analysis.kind == SqlStatementKind::Write).then_some(analysis);
                    ProfileOutcome::UnclosedLiteral { err, partial_write }
                }
                Err(_) => ProfileOutcome::UnclosedLiteral {
                    err,
                    partial_write: None,
                },
            }
        }
    }
}

fn tokenize_sql(sql: &str, profile: LexerProfile) -> Result<Vec<SpannedToken>, LexError> {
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

        // Single-line `--` comment (MySQL requires following whitespace, control char, or EOF).
        if byte == b'-' && idx + 1 < len && bytes[idx + 1] == b'-' {
            let starts_comment = if profile.dash_comment_requires_space {
                idx + 2 == len
                    || bytes[idx + 2].is_ascii_whitespace()
                    || bytes[idx + 2].is_ascii_control()
            } else {
                true
            };
            if starts_comment {
                idx += 2;
                while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                    idx += 1;
                }
                continue;
            }
        }

        // MySQL single-line `#` comment.
        if profile.hash_comment && byte == b'#' {
            idx += 1;
            while idx < len && !matches!(bytes[idx], b'\n' | b'\r') {
                idx += 1;
            }
            continue;
        }

        // Block comment `/* ... */` (rejects MySQL `/*!` and MariaDB `/*M!` / `/*m!`).
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            let is_mysql_exec = idx + 2 < len && bytes[idx + 2] == b'!';
            let is_mariadb_exec = idx + 3 < len
                && matches!(bytes[idx + 2], b'M' | b'm')
                && bytes[idx + 3] == b'!';
            if is_mysql_exec || is_mariadb_exec {
                return Err(LexError::Hard {
                    err: error::sql_compile_failed(
                        "出于安全限制，不支持 MySQL/MariaDB 可执行条件注释 `/*! ... */` 或 `/*M! ... */`",
                        "MySQL/MariaDB executable conditional comments `/*! ... */` or `/*M! ... */` are forbidden for safety",
                    ),
                    partial_tokens: tokens,
                });
            }
            idx += 2;
            let mut depth = 1usize;
            while idx < len && depth > 0 {
                if profile.nested_block_comments
                    && bytes[idx] == b'/'
                    && idx + 1 < len
                    && bytes[idx + 1] == b'*'
                {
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
                return Err(LexError::Hard {
                    err: error::sql_compile_failed(
                        "存在未闭合的 SQL 块注释 `/* ... */`",
                        "unclosed SQL block comment `/* ... */`",
                    ),
                    partial_tokens: tokens,
                });
            }
            continue;
        }

        // PostgreSQL escape string literal `E'...'` / `e'...'`.
        if profile.pg_escape_string
            && matches!(byte, b'E' | b'e')
            && idx + 1 < len
            && bytes[idx + 1] == b'\''
            && !is_preceded_by_ident(sql, idx, SqlDialect::Postgres)
        {
            let start = idx;
            idx += 2;
            if !scan_quoted_literal(sql, &mut idx, b'\'', true) {
                return Err(LexError::Unclosed {
                    err: error::sql_compile_failed(
                        "存在未闭合的 PostgreSQL 转义字符串字面量 `E'...'`",
                        "unclosed PostgreSQL escape string literal `E'...'`",
                    ),
                    partial_tokens: tokens,
                });
            }
            tokens.push(SpannedToken {
                token: SqlToken::StringLiteral,
                start,
                end: idx,
            });
            continue;
        }

        // Single-quoted string literal `'...'`.
        if byte == b'\'' {
            let start = idx;
            idx += 1;
            if !scan_quoted_literal(sql, &mut idx, b'\'', profile.single_quote_backslash_escape) {
                return Err(LexError::Unclosed {
                    err: error::sql_compile_failed(
                        "存在未闭合的单引号字符串字面量",
                        "unclosed single-quoted string literal",
                    ),
                    partial_tokens: tokens,
                });
            }
            tokens.push(SpannedToken {
                token: SqlToken::StringLiteral,
                start,
                end: idx,
            });
            continue;
        }

        // Double-quoted identifier / string `"..."`.
        if byte == b'"' {
            let start = idx;
            idx += 1;
            if !scan_quoted_literal(sql, &mut idx, b'"', profile.double_quote_backslash_escape) {
                return Err(LexError::Unclosed {
                    err: error::sql_compile_failed(
                        "存在未闭合的双引号标识符或字符串",
                        "unclosed double-quoted identifier or string",
                    ),
                    partial_tokens: tokens,
                });
            }
            tokens.push(SpannedToken {
                token: SqlToken::QuotedIdent,
                start,
                end: idx,
            });
            continue;
        }

        // Backtick-quoted identifier `` `...` `` (MySQL / SQLite).
        if profile.backtick_quotes && byte == b'`' {
            let start = idx;
            idx += 1;
            if !scan_quoted_literal(sql, &mut idx, b'`', false) {
                return Err(LexError::Unclosed {
                    err: error::sql_compile_failed(
                        "存在未闭合的反引号标识符",
                        "unclosed backtick-quoted identifier",
                    ),
                    partial_tokens: tokens,
                });
            }
            tokens.push(SpannedToken {
                token: SqlToken::QuotedIdent,
                start,
                end: idx,
            });
            continue;
        }

        // Bracket-quoted identifier `[...]` (SQLite).
        if profile.bracket_quotes && byte == b'[' {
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
                return Err(LexError::Unclosed {
                    err: error::sql_compile_failed(
                        "存在未闭合的方括号标识符 `[...]`",
                        "unclosed bracket-quoted identifier `[...]`",
                    ),
                    partial_tokens: tokens,
                });
            }
            tokens.push(SpannedToken {
                token: SqlToken::QuotedIdent,
                start,
                end: idx,
            });
            continue;
        }

        // PostgreSQL dollar-quoted string `$tag$...$tag$` (never confused with `$1` / `${...}`
        // or `$` embedded inside identifiers / immediately after numeric tokens).
        if profile.pg_dollar_quotes && byte == b'$' {
            if !is_preceded_by_ident(sql, idx, SqlDialect::Postgres) {
                if let Some(delimiter) = parse_dollar_quote_delimiter(&sql[idx..]) {
                    let start = idx;
                    let content_start = idx + delimiter.len();
                    let Some(rel_end) = sql[content_start..].find(delimiter) else {
                        return Err(LexError::Unclosed {
                            err: error::sql_compile_failed(
                                format!("存在未闭合的 PostgreSQL 美元引号字面量 `{delimiter}`"),
                                format!("unclosed PostgreSQL dollar-quoted literal `{delimiter}`"),
                            ),
                            partial_tokens: tokens,
                        });
                    };
                    idx = content_start + rel_end + delimiter.len();
                    tokens.push(SpannedToken {
                        token: SqlToken::StringLiteral,
                        start,
                        end: idx,
                    });
                    continue;
                }
            }
            let start = idx;
            idx += 1;
            tokens.push(SpannedToken {
                token: SqlToken::Other,
                start,
                end: idx,
            });
            continue;
        }

        // Numeric literal: `123`, `1.`, `1.5`, `1.e-3`, `.5`, `.5E+2` — never emits `SqlToken::Dot`.
        if byte.is_ascii_digit()
            || (byte == b'.' && idx + 1 < len && bytes[idx + 1].is_ascii_digit())
        {
            let start = idx;
            scan_numeric_literal(bytes, &mut idx);
            tokens.push(SpannedToken {
                token: SqlToken::Other,
                start,
                end: idx,
            });
            continue;
        }

        // Single-character punctuation tokens.
        match byte {
            b';' => {
                let start = idx;
                idx += 1;
                tokens.push(SpannedToken {
                    token: SqlToken::Semicolon,
                    start,
                    end: idx,
                });
                continue;
            }
            b'(' => {
                let start = idx;
                idx += 1;
                tokens.push(SpannedToken {
                    token: SqlToken::LParen,
                    start,
                    end: idx,
                });
                continue;
            }
            b')' => {
                let start = idx;
                idx += 1;
                tokens.push(SpannedToken {
                    token: SqlToken::RParen,
                    start,
                    end: idx,
                });
                continue;
            }
            b'.' => {
                let start = idx;
                idx += 1;
                tokens.push(SpannedToken {
                    token: SqlToken::Dot,
                    start,
                    end: idx,
                });
                continue;
            }
            _ => {}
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
                if next_ch.is_alphanumeric() || next_ch == '_' || next_ch == '$' {
                    idx += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(SpannedToken {
                token: SqlToken::Word(sql[start..idx].to_ascii_uppercase()),
                start,
                end: idx,
            });
            continue;
        }

        let start = idx;
        idx += ch.len_utf8();
        tokens.push(SpannedToken {
            token: SqlToken::Other,
            start,
            end: idx,
        });
    }

    Ok(tokens)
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

fn scan_numeric_literal(bytes: &[u8], idx: &mut usize) {
    let len = bytes.len();
    while *idx < len && bytes[*idx].is_ascii_digit() {
        *idx += 1;
    }
    if *idx < len && bytes[*idx] == b'.' {
        *idx += 1;
        while *idx < len && bytes[*idx].is_ascii_digit() {
            *idx += 1;
        }
    }
    if *idx < len && matches!(bytes[*idx], b'e' | b'E') {
        let mut exp_idx = *idx + 1;
        if exp_idx < len && matches!(bytes[exp_idx], b'+' | b'-') {
            exp_idx += 1;
        }
        let digit_start = exp_idx;
        while exp_idx < len && bytes[exp_idx].is_ascii_digit() {
            exp_idx += 1;
        }
        if exp_idx > digit_start {
            *idx = exp_idx;
        }
    }
}

/// Returns `true` when `sql[..byte_idx]` ends with an identifier or numeric character
/// (`alphanumeric`, `_`, or `$`), preventing embedded `$` or `E'` sequences such as
/// `a$b$`, `a$$`, `1$b$`, `col$e'...'`, or `测$b$` from starting a PostgreSQL dollar-quoted
/// literal, escape string literal, or static `$N` placeholder.
pub(crate) fn is_preceded_by_ident(sql: &str, byte_idx: usize, _dialect: SqlDialect) -> bool {
    sql[..byte_idx]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

pub(crate) fn parse_dollar_quote_delimiter(slice: &str) -> Option<&str> {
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

fn extract_single_statement(tokens: &[SpannedToken]) -> Result<&[SpannedToken], BilingualError> {
    let stmt_tokens = if let Some(semi_idx) = tokens
        .iter()
        .position(|tok| matches!(tok.token, SqlToken::Semicolon))
    {
        if tokens[semi_idx + 1..]
            .iter()
            .any(|tok| !matches!(tok.token, SqlToken::Semicolon))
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

fn is_adjacent_qualified_member(stmt_tokens: &[SpannedToken], idx: usize) -> bool {
    if idx < 2 {
        return false;
    }
    let owner = &stmt_tokens[idx - 2];
    let dot = &stmt_tokens[idx - 1];
    let member = &stmt_tokens[idx];

    matches!(owner.token, SqlToken::Word(_) | SqlToken::QuotedIdent)
        && dot.token == SqlToken::Dot
        && owner.end == dot.start
        && dot.end == member.start
}

fn extract_normalized_ident(sql: &str, spanned: &SpannedToken) -> Option<String> {
    match &spanned.token {
        SqlToken::Word(word) => Some(word.clone()),
        SqlToken::QuotedIdent => {
            let raw = sql.get(spanned.start..spanned.end)?;
            let inner = if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                || (raw.starts_with('`') && raw.ends_with('`') && raw.len() >= 2)
                || (raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2)
            {
                &raw[1..raw.len() - 1]
            } else {
                raw
            };
            Some(inner.trim().to_ascii_uppercase())
        }
        _ => None,
    }
}

fn classify_statement(sql: &str, stmt_tokens: &[SpannedToken]) -> SqlAnalysis {
    let leading_keyword = match stmt_tokens.first().map(|t| &t.token) {
        Some(SqlToken::Word(word)) => word.clone(),
        _ => String::new(),
    };

    if !READ_ONLY_LEADING_KEYWORDS.contains(&leading_keyword.as_str()) {
        return SqlAnalysis {
            leading_keyword,
            kind: SqlStatementKind::Write,
        };
    }

    // Scan for side-effect functions and system catalogs across ALL read-only leading keywords
    // (including `SHOW`, e.g. `SHOW TABLES FROM information_schema`).
    for (idx, spanned) in stmt_tokens.iter().enumerate() {
        if let Some(ident) = extract_normalized_ident(sql, spanned) {
            if matches!(
                stmt_tokens.get(idx + 1).map(|t| &t.token),
                Some(SqlToken::LParen)
            ) && FORBIDDEN_READ_ONLY_FUNCTIONS.contains(&ident.as_str())
            {
                return SqlAnalysis {
                    leading_keyword,
                    kind: SqlStatementKind::Write,
                };
            }

            if RESTRICTED_SYSTEM_IDENTIFIERS.contains(&ident.as_str())
                || ident.starts_with("PRAGMA_")
                || (RESTRICTED_SYSTEM_SCHEMAS_QUALIFIED.contains(&ident.as_str())
                    && matches!(
                        stmt_tokens.get(idx + 1).map(|t| &t.token),
                        Some(SqlToken::Dot)
                    ))
            {
                return SqlAnalysis {
                    leading_keyword,
                    kind: SqlStatementKind::Write,
                };
            }
        }
    }

    // `SHOW` statements (e.g. `SHOW CREATE TABLE`, `SHOW GRANTS`, `SHOW VARIABLES`) never mutate state
    // once system catalogs / functions and `;` smuggling have been ruled out.
    if leading_keyword == "SHOW" {
        return SqlAnalysis {
            leading_keyword,
            kind: SqlStatementKind::ReadOnly,
        };
    }

    // Scan the entire token stream at any parenthesis depth for mutating or locking constructs.
    for (idx, spanned) in stmt_tokens.iter().enumerate() {
        let SqlToken::Word(word) = &spanned.token else {
            continue;
        };

        // Qualified column/member access (e.g. `t.update`, `"users".set`) with immediate dot
        // adjacency is never a write clause.
        if is_adjacent_qualified_member(stmt_tokens, idx) {
            continue;
        }

        if SQL_WRITE_KEYWORDS.contains(&word.as_str()) {
            return SqlAnalysis {
                leading_keyword,
                kind: SqlStatementKind::Write,
            };
        }

        // Distinguish SQL string function `REPLACE(a, b, c)` from DML `REPLACE INTO ...`.
        if word == "REPLACE"
            && !matches!(
                stmt_tokens.get(idx + 1).map(|t| &t.token),
                Some(SqlToken::LParen)
            )
        {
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

fn is_locking_for_clause(tokens: &[SpannedToken], for_idx: usize) -> bool {
    match tokens.get(for_idx + 1).map(|t| &t.token) {
        Some(SqlToken::Word(next)) if matches!(next.as_str(), "UPDATE" | "SHARE") => true,
        Some(SqlToken::Word(next)) if next == "KEY" => {
            matches!(
                tokens.get(for_idx + 2).map(|t| &t.token),
                Some(SqlToken::Word(w)) if w == "SHARE"
            )
        }
        Some(SqlToken::Word(next)) if next == "NO" => {
            matches!(
                tokens.get(for_idx + 2).map(|t| &t.token),
                Some(SqlToken::Word(w)) if w == "KEY"
            )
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
        let portable_cases = [
            ("SELECT 1", "SELECT"),
            ("SELECT 1.5, 1., .5, 1.e-3 FROM users", "SELECT"),
            ("  select id, name from users where id = $1 ;  ", "SELECT"),
            ("SELECT REPLACE(phone, '-', '') FROM users", "SELECT"),
            ("SELECT t.update, t.set, \"DELETE\", \"users\".set FROM users t", "SELECT"),
            ("SELECT SUBSTRING(name FROM 1 FOR 3) FROM users", "SELECT"),
            (
                "/* lead comment */\n-- UPDATE users\nSELECT 'DELETE FROM users; DROP TABLE x' AS s, 'it''s ok' AS q FROM dual;",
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
            (
                "SELECT * FROM users WHERE id = $1 AND code = $2; -- trailing comment",
                "SELECT",
            ),
        ];

        for (sql, expected_lead) in portable_cases {
            let analysis = validate_sql_access(sql, false)
                .unwrap_or_else(|e| panic!("expected read-only pass for `{sql}`, got {e:?}"));
            assert_eq!(analysis.leading_keyword, expected_lead, "sql={sql}");
            assert_eq!(analysis.kind, SqlStatementKind::ReadOnly, "sql={sql}");
        }

        // Dialect-specific valid read-only SQL.
        let pg_sql = "/* outer /* nested DELETE */ still comment */\nSELECT $tag$ INSERT INTO y; $tag$, E'escaped \\' quote', E'slash\\\\' FROM users";
        let pg_res = validate_sql_access_for_dialect(pg_sql, SqlDialect::Postgres, false)
            .expect("valid PostgreSQL read-only query");
        assert_eq!(pg_res.kind, SqlStatementKind::ReadOnly);

        let mysql_sql = "# DROP TABLE users\nSELECT `insert`, 'escaped \\' quote', 'slash\\\\', \"ok\" FROM users";
        let mysql_res = validate_sql_access_for_dialect(mysql_sql, SqlDialect::Mysql, false)
            .expect("valid MySQL read-only query");
        assert_eq!(mysql_res.kind, SqlStatementKind::ReadOnly);

        let sqlite_sql = "SELECT [delete], `update`, 'it''s ok' FROM [users]";
        let sqlite_res = validate_sql_access_for_dialect(sqlite_sql, SqlDialect::Sqlite, false)
            .expect("valid SQLite read-only query");
        assert_eq!(sqlite_res.kind, SqlStatementKind::ReadOnly);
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

        // PostgreSQL DO block with dollar-quoted body containing `;`.
        let pg_do = "DO $$ BEGIN PERFORM 1; END $$";
        let err = validate_sql_access_for_dialect(pg_do, SqlDialect::Postgres, false)
            .expect_err("DO block must be blocked in read-only mode");
        assert_bilingual_code(&err, "runner.write_not_allowed");
        let allowed = validate_sql_access_for_dialect(pg_do, SqlDialect::Postgres, true)
            .expect("DO block allowed when is_write == true");
        assert_eq!(allowed.kind, SqlStatementKind::Write);
    }

    #[test]
    fn sql_blocks_float_dot_and_spaced_dot_bypass_vectors() {
        let bypass_vectors = [
            "SELECT 1. INTO OUTFILE '/tmp/pwn'",
            "SELECT 1. INTO backup_users FROM users",
            "SELECT * FROM users WHERE id = 1. FOR SHARE",
            "SELECT * FROM users WHERE id = 1. FOR KEY SHARE",
            "SELECT * FROM users WHERE id = 1. LOCK IN SHARE MODE",
            "SELECT a . INTO backup_users FROM users",
            "SELECT 1e2. INTO OUTFILE '/tmp/pwn'",
        ];

        for sql in bypass_vectors {
            let err = validate_sql_access(sql, false)
                .expect_err(&format!("cross-dialect must block bypass `{sql}`"));
            assert_bilingual_code(&err, "runner.write_not_allowed");

            for dialect in [SqlDialect::Postgres, SqlDialect::Mysql, SqlDialect::Sqlite] {
                let err = validate_sql_access_for_dialect(sql, dialect, false).expect_err(
                    &format!("dialect {dialect:?} must block bypass `{sql}`"),
                );
                assert_bilingual_code(&err, "runner.write_not_allowed");
            }
        }
    }

    #[test]
    fn sql_blocks_all_six_cross_dialect_lexer_differential_bypasses() {
        let write_bypasses: &[(&str, SqlDialect)] = &[
            // 1. PG `#` XOR / JSONB operator vs MySQL `#` comment
            (
                "WITH a AS (SELECT 1 # 2), b AS (DELETE FROM users RETURNING id) SELECT * FROM b",
                SqlDialect::Postgres,
            ),
            // 2a. PG/SQLite standard `'...'` does not escape `\'`
            (
                "WITH c AS (SELECT '\\'), d AS (DELETE FROM users RETURNING id) SELECT * FROM d --'",
                SqlDialect::Postgres,
            ),
            (
                "WITH c AS (SELECT '\\'), d AS (DELETE FROM users RETURNING id) SELECT * FROM d --'",
                SqlDialect::Sqlite,
            ),
            // 3a. MySQL/SQLite non-nested `/* /* */`
            (
                "SELECT 1 /* /* */ INTO OUTFILE '/tmp/pwn' -- */",
                SqlDialect::Mysql,
            ),
            (
                "SELECT 1 /* /* */ INTO OUTFILE '/tmp/pwn' -- */",
                SqlDialect::Sqlite,
            ),
            // 3b. MySQL/SQLite non-nested `/* /* */` + FOR UPDATE
            (
                "SELECT * FROM users /* /* */ FOR UPDATE -- */",
                SqlDialect::Mysql,
            ),
            (
                "SELECT * FROM users /* /* */ FOR UPDATE -- */",
                SqlDialect::Sqlite,
            ),
            // 4. MySQL `\"` inside double-quoted string
            (
                "SELECT \"\\\" \" INTO OUTFILE '/tmp/pwn' -- \"",
                SqlDialect::Mysql,
            ),
            // 5. MySQL `$a$` unquoted identifier vs PG dollar-quote
            (
                "SELECT 1 AS $a$ FROM users INTO OUTFILE '/tmp/pwn' -- $a$",
                SqlDialect::Mysql,
            ),
            // 6. MySQL `--` without trailing whitespace is not a comment
            ("SELECT 1--1 INTO OUTFILE '/tmp/pwn'", SqlDialect::Mysql),
            // 7. MySQL ANSI_QUOTES (`single=true, double=false`) `\"` closes `"..."`
            (
                "SELECT 'a\\'x' AS \"\\\" INTO OUTFILE '/tmp/pwn' -- ' \"",
                SqlDialect::Mysql,
            ),
            // 8. Bare CR `\r` terminates `--` line comment in PostgreSQL
            ("SELECT 1 -- c\rINTO backup FROM users", SqlDialect::Postgres),
        ];

        for (sql, target_dialect) in write_bypasses {
            let err = validate_sql_access(sql, false).expect_err(&format!(
                "cross-dialect gate must block `{sql}`"
            ));
            assert_bilingual_code(&err, "runner.write_not_allowed");

            let dialect_err = validate_sql_access_for_dialect(sql, *target_dialect, false)
                .expect_err(&format!(
                    "dialect {target_dialect:?} gate must block `{sql}`"
                ));
            assert_bilingual_code(&dialect_err, "runner.write_not_allowed");
        }

        // 2b. Multi-statement smuggling via `\'` in PG / SQLite / MySQL NO_BACKSLASH_ESCAPES
        let multi_bypass = "SELECT '\\'; DROP TABLE users --'";
        let err = validate_sql_access(multi_bypass, false)
            .expect_err("cross-dialect must block multi-statement bypass");
        assert_bilingual_code(&err, "runner.sql_multi_statement_forbidden");
        for dialect in [SqlDialect::Postgres, SqlDialect::Mysql, SqlDialect::Sqlite] {
            let d_err = validate_sql_access_for_dialect(multi_bypass, dialect, false)
                .expect_err(&format!("dialect {dialect:?} must block multi-statement bypass"));
            assert_bilingual_code(&d_err, "runner.sql_multi_statement_forbidden");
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
    fn sql_rejects_empty_unclosed_and_executable_conditional_comments() {
        let invalid_cases = [
            "",
            "   \n\t  ",
            "-- only a comment",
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
            "SELECT 1 /*M!50000 INTO OUTFILE '/tmp/pwn' */",
            "SELECT 1 /*m! DELETE FROM users */",
        ];

        for sql in invalid_cases {
            let err = analyze_sql_statement(sql)
                .expect_err(&format!("expected compile failure for `{sql}`"));
            assert_bilingual_code(&err, "runner.sql_compile_failed");
        }

        // MySQL comment-only `#` and SQLite unclosed `[`
        let mysql_only = analyze_sql_statement_for_dialect("# mysql comment only", SqlDialect::Mysql)
            .expect_err("mysql comment-only must fail");
        assert_bilingual_code(&mysql_only, "runner.sql_compile_failed");

        let sqlite_bracket =
            analyze_sql_statement_for_dialect("SELECT [unclosed", SqlDialect::Sqlite)
                .expect_err("sqlite unclosed bracket must fail");
        assert_bilingual_code(&sqlite_bracket, "runner.sql_compile_failed");
    }

    #[test]
    fn sql_blocks_conditional_comment_smuggling_even_when_write_enabled() {
        let smuggling_payloads = [
            "UPDATE users SET a = 1--1 /*!50000 ; DROP TABLE users */",
            "UPDATE users SET a = 1--1 /*M!50000 ; DROP TABLE users */",
            "UPDATE users SET a = 1 /* /* */ /*!50000 ; DROP TABLE users */ -- */",
            "UPDATE users SET x = $a$ /*!50000 ; DROP TABLE users */ $a$",
        ];

        for sql in smuggling_payloads {
            for is_write in [false, true] {
                let err = validate_sql_access(sql, is_write).expect_err(&format!(
                    "cross-dialect must reject conditional comment smuggling `{sql}` (is_write={is_write})"
                ));
                assert_bilingual_code(&err, "runner.sql_compile_failed");
            }
        }

        // Valid CRLF line comment still parses cleanly as ReadOnly.
        let crlf_ok = validate_sql_access("SELECT 1 -- comment\r\nFROM users", false)
            .expect("CRLF line comment should be valid read-only SQL");
        assert_eq!(crlf_ok.kind, SqlStatementKind::ReadOnly);
    }

    #[test]
    fn sql_blocks_pg_dollar_and_escape_identifier_parser_differentials() {
        let write_bypass_payloads = [
            "WITH c AS (SELECT 1 AS a$b$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $b$",
            "WITH c AS (SELECT 1 AS a$$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $$",
            "SELECT * FROM users AS a$b$ FOR UPDATE -- $b$",
            "WITH c AS (SELECT 1 AS col$e'\\'), d AS (DELETE FROM users RETURNING id) SELECT * FROM d --'",
            "WITH c AS (SELECT 1 AS 测$b$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $b$",
            "WITH c AS (SELECT 1$b$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $b$",
            "WITH c AS (SELECT 1$$), d AS (DELETE FROM users RETURNING id) SELECT * FROM d -- $$",
        ];

        for sql in write_bypass_payloads {
            let pg_err = validate_sql_access_for_dialect(sql, SqlDialect::Postgres, false)
                .expect_err(&format!("PG must block read-only bypass `{sql}`"));
            assert_bilingual_code(&pg_err, "runner.write_not_allowed");

            let cross_err = validate_sql_access(sql, false)
                .expect_err(&format!("cross-dialect must block read-only bypass `{sql}`"));
            assert_bilingual_code(&cross_err, "runner.write_not_allowed");
        }

        let multi_stmt_payloads = [
            "SELECT 1 AS a$b$; DROP TABLE users -- $b$",
            "SELECT 1 AS a$$; DROP TABLE users -- $$",
            "SELECT 1 AS col$e'\\'; DROP TABLE users --'",
            "SELECT 1 AS 测$b$; DROP TABLE users -- $b$",
            "SELECT 1$b$; DROP TABLE users -- $b$",
        ];

        for sql in multi_stmt_payloads {
            for is_write in [false, true] {
                let pg_err = validate_sql_access_for_dialect(sql, SqlDialect::Postgres, is_write)
                    .expect_err(&format!(
                        "PG must block multi-statement bypass `{sql}` (is_write={is_write})"
                    ));
                assert_bilingual_code(&pg_err, "runner.sql_multi_statement_forbidden");

                let cross_err = validate_sql_access(sql, is_write).expect_err(&format!(
                    "cross-dialect must block multi-statement bypass `{sql}` (is_write={is_write})"
                ));
                assert_bilingual_code(&cross_err, "runner.sql_multi_statement_forbidden");
            }
        }

        // Benign identifiers with embedded `$` remain allowed as read-only SQL.
        for benign in [
            "SELECT 1 AS a$b$, 2 AS a$$, 3 AS 测$b$ FROM v$session",
            "SELECT col$e FROM users",
        ] {
            let pg_ok = validate_sql_access_for_dialect(benign, SqlDialect::Postgres, false)
                .unwrap_or_else(|e| panic!("benign PG ident `{benign}` should pass: {e:?}"));
            assert_eq!(pg_ok.kind, SqlStatementKind::ReadOnly);

            let cross_ok = validate_sql_access(benign, false)
                .unwrap_or_else(|e| panic!("benign cross-dialect ident `{benign}` should pass: {e:?}"));
            assert_eq!(cross_ok.kind, SqlStatementKind::ReadOnly);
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
            ("hset", &["h1", "f", "val"], "HSET"),
            ("lpush", &["l1", "val"], "LPUSH"),
            ("sadd", &["s1", "val"], "SADD"),
            ("zadd", &["z1", "1", "a"], "ZADD"),
            ("flushdb", &[], "FLUSHDB"),
            ("flushall", &[], "FLUSHALL"),
            ("eval", &["return 1", "0"], "EVAL"),
            ("script", &["FLUSH"], "SCRIPT"),
            ("config", &["SET", "save", ""], "CONFIG"),
            ("shutdown", &[], "SHUTDOWN"),
            ("json.set", &["doc:1", "$", "{}"], "JSON.SET"),
            ("substr", &["k1", "0", "4"], "SUBSTR"),
            ("object", &[], "OBJECT"),
            ("object", &["HELP"], "OBJECT"),
            ("object", &["ENCODING\r\n", "k1"], "OBJECT"),
            ("object", &[" REFCOUNT ", "k1"], "OBJECT"),
            ("memory", &[], "MEMORY"),
            ("memory", &["PURGE"], "MEMORY"),
            ("memory", &["MALLOC-STATS"], "MEMORY"),
            ("memory", &[" USAGE ", "k1"], "MEMORY"),
            ("memory", &["USAGE\0", "k1"], "MEMORY"),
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

    #[test]
    fn sql_blocks_side_effect_functions_and_system_catalogs_in_read_only_mode() {
        let dangerous_cases = [
            "SELECT pg_terminate_backend(123)",
            "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_stat_activity",
            "SELECT lo_import('/etc/passwd')",
            "SELECT lo_export(1234, '/tmp/out')",
            "SELECT LOAD_FILE('/etc/passwd')",
            "SELECT pg_sleep(60)",
            "SELECT set_config('log_statement', 'all', false)",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT dblink_exec('conn', 'DROP TABLE t')",
            "SELECT \"pg_terminate_backend\"(1)",
            "SELECT * FROM information_schema.tables",
            "SELECT * FROM pg_catalog.pg_tables",
            "SELECT * FROM sqlite_master",
            "SELECT * FROM mysql.user",
            "SHOW TABLES FROM information_schema",
        ];

        for sql in dangerous_cases {
            let err = validate_sql_access(sql, false)
                .expect_err(&format!("must reject dangerous read-only query `{sql}`"));
            assert_bilingual_code(&err, "runner.write_not_allowed");
        }
    }
}
