//! Contract and secret-hygiene validators for SimMock envelopes.

use simmock_template::BilingualError;

use crate::model::{
    LoadReportEnvelope, SimMockProjectEnvelope, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};

/// Validates that a [`SimMockProjectEnvelope`] uses the canonical `"simmock-project"`
/// format marker and contains zero plaintext secrets in environment or bank variables.
///
/// Rejects any variable with `is_secret == true` and `default_value.is_some()` (including
/// `Some("")`) with [`BilingualError`] code `"protocol.secret_plaintext_forbidden"`.
pub fn validate_project_secrets(project: &SimMockProjectEnvelope) -> Result<(), BilingualError> {
    if project.format != PROJECT_FORMAT {
        return Err(BilingualError::new(
            "protocol.invalid_format",
            format!(
                "项目契约 format 非法：期望 `{PROJECT_FORMAT}`，实际为 `{}`",
                project.format
            ),
            format!(
                "Invalid project contract format: expected `{PROJECT_FORMAT}`, got `{}`",
                project.format
            ),
        ));
    }

    for env in &project.environments {
        for var in &env.variables {
            if var.is_secret && var.default_value.is_some() {
                return Err(BilingualError::new(
                    "protocol.secret_plaintext_forbidden",
                    format!(
                        "环境变量 `{}.{}` 标记为密钥，禁止包含明文 default_value",
                        env.slug, var.key
                    ),
                    format!(
                        "Environment variable `{}.{}` is marked as secret and must not carry a plaintext default_value",
                        env.slug, var.key
                    ),
                ));
            }
        }
    }

    for var in &project.bank.variables {
        if var.is_secret && var.value.is_some() {
            return Err(BilingualError::new(
                "protocol.secret_plaintext_forbidden",
                format!(
                    "数据银行变量 `{}` 标记为密钥，禁止包含明文 value",
                    var.key
                ),
                format!(
                    "Bank variable `{}` is marked as secret and must not carry a plaintext value",
                    var.key
                ),
            ));
        }
    }

    Ok(())
}

/// Validates that a [`LoadReportEnvelope`] carries the canonical `"simmock-load-report"`
/// format marker.
pub fn validate_load_report(report: &LoadReportEnvelope) -> Result<(), BilingualError> {
    if report.format != LOAD_REPORT_FORMAT {
        return Err(BilingualError::new(
            "protocol.invalid_format",
            format!(
                "压测报告 format 非法：期望 `{LOAD_REPORT_FORMAT}`，实际为 `{}`",
                report.format
            ),
            format!(
                "Invalid load report format: expected `{LOAD_REPORT_FORMAT}`, got `{}`",
                report.format
            ),
        ));
    }

    Ok(())
}
