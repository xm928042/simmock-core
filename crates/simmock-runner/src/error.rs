//! Bilingual error constructors for `simmock-runner`.

pub use simmock_template::BilingualError;

/// Creates a `"runner.invalid_url"` error.
#[must_use]
pub fn invalid_url(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.invalid_url",
        format!("无效的目标 URL：{}", detail_zh.as_ref()),
        format!("Invalid target URL: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.connect_failed"` error.
#[must_use]
pub fn connect_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.connect_failed",
        format!("网络连接失败：{}", detail_zh.as_ref()),
        format!("Network connection failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.timeout"` error.
#[must_use]
pub fn timeout(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.timeout",
        format!("请求或操作超时：{}", detail_zh.as_ref()),
        format!("Request or operation timed out: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.protocol_error"` error.
#[must_use]
pub fn protocol_error(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.protocol_error",
        format!("协议处理错误：{}", detail_zh.as_ref()),
        format!("Protocol error: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.proto_compile_failed"` error.
#[must_use]
pub fn proto_compile_failed(
    detail_zh: impl AsRef<str>,
    detail_en: impl AsRef<str>,
) -> BilingualError {
    BilingualError::new(
        "runner.proto_compile_failed",
        format!("Proto 定义编译失败：{}", detail_zh.as_ref()),
        format!("Proto schema compilation failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.grpc_encode_failed"` error.
#[must_use]
pub fn grpc_encode_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.grpc_encode_failed",
        format!("gRPC 消息编码失败：{}", detail_zh.as_ref()),
        format!("gRPC message encoding failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.grpc_decode_failed"` error.
#[must_use]
pub fn grpc_decode_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.grpc_decode_failed",
        format!("gRPC 消息解码失败：{}", detail_zh.as_ref()),
        format!("gRPC message decoding failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.mock_bind_failed"` error.
#[must_use]
pub fn mock_bind_failed(detail_zh: impl AsRef<str>, detail_en: impl AsRef<str>) -> BilingualError {
    BilingualError::new(
        "runner.mock_bind_failed",
        format!("Mock 服务端口绑定失败：{}", detail_zh.as_ref()),
        format!("Mock server bind failed: {}", detail_en.as_ref()),
    )
}

/// Creates a `"runner.body_too_large"` error when a response exceeds `limit_bytes`.
#[must_use]
pub fn body_too_large(limit_bytes: usize, observed_bytes: usize) -> BilingualError {
    BilingualError::new(
        "runner.body_too_large",
        format!("响应体大小（{observed_bytes} 字节）超出上限（{limit_bytes} 字节）"),
        format!("Response body size ({observed_bytes} bytes) exceeds limit ({limit_bytes} bytes)"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bilingual_error_constructors_produce_expected_codes_and_pure_messages() {
        let cases = [
            (invalid_url("缺少主机名", "missing host"), "runner.invalid_url"),
            (
                connect_failed("连接被拒绝", "connection refused"),
                "runner.connect_failed",
            ),
            (
                timeout("已超过 30000 ms", "30000 ms elapsed"),
                "runner.timeout",
            ),
            (
                protocol_error("响应格式错误", "malformed response"),
                "runner.protocol_error",
            ),
            (
                proto_compile_failed("service.proto 存在语法错误", "syntax error in service.proto"),
                "runner.proto_compile_failed",
            ),
            (
                grpc_encode_failed("存在未知字段", "unknown field"),
                "runner.grpc_encode_failed",
            ),
            (
                grpc_decode_failed("不支持压缩帧", "compressed frame unsupported"),
                "runner.grpc_decode_failed",
            ),
            (
                mock_bind_failed("端口已被占用", "address already in use"),
                "runner.mock_bind_failed",
            ),
            (body_too_large(1024, 2048), "runner.body_too_large"),
        ];

        for (err, expected_code) in cases {
            assert_eq!(err.code, expected_code);
            assert!(!err.zh.trim().is_empty(), "empty zh for {expected_code}");
            assert!(!err.en.trim().is_empty(), "empty en for {expected_code}");
            assert!(
                err.en.is_ascii(),
                "expected pure ASCII English message for {expected_code}, got `{}`",
                err.en
            );
            assert!(
                !err.zh.is_ascii(),
                "expected Chinese characters in zh message for {expected_code}, got `{}`",
                err.zh
            );
        }
    }
}
