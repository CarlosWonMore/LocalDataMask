//! 统一的可分类错误模型（design.md §8）。
//!
//! 关键约束：错误负载只允许携带占位符引用、不可逆指纹、跨度与静态原因串；
//! 任何变体都不得携带原始敏感值（2.5 测试扫描全部错误输出验证）。

use crate::model::Span;

pub type MaskResult<T> = Result<T, MaskError>;

/// 检测/归一化/策略三版本，用于复用资格与升级分级判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorVersions {
    pub normalization: u32,
    pub detector: u32,
    pub policy: u32,
}

impl DetectorVersions {
    pub fn same_family(&self, other: &Self) -> bool {
        self.detector == other.detector
            && self.normalization == other.normalization
            && self.policy == other.policy
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskError {
    /// 回填遇到当前作用域无法解析的占位符
    VaultMiss { token: String },
    /// token 映射冲突（同 token 不同值），拒绝覆盖
    MappingCollision { token: String },
    /// 跨 vault / 跨会话读取被拒
    IsolationViolation { reason: &'static str },
    /// 模型绑定文本出现未注册的高置信度执行凭据
    UnregisteredCredential { fingerprint: String },
    /// 凭据解析被目标/工具/字段/受众策略拒绝
    CredentialPolicyDenied { reason: &'static str },
    /// 工具参数 JSON 不完整或非法
    InvalidToolJson {
        reason: &'static str,
        at: Option<Span>,
    },
    /// 恢复后重新校验不通过
    SchemaValidationFailed {
        path: String,
        expected: &'static str,
    },
    /// 安全修复升级后旧复用结果不得放行
    UnsafeDetectorUpgrade { blocked_blocks: usize },
    /// 工具定义等配置中出现真实凭据（配置安全错误，非可逆占位符问题）
    ConfigSafetyError { reason: &'static str },
    /// 上游/客户端请求体非法，无法安全处理
    MalformedRequest { reason: &'static str },
    /// 工具执行返回错误（已净化，仅机器码，无秘密）
    ExecutionFailed { code: String },
}

impl MaskError {
    /// 稳定的机器可读错误码（审计与测试断言使用）。
    pub fn code(&self) -> &'static str {
        use MaskError::*;
        match self {
            VaultMiss { .. } => "vault_miss",
            MappingCollision { .. } => "mapping_collision",
            IsolationViolation { .. } => "isolation_violation",
            UnregisteredCredential { .. } => "unregistered_credential",
            CredentialPolicyDenied { .. } => "credential_policy_denied",
            InvalidToolJson { .. } => "invalid_tool_json",
            SchemaValidationFailed { .. } => "schema_validation_failed",
            UnsafeDetectorUpgrade { .. } => "unsafe_detector_upgrade",
            ConfigSafetyError { .. } => "config_safety_error",
            MalformedRequest { .. } => "malformed_request",
            ExecutionFailed { .. } => "execution_failed",
        }
    }
}

impl std::fmt::Display for MaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use MaskError::*;
        match self {
            VaultMiss { token } => write!(f, "vault_miss: unresolved placeholder {token}"),
            MappingCollision { token } => {
                write!(
                    f,
                    "mapping_collision: token {token} already bound to another value"
                )
            }
            IsolationViolation { reason } => write!(f, "isolation_violation: {reason}"),
            UnregisteredCredential { fingerprint } => {
                write!(
                    f,
                    "unregistered_credential: blocked secret fingerprint {fingerprint}"
                )
            }
            CredentialPolicyDenied { reason } => write!(f, "credential_policy_denied: {reason}"),
            InvalidToolJson { reason, at } => match at {
                Some(s) => write!(
                    f,
                    "invalid_tool_json: {reason} at bytes {}..{}",
                    s.start, s.end
                ),
                None => write!(f, "invalid_tool_json: {reason}"),
            },
            SchemaValidationFailed { path, expected } => {
                write!(f, "schema_validation_failed: {path} expects {expected}")
            }
            UnsafeDetectorUpgrade { blocked_blocks } => {
                write!(
                    f,
                    "unsafe_detector_upgrade: {blocked_blocks} cached block(s) blocked"
                )
            }
            ConfigSafetyError { reason } => write!(f, "config_safety_error: {reason}"),
            MalformedRequest { reason } => write!(f, "malformed_request: {reason}"),
            ExecutionFailed { code } => write!(f, "execution_failed: {code}"),
        }
    }
}

impl std::error::Error for MaskError {}
