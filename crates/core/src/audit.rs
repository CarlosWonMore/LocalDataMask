//! 审计事件模型：只记录类型、块标识、不可逆关联 ID、动作与结果。
//!
//! 字段类型即防线——全部为 `&'static str`、哈希摘要或计数，结构上不可能
//! 携带原始秘密（design.md §8）。

use crate::error::DetectorVersions;

/// 审计动作集合。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// 实体被替换为占位符（count = 替换次数）
    Masked,
    /// 占位符被恢复到允许目标
    Rehydrated,
    VaultMiss,
    MappingCollision,
    IsolationViolation,
    UnregisteredCredential,
    CredentialDenied,
    ToolExecuted,
    ToolRejected,
    ClientCompaction,
    /// content-block 复用命中
    CacheHit,
    /// 记录为 REBUILD：内容身份不匹配，整块重检（仍发送完整请求）
    CacheRebuild,
    /// 首次检测，无历史可复用
    CacheMiss,
    /// 显式重扫使缓存失效
    Rescan,
    UpstreamForwarded,
    UpstreamBlocked,
}

/// 单条审计事件。禁止携带任何原值、Key、vault 内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub action: AuditAction,
    /// 不可逆关联标识（HMAC 摘要前缀），可跨事件关联同一请求/会话
    pub correlation: String,
    /// 会话别名（复合键摘要），不落原始标头
    pub session_alias: Option<String>,
    pub block_kind: Option<&'static str>,
    pub entity_type: Option<&'static str>,
    /// 结构性定位别名（仅含下标，如 "messages[2].content"），不含内容
    pub location: Option<String>,
    pub count: usize,
    pub versions: DetectorVersions,
}

impl AuditEvent {
    pub fn new(
        action: AuditAction,
        correlation: impl Into<String>,
        versions: DetectorVersions,
    ) -> Self {
        Self {
            action,
            correlation: correlation.into(),
            session_alias: None,
            block_kind: None,
            entity_type: None,
            location: None,
            count: 1,
            versions,
        }
    }
    pub fn with_block(mut self, kind: &'static str, location: impl Into<String>) -> Self {
        self.block_kind = Some(kind);
        self.location = Some(location.into());
        self
    }
    pub fn with_entity(mut self, entity: &'static str) -> Self {
        self.entity_type = Some(entity);
        self
    }
    pub fn with_count(mut self, n: usize) -> Self {
        self.count = n;
        self
    }
    pub fn with_session(mut self, alias: impl Into<String>) -> Self {
        self.session_alias = Some(alias.into());
        self
    }
}

/// 审计输出端口。proxy/itest 注入实现；实现方负责最终落盘前的清扫。
pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// 内存收集器，供测试断言"审计零秘密"。
#[derive(Debug, Default)]
pub struct VecAuditSink {
    events: std::sync::Mutex<Vec<AuditEvent>>,
}

impl VecAuditSink {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit sink mutex").clone()
    }
}

impl AuditSink for VecAuditSink {
    fn record(&self, event: AuditEvent) {
        self.events.lock().expect("audit sink mutex").push(event);
    }
}
