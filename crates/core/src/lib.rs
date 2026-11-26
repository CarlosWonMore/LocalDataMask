//! ldm-core — LocalDataMask 脱敏内核的厂商无关数据模型。
//!
//! 本 crate 只包含自有请求、内容块、实体、Patch、作用域、恢复目标与错误类型；
//! 不包含 HTTP、OpenAI/MCP 厂商 JSON 结构或第三方 SDK（由
//! `tests/dependency_direction.rs` 在编译期之外另行做 Cargo.toml 审计验证）。

pub mod audit;
pub mod base32;
pub mod error;
pub mod model;
pub mod normalize;
pub mod placeholder;
pub mod ports;
pub mod scope;

pub use error::{DetectorVersions, MaskError, MaskResult};
pub use model::{BlockKind, ContentBlock, Entity, EntityClass, EntityType, Patch, Span};
pub use normalize::{NormalizedView, NORMALIZATION_VERSION};
pub use scope::{
    RequestScope, RestoreTarget, StateScope, TokenScope, TrustedSession, VaultVisibility,
};

/// 占位符值对象：类型 + 8 字符 Base32 后缀，提供序列化。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Placeholder {
    pub entity_type: EntityType,
    pub suffix: String,
}

impl Placeholder {
    pub fn text(&self) -> String {
        placeholder::format(self.entity_type, &self.suffix)
    }
}
