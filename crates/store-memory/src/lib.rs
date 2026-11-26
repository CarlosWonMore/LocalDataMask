//! ldm-store — 内存实现：HMAC token 派生、vault、可信会话状态、content-block 复用记录
//! 与秘密清扫。
//!
//! 密码学全部使用成熟 crate（HMAC-SHA256，见 vault.rs）；Base32 编解码位于
//! ldm-core（表示层，附 RFC 4648 标准向量测试）。

pub mod engine;
pub mod reuse;
pub mod scrub;
pub mod sessions;
pub mod vault;

pub use engine::{
    mask, rehydrate, rehydrate_patches, CredentialHook, MaskItemWire, MaskPatch, NoCredentials,
    ResolveView, ResolvedText, StreamingRehydrator,
};
pub use reuse::{content_identity, ReuseDecision, ReuseStore, UpgradeMode};
pub use scrub::SecretSentinel;
pub use sessions::{HeaderValueKind, SessionStore, TrustedHeader, TrustedHeaderConfig};
pub use vault::{client_fingerprint, correlation_id, KeyRing, TokenDeriver, Vault, VaultManager};

/// 请求生命周期内的秘密持有者包装（Drop 时由 Zeroizing 保证清零）。
pub type SecretHolder = zeroize::Zeroizing<Vec<u8>>;
