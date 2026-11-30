//! 内存 vault 与密钥域：带钥 HMAC token 派生、请求级/可信会话映射、冲突拒绝。
//!
//! 契约（masking-core §值派生占位符与映射唯一性，tasks 2.3）：
//! - token = HMAC-SHA256(K_i, type_tag \x1f normalized_value) 前 5 字节 -> 8 字符 Base32；
//! - 派生不依赖写入历史：同 (KeyRing, TokenScope, type, value) 跨进程重放恒等；
//! - 同一 VaultVisibility 内 token -> 唯一原值；撞 token 的不同值一律拒绝覆盖；
//! - 原值用 Zeroizing 管理；请求结束销毁。

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use ldm_core::base32::base32_encode;
use ldm_core::error::MaskError;
use ldm_core::model::{Entity, EntityClass, EntityType};
use ldm_core::scope::{TokenScope, TrustedSession, VaultVisibility};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const INFO_TOKEN: &[u8] = b"ldm/token:v1";
pub const INFO_CLIENT_FINGERPRINT: &[u8] = b"ldm/client-fpr:v1";
pub const INFO_CONTENT_ID: &[u8] = b"ldm/content-id:v1";
pub const INFO_CORRELATION: &[u8] = b"ldm/correlation:v1";
pub const INFO_SECRET_FPR: &[u8] = b"ldm/secret-fpr:v1";
/// sealed 条目的归一化域：只存摘要，永远无法反推原值。
pub const INFO_SEALED_ENTRY: &[u8] = b"ldm/sealed-entry:v1";
const INFO_SCOPE_KEY: &[u8] = b"ldm/scope-key:v1";

/// 主密钥库。真实部署来自受保护配置；测试注入固定值验证确定性。
pub struct KeyRing {
    master: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyRing{master:***}")
    }
}

impl KeyRing {
    pub fn new(master: impl AsRef<[u8]>) -> Self {
        Self {
            master: Zeroizing::new(master.as_ref().to_vec()),
        }
    }
    /// 域分隔的两级 HMAC：K_info = HMAC(master, scope-key ‖ info)，再对输入 MAC。
    pub fn mac(&self, info: &[u8], input: &[u8]) -> [u8; 32] {
        let mut outer = HmacSha256::new_from_slice(&self.master).expect("hmac accepts any key len");
        outer.update(INFO_SCOPE_KEY);
        outer.update(info);
        let key: [u8; 32] = outer.finalize().into_bytes().into();
        let mut mac = HmacSha256::new_from_slice(&key).expect("32-byte key ok");
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
}

/// 派生的占位符：完整模板文本 + 后缀。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedToken {
    pub entity_type: EntityType,
    pub suffix: String,
    pub placeholder: String,
}

/// 值派生引擎（纯函数，不触碰 vault 状态）。
pub struct TokenDeriver;

impl TokenDeriver {
    pub fn derive(
        keys: &KeyRing,
        scope: &TokenScope,
        entity: EntityType,
        normalized: &[u8],
    ) -> DerivedToken {
        let scope_key = keys.mac(INFO_TOKEN, &scope.canonical());
        let mut mac = HmacSha256::new_from_slice(&scope_key).expect("key length ok");
        mac.update(entity.tag().as_bytes());
        mac.update(&[0x1f]);
        mac.update(normalized);
        let digest: [u8; 32] = mac.finalize().into_bytes().into();
        let suffix = base32_encode(&digest[..5]);
        DerivedToken {
            entity_type: entity,
            placeholder: ldm_core::placeholder::format(entity, &suffix),
            suffix,
        }
    }
}

/// API Key 客户端指纹（不可逆、带域分隔；复合键专用）。
pub fn client_fingerprint(keys: &KeyRing, raw_key: &[u8]) -> String {
    base32_encode(&keys.mac(INFO_CLIENT_FINGERPRINT, raw_key)[..10])
}

/// 秘密内容指纹（错误与审计展示用，不可反推）。
pub fn secret_fingerprint(keys: &KeyRing, raw: &[u8]) -> String {
    base32_encode(&keys.mac(INFO_SECRET_FPR, raw)[..8])
}

/// 审计关联 ID（同一请求/会话可关联，不落原值）。
pub fn correlation_id(keys: &KeyRing, seed: &[u8]) -> String {
    let d = keys.mac(INFO_CORRELATION, seed);
    d[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// vault 登记项。`json_number_literal` 记录原值是 JSON 数字字面量（类型恢复依据）。
/// `sealed` 的条目只存摘要（`raw` 为空），任何恢复入口都必须拒绝。
#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub entity_type: EntityType,
    pub normalized: Vec<u8>,
    pub raw: Zeroizing<Vec<u8>>,
    pub json_number_literal: bool,
    pub sealed: bool,
}

/// 从检测实体构造登记项（token 已由派生器给出）。
pub fn entry_from_entity(entity: &Entity, placeholder_suffix: &str) -> (String, VaultEntry) {
    let placeholder = ldm_core::placeholder::format(entity.kind, placeholder_suffix);
    (
        placeholder,
        VaultEntry {
            entity_type: entity.kind,
            normalized: entity.normalized.clone(),
            raw: Zeroizing::new(entity.raw.clone()),
            json_number_literal: entity.from_number_literal,
            sealed: false,
        },
    )
}

/// 从检测实体构造 **sealed** 登记项：不持有原值，只存带域分隔的摘要。
///
/// 唯一性语义与普通条目一致：`normalized` 是 `HMAC(type_tag ‖ 0x1f ‖ value)` 的
/// 32 字节摘要，同值同摘要、不同值不同摘要，`bind` 的查重与碰撞判定无需改动。
pub fn entry_from_entity_sealed(
    entity: &Entity,
    placeholder_suffix: &str,
    keys: &KeyRing,
) -> (String, VaultEntry) {
    let placeholder = ldm_core::placeholder::format(entity.kind, placeholder_suffix);
    let mut input = Zeroizing::new(Vec::with_capacity(entity.normalized.len() + 16));
    input.extend_from_slice(entity.kind.tag().as_bytes());
    input.push(0x1f);
    input.extend_from_slice(&entity.normalized);
    let digest = keys.mac(INFO_SEALED_ENTRY, &input).to_vec();
    (
        placeholder,
        VaultEntry {
            entity_type: entity.kind,
            normalized: digest,
            raw: Zeroizing::new(Vec::new()),
            json_number_literal: entity.from_number_literal,
            sealed: true,
        },
    )
}

/// 快照条目：占位符 ->（原值、类别、数字字面量标记、sealed 标记）。
pub type SnapshotItem = (Vec<u8>, EntityClass, bool, bool);

/// 一个 VaultVisibility 一个实例：token ↔ 值映射，唯一性约束见模块注释。
pub struct Vault {
    visibility: VaultVisibility,
    by_token: HashMap<String, VaultEntry>,
    by_value: HashMap<(EntityType, Vec<u8>), String>,
}

impl Vault {
    pub fn new_request(uuid: impl Into<String>) -> Self {
        Self {
            visibility: VaultVisibility::Request(uuid.into()),
            by_token: HashMap::new(),
            by_value: HashMap::new(),
        }
    }
    pub fn new_trusted(session: TrustedSession) -> Self {
        Self {
            visibility: VaultVisibility::Trusted(session),
            by_token: HashMap::new(),
            by_value: HashMap::new(),
        }
    }
    pub fn visibility(&self) -> &VaultVisibility {
        &self.visibility
    }
    pub fn token_count(&self) -> usize {
        self.by_token.len()
    }
    pub fn contains_token(&self, placeholder: &str) -> bool {
        self.by_token.contains_key(placeholder)
    }
    pub fn entry(&self, placeholder: &str) -> Option<&VaultEntry> {
        self.by_token.get(placeholder)
    }

    /// 登记值→token；同值同 token 幂等，任何冲突拒绝且不覆盖。
    pub fn bind(
        &mut self,
        placeholder: impl Into<String>,
        entry: VaultEntry,
    ) -> Result<(), MaskError> {
        let placeholder = placeholder.into();
        let key = (entry.entity_type, entry.normalized.clone());
        if let Some(existing) = self.by_value.get(&key) {
            if existing == &placeholder {
                return Ok(());
            }
            return Err(MaskError::MappingCollision {
                token: existing.clone(),
            });
        }
        if let Some(prev) = self.by_token.get(&placeholder) {
            // 同 token 已绑定另一归一化值：碰撞（即使原值字节偶然相同也按值域判）
            if prev.normalized != entry.normalized || prev.entity_type != entry.entity_type {
                return Err(MaskError::MappingCollision { token: placeholder });
            }
            return Ok(());
        }
        self.by_token.insert(placeholder.clone(), entry.clone());
        self.by_value.insert(key, placeholder);
        Ok(())
    }

    /// 按占位符文本解析（含类型/类别/coerce/sealed 标记）。
    pub fn resolve(&self, placeholder: &str) -> Option<ResolvedValue> {
        let e = self.by_token.get(placeholder)?;
        Some(ResolvedValue {
            entity_type: e.entity_type,
            class: e.entity_type.class(),
            value: e.raw.to_vec(),
            json_number_literal: e.json_number_literal,
            sealed: e.sealed,
        })
    }

    /// 请求结束时销毁（原值随 Zeroizing 清零）。
    pub fn destroy(mut self) {
        self.by_token.clear();
        self.by_value.clear();
    }

    /// 只读快照：占位符文本 ->（原值, 类别, 数字字面量标记, sealed 标记）。
    /// 用于流式/执行阶段的无借用冲突读取（本轮 mask 后复制）。
    pub fn snapshot_entries(&self) -> Vec<(String, SnapshotItem)> {
        self.by_token
            .iter()
            .map(|(k, e)| {
                (
                    k.clone(),
                    (
                        e.raw.to_vec(),
                        e.entity_type.class(),
                        e.json_number_literal,
                        e.sealed,
                    ),
                )
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedValue {
    pub entity_type: EntityType,
    pub class: EntityClass,
    pub value: Vec<u8>,
    pub json_number_literal: bool,
    /// sealed 条目只有摘要：调用方必须拒绝，而不是把空值当作原值。
    pub sealed: bool,
}

/// 请求级 vault 容器：uuid -> Vault，结束销毁。
#[derive(Default)]
pub struct VaultManager {
    request_vaults: HashMap<String, Vault>,
    trusted_vaults: HashMap<TrustedSession, Vault>,
}

impl VaultManager {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn request_vault(&mut self, uuid: &str) -> &mut Vault {
        self.request_vaults
            .entry(uuid.to_string())
            .or_insert_with(|| Vault::new_request(uuid))
    }
    pub fn take_request_vault(&mut self, uuid: &str) -> Option<Vault> {
        self.request_vaults.remove(uuid)
    }
    pub fn discard_request(&mut self, uuid: &str) {
        if let Some(v) = self.request_vaults.remove(uuid) {
            v.destroy();
        }
    }
    pub fn trusted_vault(&mut self, session: &TrustedSession) -> &mut Vault {
        self.trusted_vaults
            .entry(session.clone())
            .or_insert_with(|| Vault::new_trusted(session.clone()))
    }
    pub fn trusted_vault_ref(&self, session: &TrustedSession) -> Option<&Vault> {
        self.trusted_vaults.get(session)
    }
    pub fn request_vault_ref(&self, uuid: &str) -> Option<&Vault> {
        self.request_vaults.get(uuid)
    }
    pub fn drop_trusted(&mut self, session: &TrustedSession) {
        if let Some(v) = self.trusted_vaults.remove(session) {
            v.destroy();
        }
    }
    /// VaultVisibility -> 借用 Vault 的封闭查找。
    pub fn vault_for(&mut self, visibility: &VaultVisibility) -> &mut Vault {
        match visibility {
            VaultVisibility::Request(uuid) => self.request_vault(uuid),
            VaultVisibility::Trusted(session) => self.trusted_vault(session),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> KeyRing {
        KeyRing::new(b"unit-test-master-key")
    }
    fn scope() -> TokenScope {
        TokenScope::new("tenant-a", "client-1", "l0v1")
    }

    #[test]
    fn deterministic_same_value_same_token() {
        let d1 = TokenDeriver::derive(&keys(), &scope(), EntityType::Phone, b"13800138000");
        let d2 = TokenDeriver::derive(&keys(), &scope(), EntityType::Phone, b"13800138000");
        assert_eq!(d1.placeholder, d2.placeholder);
        assert_eq!(d1.suffix.len(), 8);
        // 无随机依赖：重复新建 KeyRing 实例结果一致
        let d3 = TokenDeriver::derive(
            &KeyRing::new(b"unit-test-master-key"),
            &scope(),
            EntityType::Phone,
            b"13800138000",
        );
        assert_eq!(d1.placeholder, d3.placeholder);
    }

    #[test]
    fn cross_process_replay_stability() {
        // 模拟另一进程：相同 seed 相同输入 -> 相同 token（无进程局部状态）
        let a = TokenDeriver::derive(
            &KeyRing::new(b"k"),
            &scope(),
            EntityType::Email,
            b"x@example.com",
        );
        let b = TokenDeriver::derive(
            &KeyRing::new(b"k"),
            &scope(),
            EntityType::Email,
            b"x@example.com",
        );
        assert_eq!(a.placeholder, b.placeholder);
    }

    #[test]
    fn scope_isolation_changes_tokens() {
        let a = TokenDeriver::derive(
            &keys(),
            &TokenScope::new("t1", "c", "n"),
            EntityType::Phone,
            b"13800138000",
        );
        let b = TokenDeriver::derive(
            &keys(),
            &TokenScope::new("t2", "c", "n"),
            EntityType::Phone,
            b"13800138000",
        );
        assert_ne!(a.placeholder, b.placeholder);
        let c = TokenDeriver::derive(
            &keys(),
            &TokenScope::new("t1", "c", "n2"),
            EntityType::Phone,
            b"13800138000",
        );
        assert_ne!(a.placeholder, c.placeholder);
    }

    #[test]
    fn type_isolation_same_text() {
        let phone = TokenDeriver::derive(&keys(), &scope(), EntityType::Phone, b"9999000000000006");
        let bank =
            TokenDeriver::derive(&keys(), &scope(), EntityType::BankCard, b"9999000000000006");
        assert_ne!(phone.placeholder, bank.placeholder);
    }

    #[test]
    fn vault_bind_idempotent_and_collision_rejects() {
        let mut vault = Vault::new_request("r1");
        let e1 = VaultEntry {
            entity_type: EntityType::Phone,
            normalized: b"13800000001".to_vec(),
            raw: Zeroizing::new(b"13800000001".to_vec()),
            json_number_literal: false,
            sealed: false,
        };
        vault.bind("[[MASK:PHONE:AAAAAAAA]]", e1.clone()).unwrap();
        // 同值同 token 幂等
        vault.bind("[[MASK:PHONE:AAAAAAAA]]", e1.clone()).unwrap();
        // 不同值撞同一 token：拒绝且不覆盖
        let e2 = VaultEntry {
            entity_type: EntityType::Phone,
            normalized: b"13800000002".to_vec(),
            raw: Zeroizing::new(b"13800000002".to_vec()),
            json_number_literal: false,
            sealed: false,
        };
        let err = vault.bind("[[MASK:PHONE:AAAAAAAA]]", e2).unwrap_err();
        assert!(matches!(err, MaskError::MappingCollision { .. }));
        assert_eq!(
            vault.resolve("[[MASK:PHONE:AAAAAAAA]]").unwrap().value,
            b"13800000001"
        );
    }

    #[test]
    fn multiple_tokens_same_value_allowed() {
        let mut vault = Vault::new_request("r1");
        let e = VaultEntry {
            entity_type: EntityType::Name,
            normalized: "张三".as_bytes().to_vec(),
            raw: Zeroizing::new("张三".as_bytes().to_vec()),
            json_number_literal: false,
            sealed: false,
        };
        // 同值两个 token（人为不同后缀派生路径）在映射唯一性上允许
        let mut e2 = e.clone();
        e2.normalized = b"zhang-san-alias".to_vec();
        vault.bind("[[MASK:NAME:AAAAAAAA]]", e).unwrap();
        vault.bind("[[MASK:NAME:BBBBBBBB]]", e2).unwrap();
        assert_eq!(
            vault.resolve("[[MASK:NAME:AAAAAAAA]]").unwrap().value,
            vault.resolve("[[MASK:NAME:BBBBBBBB]]").unwrap().value
        );
    }

    #[test]
    fn fingerprints_never_reveal_input() {
        let f1 = client_fingerprint(&keys(), b"sk-secret-1234567890abcdef");
        let f2 = client_fingerprint(&keys(), b"sk-secret-1234567890abcdef");
        assert_eq!(f1, f2);
        assert!(!f1.contains("secret"));
        let s1 = secret_fingerprint(&keys(), b"AKIAIOSFODNN7SYNTHETIC");
        assert!(!s1.contains("AKIA"));
    }
}
