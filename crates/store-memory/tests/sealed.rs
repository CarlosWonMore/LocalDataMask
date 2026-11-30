//! `Secret` 的 sealed 登记语义（tasks 1.2 / 2.3 / 2.4）。
//!
//! 核心事实：键名规则命中的秘密值一旦登记，vault 里就**没有原值**——
//! 只有带域分隔的摘要，因此任何恢复路径都不可能把明文还给调用方。

use ldm_core::error::MaskError;
use ldm_core::model::{Entity, EntityType};
use ldm_core::scope::TokenScope;
use ldm_store::engine::{mask, MaskItemWire, NoCredentials};
use ldm_store::vault::{entry_from_entity_sealed, KeyRing, Vault};

const RAW: &str = "hunter2";

fn keys() -> KeyRing {
    KeyRing::new(b"unit-test-master-key")
}

fn scope() -> TokenScope {
    TokenScope::new("tenant-a", "client-1", "l0v1")
}

fn secret_entity(raw: &str, normalized: &str) -> Entity {
    Entity {
        kind: EntityType::Secret,
        decoded_start: 0,
        decoded_end: raw.len(),
        raw: raw.as_bytes().to_vec(),
        normalized: normalized.as_bytes().to_vec(),
        from_number_literal: false,
        detector_revision: 1,
    }
}

fn mask_one(text: &str, entity: Entity, vault: &mut Vault) -> String {
    let (masked, _patches) = mask(
        text,
        vec![MaskItemWire {
            entity,
            src_start: 0,
            src_end: text.len(),
        }],
        &keys(),
        &scope(),
        vault,
        &NoCredentials,
    )
    .expect("Secret 登记不得失败");
    masked
}

#[test]
fn s1_secret_entry_is_sealed_and_keeps_no_raw() {
    let mut vault = Vault::new_request("r1");
    let masked = mask_one(RAW, secret_entity(RAW, RAW), &mut vault);

    assert!(masked.starts_with("[[MASK:SECRET:"), "masked={masked}");
    assert!(masked.ends_with("]]"), "masked={masked}");

    let entry = vault.entry(&masked).expect("sealed 条目必须已登记");
    assert!(entry.sealed, "Secret 条目必须标记 sealed");
    assert!(entry.raw.is_empty(), "sealed 条目不得保留原值");
    assert_eq!(
        entry.normalized.len(),
        32,
        "sealed 归一化值应为 32 字节摘要"
    );
    assert_eq!(entry.entity_type, EntityType::Secret);
}

#[test]
fn s3_snapshot_entries_carry_empty_raw_for_sealed() {
    let mut vault = Vault::new_request("r1");
    let masked = mask_one(RAW, secret_entity(RAW, RAW), &mut vault);

    let snapshot = vault.snapshot_entries();
    assert_eq!(snapshot.len(), 1);
    let (token, item) = &snapshot[0];
    assert_eq!(token, &masked);
    let (raw, _class, _json_number_literal, sealed) = item;
    assert!(raw.is_empty(), "快照不得携带 Secret 原值");
    assert!(*sealed);
}

#[test]
fn s4_same_value_register_once_different_value_collides() {
    let mut vault = Vault::new_request("r1");
    let first = mask_one(RAW, secret_entity(RAW, RAW), &mut vault);
    let again = mask_one(RAW, secret_entity(RAW, RAW), &mut vault);
    assert_eq!(first, again, "同值重复登记必须幂等");
    assert_eq!(vault.token_count(), 1, "同值只产生一项");

    // 不同值强行派生同后缀：摘要不同 -> 碰撞拒绝且不覆盖。
    let mut other = Vault::new_request("r2");
    let (ph_a, entry_a) =
        entry_from_entity_sealed(&secret_entity("hunter2", "hunter2"), "AAAAAAAA", &keys());
    other.bind(ph_a.clone(), entry_a).unwrap();
    let (ph_b, entry_b) =
        entry_from_entity_sealed(&secret_entity("hunter3", "hunter3"), "AAAAAAAA", &keys());
    assert_eq!(ph_a, ph_b, "同后缀必须映射到同一占位符");
    let err = other.bind(ph_b, entry_b).unwrap_err();
    assert!(
        matches!(err, MaskError::MappingCollision { .. }),
        "不同值撞同一 token 必须报碰撞，实际: {err:?}"
    );
    assert_eq!(other.token_count(), 1);
}
