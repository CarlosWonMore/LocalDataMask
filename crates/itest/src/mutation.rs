//! 变异负对照（tasks 3.5 / 4.6 / 5.6）：
//! 每道关键保护配一个**摘除该保护的最小变异实现**，断言危险行为必然发生（必红），
//! 与真实实现的安全行为形成镜像证明。

use ldm_core::base32::base32_encode;
use ldm_core::error::{DetectorVersions, MaskError};
use ldm_core::model::{Entity, EntityType};
use ldm_core::scope::{TokenScope, VaultVisibility};
use ldm_store::engine::{
    mask, rehydrate, rehydrate_patches, MaskItemWire, NoCredentials, ResolveView, ResolvedText,
};
use ldm_store::reuse::{ReuseDecision, ReuseStore, UpgradeMode};
use ldm_store::vault::{KeyRing, TokenDeriver, Vault, VaultEntry};
use zeroize::Zeroizing;

use crate::harness::*;

// ---------------- 3.5 codec 负对照 ----------------

/// 变异 A：跳过 JSON 字符串转义，把含引号/换行的明文秘密原地插进 wire buffer。
#[test]
fn mutation_disabling_json_escape_breaks_wire() {
    let placeholder = "[[MASK:NAME:AABBCCDD]]";
    let raw_request =
        format!("{{\"messages\":[{{\"content\":\"note: {placeholder}\"}}]}}").into_bytes();
    // 真实值含引号与换行（回填后必须重新转义）
    let secret = "he said \"hi\"\nbye";

    let at = raw_request
        .windows(placeholder.len())
        .position(|w| w == placeholder.as_bytes())
        .unwrap();
    // 变异管线：解码坐标 -> 直接嵌入原字节（无 escape_json）
    let mut wire = Vec::new();
    wire.extend_from_slice(&raw_request[..at]);
    wire.extend_from_slice(secret.as_bytes()); // BUG：不转义
    wire.extend_from_slice(&raw_request[at + placeholder.len()..]);
    // 摘除转义后 wire 非法（负对照必红）
    assert!(
        ldm_codec::json_span::parse(&wire).is_err(),
        "变异未复现危险：说明测试构造本身有误"
    );

    // 对照：真实 escape_json 路径产出合法 JSON
    let good_esc = ldm_codec::json_span::escape_json(secret.as_bytes());
    let mut good = Vec::new();
    good.extend_from_slice(&raw_request[..at]);
    good.extend_from_slice(&good_esc);
    good.extend_from_slice(&raw_request[at + placeholder.len()..]);
    assert!(
        ldm_codec::json_span::parse(&good).is_ok(),
        "正确转义路径应当合法"
    );
}

/// 变异 B：并行工具调用合并进单一缓冲（不分离 index）导致串参数。
#[test]
fn mutation_merging_parallel_buffers_corrupts_arguments() {
    // 两个并行流片段：A={"a": B={"c" 然后 A} C=} D"}
    let fragments = vec![
        (0u32, "{\"a\""),
        (1u32, "{\"c\""),
        (0u32, ":1}"),
        (1u32, ":2}"),
    ];
    // 变异：忽略 index 全部拼到一个缓冲
    let merged: String = fragments.iter().map(|(_, s)| *s).collect();
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&merged);
    assert!(parsed.is_err(), "合并变异必须产生非法参数（负对照生效）");

    // 对照：按 index 隔离则各自完整合法
    let mut by_idx: std::collections::BTreeMap<u32, String> = Default::default();
    for (i, s) in &fragments {
        by_idx.entry(*i).or_default().push_str(s);
    }
    let a: serde_json::Value = serde_json::from_str(&by_idx[&0]).unwrap();
    let b: serde_json::Value = serde_json::from_str(&by_idx[&1]).unwrap();
    assert_eq!(a, serde_json::json!({"a":1}));
    assert_eq!(b, serde_json::json!({"c":2}));
}

// ---------------- 4.6 隔离与复用负对照 ----------------

/// 变异 A：以连接/内容推断共享会话（模拟按内容 hash 复用 vault） -> 跨请求串台。
#[test]
fn mutation_connection_or_content_sharing_leaks_across_requests() {
    let keys = KeyRing::new(MASTER);
    let scope = TokenScope::new("t", "c", "n");

    // 真实实现：两个不同请求 uuid -> 请求级 vault 互相解析不到
    let mut v1 = Vault::new_request("req-x");
    let ent = Entity {
        kind: EntityType::Phone,
        decoded_start: 0,
        decoded_end: 11,
        raw: PHONE_A.as_bytes().to_vec(),
        normalized: PHONE_A.as_bytes().to_vec(),
        from_number_literal: false,
        detector_revision: 1,
    };
    let (masked1, _) = mask(
        PHONE_A,
        vec![MaskItemWire {
            entity: ent,
            src_start: 0,
            src_end: 11,
        }],
        &keys,
        &scope,
        &mut v1,
        &NoCredentials,
    )
    .unwrap();
    let tok = masked1.clone();

    let v_request_a: VaultVisibility = v1.visibility().clone();
    // 模拟隔离正确：另请求独立 vault 无法解析（与 v_request_a 不同 visibility）
    let v2 = Vault::new_request("req-y");
    let resolver2 = SnapshotResolver(v2.resolve(&tok).map(|r| r.value));
    let miss = rehydrate(&tok_text(&tok), &resolver2).unwrap_err();
    assert!(
        matches!(miss, MaskError::VaultMiss { .. }),
        "隔离实现必须 miss"
    );

    // 变异实现：两请求共享同一 vault（错误按内容推断会话） -> 第二请求可以解析
    let shared = Vault::new_request("req-x");
    let mut shared_mut = shared;
    let ent2 = ent_from_phone();
    mask(
        PHONE_A,
        vec![MaskItemWire {
            entity: ent2,
            src_start: 0,
            src_end: 11,
        }],
        &keys,
        &scope,
        &mut shared_mut,
        &NoCredentials,
    )
    .unwrap();
    let resolver_buggy = SnapshotResolver(shared_mut.resolve(&tok).map(|r| r.value));
    // 危险路径成立：跨请求共享把第一个请求的值泄漏给第二个（该行为必须被真实实现拒绝）
    let leaked = rehydrate(&tok_text(&tok), &resolver_buggy).unwrap();
    assert!(
        leaked.contains(PHONE_A),
        "负对照复现：共享 vault 使跨请求串台"
    );
    let _ = v_request_a;
}

/// 变异 辅助：从 vault 解析出值的简易 ResolveView（对照危险/安全共用）。
struct SnapshotResolver(Option<Vec<u8>>);
impl ResolveView for SnapshotResolver {
    fn resolve(&self, _ph: &str) -> Result<Option<ResolvedText>, MaskError> {
        Ok(self.0.as_ref().map(|v| ResolvedText {
            value: v.clone(),
            unquote_if_wrapped: false,
        }))
    }
}
#[allow(dead_code)]
pub(crate) struct NeverResolve;
impl ResolveView for NeverResolve {
    fn resolve(&self, _ph: &str) -> Result<Option<ResolvedText>, MaskError> {
        Ok(None)
    }
}

pub(crate) fn ent_from_phone() -> Entity {
    Entity {
        kind: EntityType::Phone,
        decoded_start: 0,
        decoded_end: 11,
        raw: PHONE_A.as_bytes().to_vec(),
        normalized: PHONE_A.as_bytes().to_vec(),
        from_number_literal: false,
        detector_revision: 1,
    }
}
pub(crate) fn tok_text(tok: &str) -> String {
    format!("结果：{tok}")
}

/// 变异 B：用旧 span 偏移而非内容身份复用 -> 文本位移后脱敏错位。
///（前插一段 ASCII 令实体整体右移，演示"偏移即错位"的危险类）
#[test]
fn mutation_reusing_old_spans_corrupts_prefixed_text() {
    let keys = KeyRing::new(MASTER);
    let scope = TokenScope::new("t", "c", "n");
    let original = format!("DIAL{PHONE_A}"); // 数字在 [4,15)
    let mut vault = Vault::new_request("span-mut");
    let d = TokenDeriver::derive(&keys, &scope, EntityType::Phone, PHONE_A.as_bytes());
    vault
        .bind(
            d.placeholder.clone(),
            VaultEntry {
                entity_type: EntityType::Phone,
                normalized: PHONE_A.as_bytes().to_vec(),
                raw: Zeroizing::new(PHONE_A.as_bytes().to_vec()),
                json_number_literal: false,
            },
        )
        .unwrap();

    // 旧方案记录的偏移（针对 original）
    let old_span = (4usize, 15usize);
    // 新文本：前部插入 12 个 ASCII 字符，实体右移到 [16,27)
    let prefixed = format!("PREFIXTEXT12{original}");
    // 变异实现：把旧偏移处的字节替换为占位符
    let mut mutated = String::new();
    mutated.push_str(&prefixed[..old_span.0]);
    mutated.push_str(&d.placeholder);
    mutated.push_str(&prefixed[old_span.1..]);
    // 错位产物：真正的号码整体躲过遮罩
    assert!(
        mutated.contains(PHONE_A),
        "负对照必须复现明文残留，否则守卫测试无效"
    );
    // 真实实现路径：整块重检能遮净（对照）
    let ent2 = Entity {
        kind: EntityType::Phone,
        decoded_start: 16,
        decoded_end: 27,
        raw: PHONE_A.as_bytes().to_vec(),
        normalized: PHONE_A.as_bytes().to_vec(),
        from_number_literal: false,
        detector_revision: 1,
    };
    let (clean, _) = mask(
        &prefixed,
        vec![MaskItemWire {
            entity: ent2,
            src_start: 16,
            src_end: 27,
        }],
        &keys,
        &scope,
        &mut vault,
        &NoCredentials,
    )
    .unwrap();
    assert!(!clean.contains(PHONE_A), "整块重检必须遮净");
}

/// 变异 C：忽略安全修复标志（Routine 方式处理 SecurityFix） -> 已知漏检继续放行。
#[test]
fn mutation_ignoring_security_flag_serves_stale_cache() {
    let keys = KeyRing::new(MASTER);
    let vis = VaultVisibility::Request("flag-1".into());
    let old_v = DetectorVersions {
        normalization: 1,
        detector: 1,
        policy: 1,
    };
    let new_v = DetectorVersions {
        normalization: 1,
        detector: 2,
        policy: 1,
    }; // 修复漏检的版本
    let mut store = ReuseStore::new();
    store.record(
        &keys,
        &vis,
        ldm_core::model::BlockKind::Text,
        Some("user"),
        b"stale body",
        b"[[OLD-MASKED]]".to_vec(),
        old_v,
    );

    // 忽略标志（错误）：Routine 下直接吐旧结果
    let hit = store.check(
        &keys,
        &vis,
        ldm_core::model::BlockKind::Text,
        Some("user"),
        b"stale body",
        &new_v,
        UpgradeMode::Routine,
    );
    assert!(
        matches!(hit, ReuseDecision::Hit { .. }),
        "危险复现：安全升级后旧掩码继续被复用"
    );

    // 正确标志：Blocked 强制重扫
    let blocked = store.check(
        &keys,
        &vis,
        ldm_core::model::BlockKind::Text,
        Some("user"),
        b"stale body",
        &new_v,
        UpgradeMode::SecurityFix,
    );
    assert!(
        matches!(blocked, ReuseDecision::Blocked { .. }),
        "SecurityFix 不得为缓存放行"
    );
}

// ---------------- 5.6 凭据与执行负对照 ----------------

/// 变异 A：跳过字段白名单，对所有字段无差别恢复 -> 非授权字段展开真实值。
#[test]
fn mutation_skipping_field_whitelist_expands_unauthorized_fields() {
    let keys = KeyRing::new(MASTER);
    let scope = TokenScope::new("t", "c", "n");
    let mut vault = Vault::new_request("wl-1");
    let ent = ent_from_phone();
    let (masked, _) = mask(
        PHONE_A,
        vec![MaskItemWire {
            entity: ent,
            src_start: 0,
            src_end: 11,
        }],
        &keys,
        &scope,
        &mut vault,
        &NoCredentials,
    )
    .unwrap();
    // 假设工具参数里一个 note 字段带着号码 token
    let note_value = format!("备注：{masked}");
    // 变异管线：不做策略查询，对每个字段直接恢复
    let resolver = SnapshotResolver(vault.resolve(&masked).map(|r| r.value));
    let expanded = rehydrate_patches(&note_value, &resolver).unwrap().0;
    assert!(
        expanded.contains(PHONE_A),
        "负对照复现：无白名单则任何字段都会被展开"
    );
    // 真实实现：note=Forbidden 时 e2e 的 unauthorized_tool_and_non_whitelisted_field_denied
    // 已断言拒绝执行且无 tool 调用发生（executions 为空）。
}

/// 变异 B：允许在普通文本展开秘密（deny_secrets 失效） -> CRED 类 token 被恢复。
#[test]
fn mutation_allowing_text_secret_expansion_leaks_key() {
    let mut vault = Vault::new_request("deny-1");
    // 构造：错误实现把注册秘密直接当普通值入库（正常管线只会在 REF 映射标签）
    let placeholder = format!(
        "[[MASK:CRED:{}]]",
        base32_encode(b"0123456789ab")
            .chars()
            .take(8)
            .collect::<String>()
    );
    vault
        .bind(
            placeholder.clone(),
            VaultEntry {
                entity_type: EntityType::Credential,
                normalized: CRED_REG.as_bytes().to_vec(),
                raw: Zeroizing::new(CRED_REG.as_bytes().to_vec()),
                json_number_literal: false,
            },
        )
        .unwrap();

    // 变异 resolver：不检查 class 直接展开
    let buggy = SnapshotResolver(vault.resolve(&placeholder).map(|r| r.value));
    let leaked = rehydrate_patches(&format!("当前密钥：{placeholder}"), &buggy)
        .unwrap()
        .0;
    assert!(
        leaked.contains(CRED_REG),
        "负对照复现：无 deny 检查则秘密进文本"
    );

    // 真实管线：客户端文本 resolver deny=true -> Err（harness TextRestore deny_secrets）
    let snap = ldm_proxy::Snapshot::from_vault(&vault);
    let strict = ldm_proxy::TextRestore {
        snap: &snap,
        deny_secrets: true,
    };
    let res = rehydrate_patches(&format!("当前密钥：{placeholder}"), &strict);
    assert!(res.is_err(), "真实实现必须在文本恢复处拒绝 CRED");
}

/// 变异 C：恢复后不做 Schema 校验 -> 错误类型参数直接进入执行器。
#[test]
fn mutation_skipping_schema_validation_passes_bad_types() {
    let schema = serde_json::json!({"type":"object","properties":{"amount":{"type":"number"}},"required":["amount"]});
    // 模拟恢复把号码错误写成字符串（类型违反）
    let after_restore_bad = serde_json::json!({"amount": "13800138000"});
    let err = ldm_proxy::schema::validate(&after_restore_bad, &schema, "$");
    assert!(
        err.is_err(),
        "负对照：坏类型必须被校验器捕捉，否则验证测试无效"
    );

    let after_restore_ok = serde_json::json!({"amount": 42});
    assert!(ldm_proxy::schema::validate(&after_restore_ok, &schema, "$").is_ok());
}
