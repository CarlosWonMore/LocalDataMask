//! Content-block 复用记录（cache-reuse 全规格 / tasks 4.4-4.5）。
//!
//! - 复用单元 = 隔离域 + 块类型 + 角色 + 原始精确字节的带钥身份哈希；
//! - 保存的是 `masked_raw_bytes`（已无秘密）与三版本，绝不保存"解码文本偏移表"；
//! - 升级分级：常规升级保留旧块，但跨越安全修复版本的旧记录除外（v2 键名规则：
//!   v1 结果含漏检明文，任何模式下都不得复用）；修复漏检/收紧策略的安全升级必须重扫或阻断；
//! - 请求级可见性下，本容器不提供任何跨请求查询入口。

use std::collections::HashMap;

use ldm_core::error::DetectorVersions;
use ldm_core::model::BlockKind;
use ldm_core::scope::VaultVisibility;

use crate::vault::{KeyRing, INFO_CONTENT_ID};

/// 记录版本 `from` 升到 `to` 是否跨越任一安全修复版本。
fn crosses_security_fix(from: u32, to: u32) -> bool {
    ldm_detector::SECURITY_FIX_RELEASES
        .iter()
        .any(|&r| from < r && r <= to)
}

/// 复用资格裁决输入：一次升级/请求的上下文。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeMode {
    /// 常规兼容性升级：未变历史块照常复用
    Routine,
    /// 修复已知漏检或收紧策略：受影响历史必须重扫，无法重扫则阻断
    SecurityFix,
    /// 管理员显式重扫指定域
    ForcedRescan,
}

/// 复用检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuseDecision {
    /// 精确身份命中且资格有效：直接复用记录字节
    Hit {
        masked_raw_bytes: Vec<u8>,
        recorded_versions: DetectorVersions,
    },
    /// 身份不匹配（新块/变化块）：整块重新检测
    Recheck { reason: &'static str },
    /// 身份命中但被升级策略阻断/失效
    Blocked { reason: &'static str },
}

/// 每个可见域的复用记录表。键 = 内容身份摘要（hex）。
#[derive(Default)]
pub struct ReuseStore {
    per_visibility: HashMap<VisibilityKey, HashMap<String, ReuseRecord>>,
    /// 累计事件（重扫/失效等审计汇总）
    pub rescan_events: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum VisibilityKey {
    Request(String),
    Session(String),
}

#[derive(Debug, Clone)]
pub struct ReuseRecord {
    pub masked_raw_bytes: Vec<u8>,
    pub versions: DetectorVersions,
    /// 记录产出时的可信会话前缀代次。客户端声明压缩后该代次推进，
    /// 旧记录必须实际失效而不是仅把计数器加一（8.4）。
    pub prefix_generation: u64,
}

/// 内容身份：HMAC(master, info || domain_tag || kind || role || raw_bytes)。
/// 域参数取 VaultVisibility 的规范编码，保证"相同内容位于不同隔离域"哈希不同。
pub fn content_identity(
    keys: &KeyRing,
    visibility: &VaultVisibility,
    kind: BlockKind,
    role: Option<&str>,
    member_key: Option<&str>,
    raw: &[u8],
) -> String {
    let mut input = Vec::with_capacity(64 + raw.len());
    let domain = match visibility {
        VaultVisibility::Request(uuid) => format!("req\x1f{uuid}"),
        VaultVisibility::Trusted(s) => {
            format!("session\x1f{}", String::from_utf8_lossy(&s.canonical()))
        }
    };
    input.extend_from_slice(domain.as_bytes());
    input.extend_from_slice(match kind {
        BlockKind::Text => b"text",
        BlockKind::ToolCallArgs => b"tool_args",
        BlockKind::ToolResult => b"tool_result",
        BlockKind::Multimodal => b"multimodal",
    });
    if let Some(r) = role {
        input.extend_from_slice(r.as_bytes());
    }
    // 成员键并入身份：否则同对象内值相同的两个成员会互相复用，
    // 键名命中结果被另一成员的旧记录绕过（安全缺陷，不只是正确性）。
    // 无成员键时不写任何分隔符，身份与 v2 逐字节一致，既有记录仍可命中。
    if let Some(k) = member_key {
        input.push(0x1f);
        input.extend_from_slice(k.as_bytes());
    }
    input.extend_from_slice(raw);
    hex(&keys.mac(INFO_CONTENT_ID, &input))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn visible_key(visibility: &VaultVisibility) -> VisibilityKey {
    match visibility {
        VaultVisibility::Request(uuid) => VisibilityKey::Request(uuid.clone()),
        VaultVisibility::Trusted(s) => {
            VisibilityKey::Session(String::from_utf8_lossy(&s.canonical()).into_owned())
        }
    }
}

impl ReuseStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 查询复用；身份精确匹配 + 前缀代次 + 升级资格共同决定。
    ///
    /// prefix_generation 是本请求所在可信会话的当前代次（请求级可见域恒为 0）。
    /// 记录代次落后即视为前缀已失效：整块重检（不删 vault，仅放弃旧 masked 字节）。
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        keys: &KeyRing,
        visibility: &VaultVisibility,
        kind: BlockKind,
        role: Option<&str>,
        member_key: Option<&str>,
        raw: &[u8],
        current: &DetectorVersions,
        mode: UpgradeMode,
        prefix_generation: u64,
    ) -> ReuseDecision {
        let identity = content_identity(keys, visibility, kind, role, member_key, raw);
        let Some(domain) = self.per_visibility.get(&visible_key(visibility)) else {
            return ReuseDecision::Recheck {
                reason: "first-seen-domain",
            };
        };
        let Some(record) = domain.get(&identity) else {
            return ReuseDecision::Recheck {
                reason: "content-identity-mismatch",
            };
        };
        // 压缩代次推进后旧复用记录失效（8.4）：只清前缀/复用记录，保留合法 vault。
        if record.prefix_generation != prefix_generation {
            return ReuseDecision::Recheck {
                reason: "prefix-generation-advanced",
            };
        }
        match mode {
            UpgradeMode::ForcedRescan => ReuseDecision::Blocked {
                reason: "admin-forced-rescan",
            },
            UpgradeMode::SecurityFix => {
                if current.detector > record.versions.detector
                    || current.policy > record.versions.policy
                    || current.normalization > record.versions.normalization
                {
                    // 已知漏检修复/策略收紧：旧结果不得为缓存放行
                    ReuseDecision::Blocked {
                        reason: "security-fix-must-rescan",
                    }
                } else {
                    ReuseDecision::Hit {
                        masked_raw_bytes: record.masked_raw_bytes.clone(),
                        recorded_versions: record.versions,
                    }
                }
            }
            UpgradeMode::Routine => {
                // 常规升级也必须尊重安全修复版本：记录跨越 SECURITY_FIX_RELEASES
                // 中任一版本时不得复用（v1 对键名规则完全无感知，其 masked 字节
                // 仍含明文密码；add-keyed-context-rules §键名规则变更必须强制重扫）。
                if crosses_security_fix(record.versions.detector, current.detector) {
                    ReuseDecision::Blocked {
                        reason: "security-fix-must-rescan",
                    }
                } else {
                    ReuseDecision::Hit {
                        masked_raw_bytes: record.masked_raw_bytes.clone(),
                        recorded_versions: record.versions,
                    }
                }
            }
        }
    }

    /// 写入/更新某块的脱敏结果记录（masked 字节不含秘密，可安全持久于内存）。
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        keys: &KeyRing,
        visibility: &VaultVisibility,
        kind: BlockKind,
        role: Option<&str>,
        member_key: Option<&str>,
        raw: &[u8],
        masked_raw_bytes: Vec<u8>,
        versions: DetectorVersions,
        prefix_generation: u64,
    ) {
        let identity = content_identity(keys, visibility, kind, role, member_key, raw);
        self.per_visibility
            .entry(visible_key(visibility))
            .or_default()
            .insert(
                identity,
                ReuseRecord {
                    masked_raw_bytes,
                    versions,
                    prefix_generation,
                },
            );
    }

    /// 压缩信号：使该可见域内代次落后的复用记录整体失效，返回受影响块数。
    /// vault 不在本容器内，因此不会被清除（压缩只清前缀与复用记录）。
    pub fn invalidate_stale_generations(
        &mut self,
        visibility: &VaultVisibility,
        current_generation: u64,
    ) -> usize {
        let Some(domain) = self.per_visibility.get_mut(&visible_key(visibility)) else {
            return 0;
        };
        let before = domain.len();
        domain.retain(|_, r| r.prefix_generation == current_generation);
        before - domain.len()
    }

    /// 管理员重扫后清空指定可见域并使旧记录整体失效。
    pub fn invalidate(&mut self, visibility: &VaultVisibility) -> usize {
        let removed = self
            .per_visibility
            .remove(&visible_key(visibility))
            .map(|m| m.len())
            .unwrap_or(0);
        self.rescan_events += 1;
        removed
    }

    pub fn domain_record_count(&self, visibility: &VaultVisibility) -> usize {
        self.per_visibility
            .get(&visible_key(visibility))
            .map(|m| m.len())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldm_core::scope::TrustedSession;

    fn versions(det: u32) -> DetectorVersions {
        DetectorVersions {
            normalization: 1,
            detector: det,
            policy: 1,
        }
    }

    fn session(name: &str) -> TrustedSession {
        TrustedSession {
            tenant: "t".into(),
            client: "c".into(),
            header_type: "x-session-id".into(),
            value_key: name.into(),
        }
    }

    #[test]
    fn identity_distinguishes_member_key() {
        // cache-reuse「相同值位于不同成员键」：值字节完全相同、键不同 → 不得同身份
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("s1"));
        let pw = content_identity(
            &k,
            &vis,
            BlockKind::ToolCallArgs,
            Some("user"),
            Some("password"),
            b"x",
        );
        let note = content_identity(
            &k,
            &vis,
            BlockKind::ToolCallArgs,
            Some("user"),
            Some("note"),
            b"x",
        );
        assert_ne!(pw, note, "键不同的成员不得共享内容身份");

        // member_key 为 None 时身份必须与 v2 逐字节一致，否则既有记录整体失效。
        // 该常量由 v2 实现实跑得出（KeyRing::new(b"unit") + TrustedSession{s1} + ToolCallArgs/user/"x"）。
        let none_key =
            content_identity(&k, &vis, BlockKind::ToolCallArgs, Some("user"), None, b"x");
        assert_eq!(
            none_key, "c91d3b7f5b923364bb859eb725b6f7fa26d85164a5fe2b952027487f4258763e",
            "无成员键时身份必须与 v2 逐字节一致"
        );
    }

    #[test]
    fn member_key_blocks_cross_key_reuse() {
        // 负对照：note 成员先登记后，password 成员不得命中其记录（否则规则被复用绕过）
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("s"));
        let mut store = ReuseStore::new();
        let cur = versions(3);
        store.record(
            &k,
            &vis,
            BlockKind::ToolCallArgs,
            Some("user"),
            Some("note"),
            b"x",
            b"x".to_vec(),
            cur,
            0,
        );
        let decision = store.check(
            &k,
            &vis,
            BlockKind::ToolCallArgs,
            Some("user"),
            Some("password"),
            b"x",
            &cur,
            UpgradeMode::Routine,
            0,
        );
        assert!(
            !matches!(decision, ReuseDecision::Hit { .. }),
            "键不同的成员命中了复用记录：{decision:?}"
        );
    }

    #[test]
    fn identity_differs_by_role_kind_domain_and_bytes() {
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("s1"));
        let a = content_identity(&k, &vis, BlockKind::Text, Some("user"), None, b"hello");
        let b = content_identity(&k, &vis, BlockKind::Text, Some("assistant"), None, b"hello");
        let c = content_identity(
            &k,
            &vis,
            BlockKind::ToolResult,
            Some("user"),
            None,
            b"hello",
        );
        let d = content_identity(
            &k,
            &VaultVisibility::Trusted(session("s2")),
            BlockKind::Text,
            Some("user"),
            None,
            b"hello",
        );
        let e = content_identity(&k, &vis, BlockKind::Text, Some("user"), None, b"hello!");
        let all = [a.clone(), b, c, d, e];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j], "identity collision variant {i}/{j}");
            }
        }
    }

    #[test]
    fn exact_hit_reused_but_changed_bytes_recheck() {
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("s"));
        let mut store = ReuseStore::new();
        store.record(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"old text",
            b"[[MASK]]".to_vec(),
            versions(1),
            0,
        );
        let hit = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"old text",
            &versions(1),
            UpgradeMode::Routine,
            0,
        );
        assert!(matches!(hit, ReuseDecision::Hit { .. }));
        let mut prefix_inserted = b"X".to_vec();
        prefix_inserted.extend_from_slice(b"old text");
        let miss = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            &prefix_inserted,
            &versions(1),
            UpgradeMode::Routine,
            0,
        );
        assert!(
            matches!(miss, ReuseDecision::Recheck { .. }),
            "前插一个字符必须整体重检"
        );
    }

    #[test]
    fn no_cross_domain_reads() {
        let k = KeyRing::new(b"unit");
        let v1 = VaultVisibility::Trusted(session("a"));
        let v2 = VaultVisibility::Trusted(session("b"));
        let mut store = ReuseStore::new();
        store.record(
            &k,
            &v1,
            BlockKind::Text,
            Some("user"),
            None,
            b"same",
            b"masked-1".to_vec(),
            versions(1),
            0,
        );
        let d = store.check(
            &k,
            &v2,
            BlockKind::Text,
            Some("user"),
            None,
            b"same",
            &versions(1),
            UpgradeMode::Routine,
            0,
        );
        assert!(
            matches!(d, ReuseDecision::Recheck { .. }),
            "不同隔离域不得读取对方 masked_bytes"
        );
    }

    #[test]
    fn routine_upgrade_keeps_old_hit_unless_crossing_security_fix() {
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("s"));
        let mut store = ReuseStore::new();
        // v1 记录：v2 是安全修复版本（键名规则），常规升级同样不得复用
        store.record(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            b"masked".to_vec(),
            versions(1),
            0,
        );
        let r = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            &versions(2),
            UpgradeMode::Routine,
            0,
        );
        assert!(
            matches!(r, ReuseDecision::Blocked { .. }),
            "跨安全修复版本的常规升级必须阻断旧结果: {r:?}"
        );
        let s = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            &versions(2),
            UpgradeMode::SecurityFix,
            0,
        );
        assert!(
            matches!(s, ReuseDecision::Blocked { .. }),
            "安全修复升级必须阻断旧结果"
        );
        let f = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            &versions(2),
            UpgradeMode::ForcedRescan,
            0,
        );
        assert!(matches!(f, ReuseDecision::Blocked { .. }));

        // 未跨越安全修复版本的升级（v3 -> v4，4 不在修复清单；3 因对象成员形态已计入）：
        // 常规升级保留未变块
        store.record(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body2",
            b"masked2".to_vec(),
            versions(3),
            0,
        );
        let r2 = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"body2",
            &versions(4),
            UpgradeMode::Routine,
            0,
        );
        assert!(
            matches!(r2, ReuseDecision::Hit { .. }),
            "非安全修复跨版本的常规升级保留未变块: {r2:?}"
        );
        assert_eq!(store.invalidate(&vis), 2);
        assert_eq!(store.domain_record_count(&vis), 0);
    }

    #[test]
    fn same_decoded_text_different_escape_bytes_are_distinct() {
        // cache-reuse §原始 JSON 使用不同转义：解码同一文本，线上转义不同 -> 身份不同
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("esc"));
        let a = content_identity(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"he said \"hi\"",
        );
        let b = content_identity(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"he said \\u0022hi\\u0022",
        );
        assert_ne!(a, b);
    }

    #[test]
    fn explicit_invalidate_reports_affected_block_count() {
        let k = KeyRing::new(b"unit");
        let vis = VaultVisibility::Trusted(session("scan"));
        let mut store = ReuseStore::new();
        store.record(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"b1",
            b"m1".to_vec(),
            versions(1),
            0,
        );
        store.record(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"b2",
            b"m2".to_vec(),
            versions(1),
            0,
        );
        assert_eq!(store.invalidate(&vis), 2, "重扫影响块数须如实上报");
        assert_eq!(store.rescan_events, 1);
        let d = store.check(
            &k,
            &vis,
            BlockKind::Text,
            Some("user"),
            None,
            b"b1",
            &versions(1),
            UpgradeMode::ForcedRescan,
            0,
        );
        assert!(
            matches!(d, ReuseDecision::Recheck { .. }),
            "失效后不得再命中"
        );
    }

    #[test]
    fn request_visibility_is_ephemeral_per_uuid() {
        let k = KeyRing::new(b"unit");
        let v1 = VaultVisibility::Request("r1".into());
        let v2 = VaultVisibility::Request("r2".into());
        let mut store = ReuseStore::new();
        store.record(
            &k,
            &v1,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            b"masked".to_vec(),
            versions(1),
            0,
        );
        let d = store.check(
            &k,
            &v2,
            BlockKind::Text,
            Some("user"),
            None,
            b"body",
            &versions(1),
            UpgradeMode::Routine,
            0,
        );
        assert!(
            matches!(d, ReuseDecision::Recheck { .. }),
            "不同请求 uuid 不得共享复用记录"
        );
    }
}
