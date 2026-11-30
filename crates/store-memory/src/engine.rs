//! 文本级脱敏/回填原语（由 proxy 编排；本模块纯内存、无协议依赖）。
//!
//! - [`mask`]：把（已映射回原文跨度的）实体替换为占位符并登记 vault。
//!   凭据实体经 [`CredentialHook`] 分流：已注册 → REF 占位符（对引用标签派生，
//!   轮换不漂移）；未注册 → `UnregisteredCredential` 失败关闭。
//! - [`rehydrate`]：按占位符解析恢复；任何未知 token 即整体 Err，绝不交付部分内容。
//! - [`StreamingRehydrator`]：分片场景有界缓冲，token 跨 chunk 完整识别后恢复一次，
//!   EOF 残留残缺片段失败关闭。

use ldm_core::base32::is_base32_char;
use ldm_core::error::MaskError;
use ldm_core::model::{Entity, EntityType};
use ldm_core::placeholder::find_placeholders;

use crate::vault::{
    entry_from_entity, entry_from_entity_sealed, secret_fingerprint, KeyRing, TokenDeriver, Vault,
};
use ldm_core::scope::TokenScope;

/// sealed 条目被恢复请求命中时的统一拒绝理由（缺失/未知 token 走 VaultMiss）。
const SEALED_DENIED_REASON: &str = "keyed-secret-sealed";

/// 待替换项：跨度已映射回原文字节坐标。
#[derive(Debug, Clone)]
pub struct MaskItemWire {
    pub entity: Entity,
    pub src_start: usize,
    pub src_end: usize,
}

/// 凭据注册表钩子（proxy 注入）：返回已注册凭据的引用标签。
pub trait CredentialHook {
    fn lookup_registered(&self, raw_secret: &[u8]) -> Option<String>;
}

pub struct NoCredentials;
impl CredentialHook for NoCredentials {
    fn lookup_registered(&self, _raw: &[u8]) -> Option<String> {
        None
    }
}

/// 最长模板 [[MASK:BANKCARD:XXXXXXXX]]（26）+ 边界余量
pub const PLACEHOLDER_WINDOW: usize = ldm_core::placeholder::PLACEHOLDER_MAX_LEN + 2;

/// 单条替换补丁（坐标为输入文本坐标；replacement 为明文占位符文本）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskPatch {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

/// 执行文本级脱敏。重叠跨度直接 Err；未覆盖字节逐字保留。
/// 返回（masked 文本，同坐标补丁表）；补丁交由 codec 映射回 raw span。
pub fn mask(
    src: &str,
    mut items: Vec<MaskItemWire>,
    keys: &KeyRing,
    token_scope: &TokenScope,
    vault: &mut Vault,
    creds: &dyn CredentialHook,
) -> Result<(String, Vec<MaskPatch>), MaskError> {
    items.sort_by_key(|m| m.src_start);
    let mut out = String::with_capacity(src.len());
    let mut patches = Vec::with_capacity(items.len());
    let mut cursor = 0usize;
    for item in items {
        if item.src_start < cursor {
            if item.src_start == cursor {
                continue; // 同一跨度重复登记：幂等跳过
            }
            return Err(MaskError::MalformedRequest {
                reason: "overlapping entity spans",
            });
        }
        out.push_str(&src[cursor..item.src_start]);
        let entity = &item.entity;
        let replacement = match entity.kind {
            EntityType::Credential => {
                let Some(ref_label) = creds.lookup_registered(&entity.raw) else {
                    return Err(MaskError::UnregisteredCredential {
                        fingerprint: secret_fingerprint(keys, &entity.raw),
                    });
                };
                let derived = TokenDeriver::derive(
                    keys,
                    token_scope,
                    EntityType::CredentialRefTag,
                    ref_label.as_bytes(),
                );
                // REF 占位符登记的是引用标签，不是原始秘密：轮换时 token 不漂移，
                // 真实秘密仅由执行器经注册表解析。
                let ref_entity = Entity {
                    kind: EntityType::CredentialRefTag,
                    decoded_start: entity.decoded_start,
                    decoded_end: entity.decoded_end,
                    raw: ref_label.as_bytes().to_vec(),
                    normalized: ref_label.into_bytes(),
                    from_number_literal: false,
                    detector_revision: entity.detector_revision,
                };
                let (ph, entry) = entry_from_entity(&ref_entity, &derived.suffix);
                vault.bind(ph, entry)?;
                derived.placeholder
            }
            kind => {
                let derived = TokenDeriver::derive(keys, token_scope, kind, &entity.normalized);
                // Secret（键名规则命中的密码/令牌/密钥）只登记摘要：原值不驻留，
                // 因而任何恢复路径都不可能还原，不依赖调用方记得传 deny_secrets。
                let (ph, entry) = if kind == EntityType::Secret {
                    entry_from_entity_sealed(entity, &derived.suffix, keys)
                } else {
                    entry_from_entity(entity, &derived.suffix)
                };
                vault.bind(ph, entry)?;
                if entity.from_number_literal {
                    // JSON 数字字面量 -> 带引号的字符串占位（恢复时按原类型回转）
                    format!("\"{}\"", derived.placeholder)
                } else {
                    derived.placeholder
                }
            }
        };
        patches.push(MaskPatch {
            start: item.src_start,
            end: item.src_end,
            replacement: replacement.clone(),
        });
        out.push_str(&replacement);
        cursor = item.src_end;
    }
    out.push_str(&src[cursor..]);
    Ok((out, patches))
}

/// 解析端口：proxy 按输出目标构造（选 vault、执行类策略与拒绝逻辑）。
pub trait ResolveView {
    /// Ok(None) 表示未知 token，由本模块转 VaultMiss；Err 直接上抛。
    fn resolve(&self, placeholder: &str) -> Result<Option<ResolvedText>, MaskError>;
}

#[derive(Debug, Clone)]
pub struct ResolvedText {
    pub value: Vec<u8>,
    /// 原值为 JSON 数字字面量：恢复时剥掉包裹占位符的一对引号
    pub unquote_if_wrapped: bool,
    /// sealed 条目（vault 只有摘要）：任何文本恢复都必须拒绝，绝不以空串代偿
    pub sealed: bool,
}

/// sealed 条目的统一拒绝：不给值、不给空串，失败关闭。
fn deny_sealed() -> MaskError {
    MaskError::CredentialPolicyDenied {
        reason: SEALED_DENIED_REASON,
    }
}

/// 一次成型文本回填，同时返回同坐标补丁表（proxy 用补丁把恢复映射回 raw span）。
/// 不做数字剥引号——结构化参数恢复按 vault 条目自决，文本层恢复值即原值。
pub fn rehydrate_patches(
    src: &str,
    resolver: &dyn ResolveView,
) -> Result<(String, Vec<MaskPatch>), MaskError> {
    let found = find_placeholders(src);
    if found.is_empty() {
        return Ok((src.to_string(), Vec::new()));
    }
    let mut out = String::with_capacity(src.len());
    let mut patches = Vec::new();
    let mut cursor = 0usize;
    let mut last_end = 0usize;
    for (s, e, _kind, _suffix) in found {
        if s < last_end {
            return Err(MaskError::MalformedRequest {
                reason: "overlapping placeholders",
            });
        }
        out.push_str(&src[cursor..s]);
        let ph = &src[s..e];
        let r = resolver.resolve(ph)?.ok_or_else(|| MaskError::VaultMiss {
            token: ph.to_string(),
        })?;
        if r.sealed {
            return Err(deny_sealed());
        }
        let repl = String::from_utf8_lossy(&r.value).into_owned();
        patches.push(MaskPatch {
            start: s,
            end: e,
            replacement: repl.clone(),
        });
        out.push_str(&repl);
        cursor = e;
        last_end = e;
    }
    out.push_str(&src[cursor..]);
    Ok((out, patches))
}

/// 一次成型文本回填；任一 token 失败则整体 Err（失败关闭）。
pub fn rehydrate(src: &str, resolver: &dyn ResolveView) -> Result<String, MaskError> {
    let found = find_placeholders(src);
    if found.is_empty() {
        return Ok(src.to_string());
    }
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    let mut last_end = 0usize;
    for (s, e, _kind, _suffix) in found {
        if s < last_end {
            return Err(MaskError::MalformedRequest {
                reason: "overlapping placeholders",
            });
        }
        out.push_str(&src[cursor..s]);
        let ph = &src[s..e];
        let r = resolver.resolve(ph)?.ok_or_else(|| MaskError::VaultMiss {
            token: ph.to_string(),
        })?;
        if r.sealed {
            return Err(deny_sealed());
        }
        if r.unquote_if_wrapped && out.ends_with('"') && src.as_bytes().get(e) == Some(&b'"') {
            out.pop();
            out.push_str(&String::from_utf8_lossy(&r.value));
            cursor = e + 1;
            last_end = e + 1;
            continue;
        }
        out.push_str(&String::from_utf8_lossy(&r.value));
        cursor = e;
        last_end = e;
    }
    out.push_str(&src[cursor..]);
    Ok(out)
}

/// 流式有界缓冲回填器。
pub struct StreamingRehydrator<'a, R: ResolveView> {
    buf: String,
    resolver: &'a R,
}

impl<'a, R: ResolveView> StreamingRehydrator<'a, R> {
    pub fn new(resolver: &'a R) -> Self {
        Self {
            buf: String::new(),
            resolver,
        }
    }

    /// 喂入一个片段，返回立即可发出的文本（可能为空）。
    pub fn push(&mut self, chunk: &str) -> Result<String, MaskError> {
        self.buf.push_str(chunk);
        self.flush(false)
    }

    /// 流结束：残余必须为空或全为完整 token；存在未闭合候选则失败关闭。
    pub fn finish(mut self) -> Result<String, MaskError> {
        if dangling_start(&self.buf, true).is_some() {
            return Err(MaskError::VaultMiss {
                token: "<incomplete-placeholder-at-stream-end>".into(),
            });
        }
        self.flush_tail()
    }

    fn flush_tail(&mut self) -> Result<String, MaskError> {
        self.flush(false)
    }

    fn flush(&mut self, at_eof: bool) -> Result<String, MaskError> {
        let _ = at_eof;
        let keep_from = match dangling_start(&self.buf, false) {
            Some(pos) => pos,
            None => self.buf.len(),
        };
        if keep_from == 0 {
            return Ok(String::new());
        }
        let mut end = keep_from;
        while end > 0 && !self.buf.is_char_boundary(end) {
            end -= 1;
        }
        let head = self.buf[..end].to_string();
        self.buf.drain(..end);
        rehydrate_head(&head, self.resolver)
    }
}

/// 是否存在未闭合占位符候选。以"尾部能否作为合法模板前缀"判定，
/// 保证单 '[' 也能被保留（否则逐字符流出令 token 永不闭合）。
pub(crate) fn dangling_start(buf: &str, at_eof: bool) -> Option<usize> {
    let bytes = buf.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let search_from = buf.len().saturating_sub(PLACEHOLDER_WINDOW + 1);
    let mut i = search_from;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let tail = &bytes[i..];
            // 已闭合的完整 token：跳过
            if find_valid_end(bytes, i).is_some() {
                i = find_valid_end(bytes, i).unwrap();
                continue;
            }
            if could_be_placeholder(tail) {
                if at_eof {
                    return Some(i);
                }
                // 候选超出模板最大长度仍无法闭合 -> 不是候选
                if tail.len() <= PLACEHOLDER_WINDOW {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// 从 open 起找 ']]' 且内容合法，返回结束位置。
fn find_valid_end(bytes: &[u8], from: usize) -> Option<usize> {
    let p = br"[[MASK:";
    if bytes.len() - from < p.len() || &bytes[from..from + p.len()] != p {
        return None;
    }
    let mut j = from + p.len();
    while j + 1 < bytes.len() && j - from <= PLACEHOLDER_WINDOW {
        if bytes[j] == b']' && bytes[j + 1] == b']' {
            let inner = std::str::from_utf8(&bytes[from + p.len()..j]).ok()?;
            if valid_inner(inner) {
                return Some(j + 2);
            }
            return None;
        }
        j += 1;
    }
    None
}

/// tail 是否可能在不追加任何现有字节的改动下、仅靠后续字符合法闭合。
fn could_be_placeholder(tail: &[u8]) -> bool {
    const P: &[u8] = b"[[MASK:";
    const TAILS: &[&str] = &[
        "PHONE:",
        "IDCARD:",
        "BANKCARD:",
        "EMAIL:",
        "NAME:",
        "GENERIC:",
        "CRED:",
        "REF:",
        "NUM:",
        "SECRET:",
        "MRN:",
        "VISIT_NO:",
    ];
    let k = tail.len().min(P.len());
    if P[..k] != tail[..k] {
        return false;
    }
    if tail.len() <= P.len() {
        return true;
    }
    let rest = &tail[P.len()..];
    for t in TAILS {
        let tb = t.as_bytes();
        if rest.len() <= tb.len() {
            if tb.starts_with(rest) {
                return true;
            }
            continue;
        }
        if &rest[..tb.len()] != tb {
            continue;
        }
        let suf = &rest[tb.len()..];
        // 合法延续：≤8 个 Base32，或满 8 后接 "]"/"]]"
        if suf.len() > TOKEN_TOTAL {
            continue;
        }
        let mut ok = true;
        for (idx, &c) in suf.iter().enumerate() {
            if idx < 8 {
                if !(c as char).is_ascii_uppercase() && !matches!(c, b'2'..=b'7') {
                    ok = false;
                    break;
                }
            } else if idx == 8 {
                if c != b']' {
                    ok = false;
                    break;
                }
            } else if idx == 9 && c != b']' {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

const TOKEN_TOTAL: usize = 10; // 8 token chars + "]]"

fn valid_inner(inner: &str) -> bool {
    let Some((tag, suffix)) = inner.split_once(':') else {
        return false;
    };
    let ok_tag = matches!(
        tag,
        "PHONE"
            | "IDCARD"
            | "BANKCARD"
            | "EMAIL"
            | "NAME"
            | "GENERIC"
            | "CRED"
            | "REF"
            | "NUM"
            | "SECRET"
            | "MRN"
            | "VISIT_NO"
    );
    ok_tag && suffix.len() == 8 && suffix.chars().all(is_base32_char)
}

/// head 段内只含完整 token 的恢复。
fn rehydrate_head(head: &str, resolver: &dyn ResolveView) -> Result<String, MaskError> {
    let found = find_placeholders(head);
    if found.is_empty() {
        return Ok(head.to_string());
    }
    let mut out = String::with_capacity(head.len());
    let mut cursor = 0usize;
    for (s, e, _, _) in found {
        out.push_str(&head[cursor..s]);
        let ph = &head[s..e];
        let r = resolver.resolve(ph)?.ok_or_else(|| MaskError::VaultMiss {
            token: ph.to_string(),
        })?;
        if r.sealed {
            return Err(deny_sealed());
        }
        if r.unquote_if_wrapped && out.ends_with('"') && head.as_bytes().get(e) == Some(&b'"') {
            out.pop();
            out.push_str(&String::from_utf8_lossy(&r.value));
            cursor = e + 1;
            continue;
        }
        out.push_str(&String::from_utf8_lossy(&r.value));
        cursor = e;
    }
    out.push_str(&head[cursor..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;

    struct FixedVaultResolver<'a>(&'a Vault);
    impl ResolveView for FixedVaultResolver<'_> {
        fn resolve(&self, placeholder: &str) -> Result<Option<ResolvedText>, MaskError> {
            Ok(self.0.resolve(placeholder).map(|r| ResolvedText {
                value: r.value,
                unquote_if_wrapped: r.json_number_literal,
                sealed: r.sealed,
            }))
        }
    }

    fn phone_entity() -> Entity {
        Entity {
            kind: EntityType::Phone,
            decoded_start: 6,
            decoded_end: 17,
            raw: b"13800138000".to_vec(),
            normalized: b"13800138000".to_vec(),
            from_number_literal: false,
            detector_revision: 1,
        }
    }

    #[test]
    fn mask_then_rehydrate_roundtrip() {
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        // "电话" 占 6 个字节，号码在 [6,17)
        let items = vec![MaskItemWire {
            entity: phone_entity(),
            src_start: 6,
            src_end: 17,
        }];
        let (masked, _pmask) = mask(
            "电话13800138000。",
            items,
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        assert!(
            masked.starts_with("电话[[MASK:PHONE:") && masked.ends_with("]]。"),
            "masked={masked}"
        );
        let restored = rehydrate(&masked, &FixedVaultResolver(&vault)).unwrap();
        assert_eq!(restored, "电话13800138000。");
    }

    #[test]
    fn mask_is_idempotent_over_output() {
        // mask(mask(x)) == mask(x)：第二次无实体命中 -> 逐字节不变
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let items = vec![MaskItemWire {
            entity: phone_entity(),
            src_start: 6,
            src_end: 17,
        }];
        let (first, _pf1) = mask(
            "电话13800138000。",
            items.clone(),
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        let (again, _pf2) =
            mask(&first, vec![], &keys, &scope, &mut vault, &NoCredentials).unwrap();
        assert_eq!(first, again);
    }

    #[test]
    fn streaming_reassembles_byte_split_token() {
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let items = vec![MaskItemWire {
            entity: phone_entity(),
            src_start: 0,
            src_end: 11,
        }];
        let (masked, _pmask) = mask(
            "13800138000",
            items,
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        let resolver = FixedVaultResolver(&vault);
        let mut st = StreamingRehydrator::new(&resolver);
        let mut out = String::new();
        for ch in masked.chars() {
            out.push_str(&st.push(&ch.to_string()).unwrap());
        }
        out.push_str(&st.finish().unwrap());
        assert_eq!(out, "13800138000");
    }

    #[test]
    fn streaming_three_chunk_split() {
        // 跨三个 chunk 的占位符（tasks 2.4 场景）
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let items = vec![MaskItemWire {
            entity: phone_entity(),
            src_start: 0,
            src_end: 11,
        }];
        let (masked, _pmask) = mask(
            "13800138000",
            items,
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        let resolver = FixedVaultResolver(&vault);
        let mut st = StreamingRehydrator::new(&resolver);
        let mut out = String::new();
        for piece in masked.as_bytes().chunks(7) {
            out.push_str(&st.push(std::str::from_utf8(piece).unwrap()).unwrap());
        }
        out.push_str(&st.finish().unwrap());
        assert_eq!(out, "13800138000");
    }

    #[test]
    fn streaming_residue_at_eof_is_vault_miss() {
        let vault = Vault::new_request("r1");
        let resolver = FixedVaultResolver(&vault);
        let mut st = StreamingRehydrator::new(&resolver);
        st.push("结尾[[MASK:PHONE:ABCD").unwrap();
        let err = st.finish().unwrap_err();
        assert!(matches!(err, MaskError::VaultMiss { .. }));
    }

    #[test]
    fn unknown_token_vault_miss() {
        let vault = Vault::new_request("r1");
        let resolver = FixedVaultResolver(&vault);
        let err = rehydrate("值[[MASK:PHONE:QQQQQQQQ]]结束", &resolver).unwrap_err();
        assert!(matches!(err, MaskError::VaultMiss { .. }));
    }

    #[test]
    fn unregistered_credential_blocked() {
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let ent = Entity {
            kind: EntityType::Credential,
            decoded_start: 0,
            decoded_end: 8,
            raw: b"AKIOSYN001".to_vec(),
            normalized: b"AKIOSYN001".to_vec(),
            from_number_literal: false,
            detector_revision: 1,
        };
        let out = mask(
            "AKIOSYN001",
            vec![MaskItemWire {
                entity: ent,
                src_start: 0,
                src_end: 8,
            }],
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        );
        assert!(matches!(out, Err(MaskError::UnregisteredCredential { .. })));
    }

    #[test]
    fn registered_credential_becomes_stable_ref() {
        struct Hook;
        impl CredentialHook for Hook {
            fn lookup_registered(&self, raw: &[u8]) -> Option<String> {
                (raw == b"sk-syn-real").then(|| "cred/t1/stripe".to_string())
            }
        }
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let ent = Entity {
            kind: EntityType::Credential,
            decoded_start: 0,
            decoded_end: 11,
            raw: b"sk-syn-real".to_vec(),
            normalized: b"sk-syn-real".to_vec(),
            from_number_literal: false,
            detector_revision: 1,
        };
        let (out, _pmask) = mask(
            "sk-syn-real",
            vec![MaskItemWire {
                entity: ent,
                src_start: 0,
                src_end: 11,
            }],
            &keys,
            &scope,
            &mut vault,
            &Hook,
        )
        .unwrap();
        assert!(out.starts_with("[[MASK:REF:"));
        // REF token 解析出的是引用标签，不是原始秘密
        let resolved = vault.resolve(&out);
        assert!(resolved.is_some());
        assert_eq!(resolved.unwrap().value, b"cred/t1/stripe");
    }

    #[test]
    fn plain_text_between_tokens_and_miss_atomicity() {
        // 多 token 中一个未知：整体 Err，不交付部分恢复
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let items = vec![MaskItemWire {
            entity: phone_entity(),
            src_start: 0,
            src_end: 11,
        }];
        let (masked, _pmask) = mask(
            "13800138000",
            items,
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        let combined = format!("{masked}和[[MASK:EMAIL:AAAAAAAA]]");
        let resolver = FixedVaultResolver(&vault);
        let err = rehydrate(&combined, &resolver).unwrap_err();
        assert!(matches!(err, MaskError::VaultMiss { .. }));
    }

    #[test]
    fn errors_and_debug_outputs_never_leak_secrets() {
        // 2.5：所有错误 Display / token 标签 / 冲突消息中都不得出现 fixtures 原值
        let keys = KeyRing::new(b"unit");
        let scope = TokenScope::new("t", "c", "l0v1");
        let mut vault = Vault::new_request("r1");
        let secret = "19900001111";
        let ent = Entity {
            kind: EntityType::Phone,
            decoded_start: 0,
            decoded_end: secret.len(),
            raw: secret.as_bytes().to_vec(),
            normalized: secret.as_bytes().to_vec(),
            from_number_literal: false,
            detector_revision: 1,
        };
        let (masked, _pmask) = mask(
            secret,
            vec![MaskItemWire {
                entity: ent.clone(),
                src_start: 0,
                src_end: secret.len(),
            }],
            &keys,
            &scope,
            &mut vault,
            &NoCredentials,
        )
        .unwrap();
        // 错误路径：vault_miss（未知 token）与 mapping_collision（冲突 token）
        let e1 = rehydrate("[[MASK:PHONE:QQQQQQQQ]]", &FixedVaultResolver(&vault)).unwrap_err();
        let e2 = {
            let mut v2 = Vault::new_request("r2");
            let mut other = crate::vault::VaultEntry {
                entity_type: EntityType::Phone,
                normalized: b"19900009999".to_vec(),
                raw: zeroize::Zeroizing::new(secret.as_bytes().to_vec()),
                json_number_literal: false,
                sealed: false,
            };
            // 制造同 token 不同归一化值的碰撞
            v2.bind(masked.clone(), other.clone()).unwrap();
            other.normalized = secret.as_bytes().to_vec();
            v2.bind(masked, other).unwrap_err()
        };
        for (label, err) in [("vault_miss", &e1), ("collision", &e2)] {
            let shown = format!("{err}");
            let debugged = format!("{err:?}");
            let code = err.code();
            for s in [shown.as_str(), debugged.as_str(), code] {
                assert!(!s.contains(secret), "{label} 输出泄露原值: {s}");
            }
        }
    }
}
