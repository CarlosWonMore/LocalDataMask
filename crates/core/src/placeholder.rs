//! 占位符模板与保护区扫描（masking-core §幂等与占位符保护 / 2.4）。
//!
//! 模板：`[[MASK:<TYPE>:<8×Base32>]]`。所有已启用模板形成的合法占位符构成
//! 保护区，检测与替换都不得作用于其内部；长度上界固定，供流式有界缓冲判断。

use crate::base32::is_base32_char;
use crate::model::EntityType;

pub const PREFIX: &str = "[[MASK:";
pub const SUFFIX: &str = "]]";
pub const PLACEHOLDER_MAX_LEN: usize = PREFIX.len() + 8 + 1 + 8 + SUFFIX.len();
pub const TOKEN_SUFFIX_LEN: usize = 8;

const VALID_TYPE_TAGS: &[&str] = &[
    "PHONE", "IDCARD", "BANKCARD", "EMAIL", "NAME", "GENERIC", "CRED", "REF", "NUM", "SECRET",
    "MRN", "VISIT_NO",
];

/// 组装占位符字面文本。
pub fn format(entity: EntityType, suffix: &str) -> String {
    debug_assert_eq!(suffix.len(), TOKEN_SUFFIX_LEN);
    format!("{}{}:{}{}", PREFIX, entity.tag(), suffix, SUFFIX)
}

/// 校验整段文本是否恰为一个合法占位符。
pub fn parse(text: &str) -> Option<(EntityType, String)> {
    if !text.starts_with(PREFIX)
        || !text.ends_with(SUFFIX)
        || text.len() < PREFIX.len() + SUFFIX.len()
    {
        return None;
    }
    let inner = &text[PREFIX.len()..text.len() - SUFFIX.len()];
    let (tag, suffix) = inner.split_once(':')?;
    if !VALID_TYPE_TAGS.contains(&tag) {
        return None;
    }
    if suffix.len() != TOKEN_SUFFIX_LEN || !suffix.chars().all(is_base32_char) {
        return None;
    }
    let kind = match tag {
        "PHONE" => EntityType::Phone,
        "IDCARD" => EntityType::IdCard,
        "BANKCARD" => EntityType::BankCard,
        "EMAIL" => EntityType::Email,
        "NAME" => EntityType::Name,
        "GENERIC" => EntityType::Generic,
        "CRED" => EntityType::Credential,
        "REF" => EntityType::CredentialRefTag,
        "NUM" => EntityType::NumberCoerce,
        "SECRET" => EntityType::Secret,
        "MRN" => EntityType::Mrn,
        "VISIT_NO" => EntityType::VisitNo,
        _ => return None,
    };
    Some((kind, suffix.to_string()))
}

/// 扫描文本中所有完整合法占位符的字节区间（升序、不重叠）。
pub fn find_placeholders(text: &str) -> Vec<(usize, usize, EntityType, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + PREFIX.len() <= bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' && bytes[i..].starts_with(PREFIX.as_bytes()) {
            let search_from = i + PREFIX.len();
            let window_end = (i + PLACEHOLDER_MAX_LEN + 2).min(bytes.len());
            let mut closed = None;
            let mut j = search_from;
            while j + 1 < window_end {
                if bytes[j] == b']' && bytes[j + 1] == b']' {
                    closed = Some(j + 2);
                    break;
                }
                j += 1;
            }
            if let Some(end) = closed {
                if let Some((kind, suffix)) = parse(&text[i..end]) {
                    out.push((i, end, kind, suffix));
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// 尾部是否存在"未闭合的占位符前缀候选"（可能跨 chunk）。
/// 返回保留起点；None 表示尾部可安全整段发出。
pub fn dangling_prefix_start(tail: &str) -> Option<usize> {
    if tail.is_empty() {
        return None;
    }
    // 从尾部反向找可能的 '['；最多回看 PLACEHOLDER_MAX_LEN 个字节
    let bytes = tail.as_bytes();
    let start_floor = tail.len().saturating_sub(PLACEHOLDER_MAX_LEN + 4);
    for i in (start_floor..bytes.len()).rev() {
        if bytes[i] != b'[' || i + 1 >= bytes.len() || bytes[i + 1] != b'[' {
            continue;
        }
        if !tail[i..].starts_with(PREFIX)
            && !PREFIX.starts_with(&tail[i..tail.len().min(i + PREFIX.len())])
        {
            continue;
        }
        // 有占位符开头迹象，若尾部尚未见到 ']]' 则保留
        if !bytes[i..].windows(2).any(|w| w == b"]]") {
            return Some(i);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip() {
        let ph = format(EntityType::Phone, "ABC23456");
        let (kind, suffix) = parse(&ph).unwrap();
        assert_eq!(kind, EntityType::Phone);
        assert_eq!(suffix, "ABC23456");
        assert_eq!(ph, "[[MASK:PHONE:ABC23456]]");
    }

    #[test]
    fn rejects_bad_forms() {
        assert!(parse("[[MASK:PHONE:abc]].").is_none()); // 小写
        assert!(parse("[[MASK:PASSWORD:ABC23456]]").is_none()); // 非法类型
        assert!(parse("[[MASK:PHONE:ABC2345]]").is_none()); // 长度不足
        assert!(parse("[[MASK:PHONE:ABC23458]]").is_none()); // 长度超出
    }

    #[test]
    fn scan_multiple_adjacent() {
        let a = format(EntityType::Phone, "ABCDEFGH");
        let b = format(EntityType::Email, "ZZ234567");
        let text = format!("前{a}中{b}后");
        let found = find_placeholders(&text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].2, EntityType::Phone);
        assert_eq!(found[1].2, EntityType::Email);
    }

    #[test]
    fn keyed_tags_roundtrip() {
        // 新增类型标签必须同时进白名单与 parse 分支，format/parse 往返一致。
        for (kind, tag) in [
            (EntityType::Secret, "SECRET"),
            (EntityType::Mrn, "MRN"),
            (EntityType::VisitNo, "VISIT_NO"),
        ] {
            assert_eq!(kind.tag(), tag);
            let ph = format(kind, "ABCDEFGH");
            let (parsed, suffix) = parse(&ph).expect("新增标签必须能被 parse 还原");
            assert_eq!(parsed, kind);
            assert_eq!(suffix, "ABCDEFGH");
        }
    }

    #[test]
    fn visit_no_fits_placeholder_max_len() {
        // VISIT_NO 恰好 8 字符，占位符总长刚好等于上限，不得再加长。
        assert_eq!(EntityType::VisitNo.tag().len(), 8);
        let ph = "[[MASK:VISIT_NO:AAAAAAAA]]";
        assert_eq!(ph.len(), PLACEHOLDER_MAX_LEN);
        let (kind, suffix) = parse(ph).expect("8 字符标签的占位符必须可解析");
        assert_eq!(kind, EntityType::VisitNo);
        assert_eq!(suffix, "AAAAAAAA");
    }

    #[test]
    fn dangling_detects_partial() {
        assert_eq!(dangling_prefix_start("电话[[MASK:PHONE:ABCD"), Some(6));
        assert_eq!(dangling_prefix_start("普通文本"), None);
        assert_eq!(dangling_prefix_start("结束[[MASK:NAME:ABCD2345]]"), None);
    }
}
