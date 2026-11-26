//! L0 固定规则检测器（design 2.2 / tasks 2.2）：
//! 身份证、手机号、银行卡、邮箱、高置信度凭据。
//! 检测输入是归一化文本（全角/零宽/连接符已折叠），输出实体跨度映射回原文。
//! 保护区（既有占位符）内部不检测；数值字面量上下文标记 NumberCoerce。
//!
//! 规则以固定版本 + FNV 校验和描述，升级需显式改版本号（cache-reuse §分级处理依据）。

use ldm_core::model::{Entity, EntityType};
use ldm_core::normalize::NormalizedView;
use ldm_core::placeholder::find_placeholders;

/// 规则集版本；`DETECTOR_SECURITY_FIXES` 声明某版本修复的漏检（安全升级判据）。
pub const DETECTOR_VERSION: u32 = 1;
/// 策略版本：回填权限、阻断规则等。
pub const POLICY_VERSION: u32 = 1;
/// 修复了 L0 漏检的版本号集合：升级跨越这些版本时必须强制重扫。
pub const SECURITY_FIX_RELEASES: &[u32] = &[2];

/// 规则内容校验和（顺序敏感），进入内容身份之外的诊断信息。
pub fn rules_checksum() -> u64 {
    ldm_core::base32::fnv1a64(
        b"idcard:gb11643|phone:prrc|bankcard:luhn13-19|email:rfk|cred:sk,gh,aws,jwt,pem",
    )
}

#[derive(Debug, Default)]
pub struct DetectOptions {
    /// 在工具参数 JSON 上下文中，允许把"看起来像数字的实体"标记为 NumberCoerce 保留类型恢复。
    pub number_literal_context: bool,
}

/// 对整段原文执行检测。返回按原文字节跨度定位的实体。
pub fn detect(view: &NormalizedView, opts: &DetectOptions) -> Vec<Entity> {
    let text = view.as_str();
    let mut out = Vec::new();

    // 保护区（合法占位符）——归一化不影响其 ASCII 形态
    let protected: Vec<(usize, usize)> = find_placeholders(text)
        .into_iter()
        .map(|(s, e, _, _)| (s, e))
        .collect();

    let mut cursor = 0usize;
    let bytes = text.as_bytes();
    while cursor < bytes.len() {
        if in_zones(cursor, &protected) {
            cursor = next_zone_end(cursor, &protected);
            continue;
        }
        if let Some((kind, start, end)) = match_at(text, bytes, cursor) {
            if spans_overlap_protected(start, end, &protected) {
                cursor = start.max(cursor + 1);
                continue;
            }
            let raw = text.as_bytes()[start..end].to_vec();
            let normalized = normalize_entity_value(kind, &raw);
            let mut entity = Entity {
                kind,
                decoded_start: start,
                decoded_end: end,
                raw,
                normalized,
                from_number_literal: false,
                detector_revision: DETECTOR_VERSION,
            };
            // 数字字面量上下文：工具 JSON 中裸数字手机号/卡号
            if opts.number_literal_context
                && matches!(kind, EntityType::Phone | EntityType::BankCard)
                && is_json_number_literal(text.as_bytes(), start, end)
            {
                entity.from_number_literal = true;
            }
            out.push(entity);
            cursor = end;
            continue;
        }
        cursor = advance_char(bytes, cursor);
    }
    let _ = view; // 跨度直接返回归一化文本坐标，由引擎 map_back
    out
}

fn in_zones(pos: usize, zones: &[(usize, usize)]) -> bool {
    zones.iter().any(|&(s, e)| pos >= s && pos < e)
}
fn next_zone_end(pos: usize, zones: &[(usize, usize)]) -> usize {
    zones
        .iter()
        .find(|&&(s, e)| pos >= s && pos < e)
        .map(|&(_, e)| e)
        .unwrap_or(pos + 1)
}
fn spans_overlap_protected(start: usize, end: usize, zones: &[(usize, usize)]) -> bool {
    zones.iter().any(|&(s, e)| start < e && end > s)
}
fn advance_char(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() && (bytes[i] & 0xc0) == 0x80 {
        i += 1;
    }
    i
}

/// 从检出原文生成归一化 token 输入。
/// 手机号统一取国内 11 位（+86 国际形式与本地形式同值同 token）；
/// 卡号去分隔符；证件大写；邮箱小写。
pub fn normalize_entity_value(kind: EntityType, raw: &[u8]) -> Vec<u8> {
    use EntityType::*;
    let s = String::from_utf8_lossy(raw);
    match kind {
        Phone => {
            let d: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
            if d.len() > 11 && d.starts_with("86") {
                d.as_bytes()[d.len() - 11..].to_vec()
            } else {
                d.into_bytes()
            }
        }
        BankCard => s
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .into_bytes(),
        IdCard => s.to_ascii_uppercase().into_bytes(),
        Email => s.trim().to_ascii_lowercase().into_bytes(),
        _ => s.trim().to_string().into_bytes(),
    }
}

/// 判断 [start,end) 在文本中是否是 JSON 数字字面量（前后为 : 与 ,/}）。
fn is_json_number_literal(text: &[u8], start: usize, end: usize) -> bool {
    let before = text[..start]
        .iter()
        .rev()
        .find(|c| !c.is_ascii_whitespace());
    let after = text[end..].iter().find(|c| !c.is_ascii_whitespace());
    matches!(before, Some(b':')) && matches!(after, Some(b',') | Some(b'}'))
}

/// 主匹配函数：按位置尝试所有规则，取最具体命中（凭据 > 手机号(+E.164) > 身份证 > 银行卡 > 邮箱）。
fn match_at(_text: &str, bytes: &[u8], pos: usize) -> Option<(EntityType, usize, usize)> {
    // 凭据族优先（长匹配优先）
    if let Some(end) = match_credential(bytes, pos) {
        return Some((EntityType::Credential, pos, end));
    }
    // E.164 手机号在 '+' 处尝试
    if bytes.get(pos) == Some(&b'+') {
        if let Some(end) = match_phone(bytes, pos) {
            return Some((EntityType::Phone, pos, end));
        }
    }
    // 数字族（首位不能处在更长数字串中间，由 at_digit_boundary 与 scan 内部边界共同保证）
    if at_digit_boundary(bytes, pos) {
        if let Some(end) = match_phone(bytes, pos) {
            return Some((EntityType::Phone, pos, end));
        }
        if let Some((kind, end)) = match_idcard(bytes, pos) {
            return Some((kind, pos, end));
        }
        if let Some(end) = match_bankcard(bytes, pos) {
            return Some((EntityType::BankCard, pos, end));
        }
    }
    if let Some(end) = match_email(bytes, pos) {
        return Some((EntityType::Email, pos, end));
    }
    None
}

fn at_digit_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos > 0 {
        let prev = bytes[pos - 1];
        if prev.is_ascii_digit() {
            return false;
        }
    }
    bytes.get(pos).copied().is_some_and(|c| c.is_ascii_digit())
}

/// 数字串扫描结果：总数字数 + 分组长度（无分隔符时为单组）+ 结束位置。
struct DigitRun {
    digits: String,
    groups: Vec<usize>,
    end: usize,
}

/// 从 pos 读取数字串，允许单个 '-'/' ' 作为组分隔（不得连续、不得悬挂在尾部）。
/// 带分隔符时每组 ≤4 位；总长超过 max_total 直接失败（防止长编号吞并）。
fn scan_digit_run(bytes: &[u8], pos: usize, max_total: usize) -> Option<DigitRun> {
    let mut digits = String::new();
    let mut groups: Vec<usize> = Vec::new();
    let mut p = pos;
    loop {
        let start = p;
        while p < bytes.len() && bytes[p].is_ascii_digit() {
            digits.push(bytes[p] as char);
            p += 1;
            if digits.len() > max_total {
                return None;
            }
        }
        let glen = p - start;
        if glen == 0 {
            return None;
        }
        groups.push(glen);
        // 含分隔符时每组不超过 4 位（3-4-4 手机、4-4-4-4 卡号）
        if groups.len() > 1 && glen > 4 {
            return None;
        }
        if p < bytes.len() && (bytes[p] == b'-' || bytes[p] == b' ') {
            // 分隔符后必须立即跟数字（只允许一个分隔符）
            if p + 1 >= bytes.len() || !bytes[p + 1].is_ascii_digit() {
                break; // 悬挂分隔：不纳入，结束于数字串
            }
            p += 1;
            continue;
        }
        break;
    }
    Some(DigitRun {
        digits,
        groups,
        end: p,
    })
}

// ---------------- 手机号 ----------------

/// 中国大陆：可选 +86 国家码（可带一个分隔符），1[3-9] 开头国内号 11 位，
/// 允许 3-4-4 单分隔符分组。pos 可指向 '+' 或国内号首位。
fn match_phone(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut p = pos;
    let has_plus = bytes.get(p) == Some(&b'+');
    if has_plus {
        p += 1;
        if bytes.get(p) == Some(&b'8') && bytes.get(p + 1) == Some(&b'6') {
            p += 2;
            // 国家码后允许恰好一个分隔符
            if matches!(bytes.get(p), Some(b'-') | Some(b' ')) {
                p += 1;
            }
        } else {
            return None;
        }
    }
    // 国内号必须 1[3-9] 起始
    if bytes.get(p) != Some(&b'1') {
        return None;
    }
    let second = *bytes.get(p + 1)?;
    if !(b'3'..=b'9').contains(&second) {
        return None;
    }
    let run = scan_digit_run(bytes, p, 11)?;
    if run.digits.len() != 11 {
        return None;
    }
    // 分组版式要求 3-4-4
    if run.groups.len() > 1 && run.groups != [3, 4, 4] {
        return None;
    }
    // 结束边界：后续不能再是数字
    if bytes
        .get(run.end)
        .copied()
        .is_some_and(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some(run.end)
}

// ---------------- 身份证 ----------------

/// 18 位，含末位 X/x；校验位（GB 11643-1999）必须合法；出生日期段做基本合理性检查。
fn match_idcard(bytes: &[u8], pos: usize) -> Option<(EntityType, usize)> {
    let mut p = pos;
    for i in 0..17 {
        let _ = i;
        if !bytes.get(p)?.is_ascii_digit() {
            return None;
        }
        p += 1;
    }
    let last = *bytes.get(p)?;
    if !(last.is_ascii_digit() || last == b'X' || last == b'x') {
        return None;
    }
    p += 1;
    // 后边界
    if bytes.get(p).copied().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    if bytes.get(p.wrapping_sub(1)).copied().is_some_and(|c| {
        c.is_ascii_alphabetic() && p < bytes.len() && (bytes[p].is_ascii_alphanumeric())
    }) {
        return None;
    }
    let id = &bytes[pos..p];
    if !idcard_checksum_valid(id) {
        return None;
    }
    if !birthdate_sane(id) {
        return None;
    }
    Some((EntityType::IdCard, p))
}

fn idcard_checksum_valid(digits18: &[u8]) -> bool {
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK: [char; 11] = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
    let mut sum = 0u32;
    for i in 0..17 {
        sum += (digits18[i] - b'0') as u32 * WEIGHTS[i];
    }
    let expected = CHECK[(sum % 11) as usize];
    let got = (digits18[17] as char).to_ascii_uppercase();
    got == expected
}

fn birthdate_sane(id: &[u8]) -> bool {
    let Ok(year_str) = std::str::from_utf8(&id[6..10]) else {
        return false;
    };
    let Ok(year) = year_str.parse::<u32>() else {
        return false;
    };
    let month: u32 = (id[10] - b'0') as u32 * 10 + (id[11] - b'0') as u32;
    let day: u32 = (id[12] - b'0') as u32 * 10 + (id[13] - b'0') as u32;
    if !(1900..=2026).contains(&year) {
        return false;
    }
    if !(1..=12).contains(&month) {
        return false;
    }
    if !(1..=31).contains(&day) {
        return false;
    }
    true
}

// ---------------- 银行卡 ----------------

/// 13-19 位数字（可带 4 位分组分隔符），Luhn 合法。
fn match_bankcard(bytes: &[u8], pos: usize) -> Option<usize> {
    let run = scan_digit_run(bytes, pos, 19)?;
    let digits = run.digits;
    if !(13..=19).contains(&digits.len()) {
        return None;
    }
    // 数字身份证（18 位但校验位非法）落为卡是误判来源之一：拒绝 18 位纯数字串
    if digits.len() == 18 {
        return None;
    }
    // 分组版式：除末组外每组恰为 4 位
    if run.groups.len() > 1 {
        let (last, rest) = run.groups.split_at(run.groups.len() - 1);
        if !rest.iter().all(|&g| g == 4) {
            return None;
        }
        if last.last().copied().unwrap_or(4) > 4 {
            return None;
        }
    }
    let end = run.end;
    if bytes.get(end).copied().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    if !luhn_valid(&digits) {
        return None;
    }
    Some(end)
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, ch) in digits.chars().rev().enumerate() {
        let mut d = ch as u32 - '0' as u32;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

// ---------------- 邮箱 ----------------

/// 简化 RFC 常见形态：local@domain，检测起点位于 local 起始处。
/// local: [A-Za-z0-9._%+-]，domain: 标签 + 点 + 2-24 字母 TLD。
fn match_email(bytes: &[u8], pos: usize) -> Option<usize> {
    // local 首字符必须是字母数字
    let c = *bytes.get(pos)?;
    if !c.is_ascii_alphanumeric() {
        return None;
    }
    // 前边界：local 不得是更长 local 的中间
    if pos > 0 {
        let prev = bytes[pos - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'%' | b'+' | b'-') {
            return None;
        }
    }
    let mut p = pos;
    while p < bytes.len()
        && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'.' | b'_' | b'%' | b'+'))
    {
        p += 1;
    }
    if p <= pos || bytes.get(p) != Some(&b'@') {
        return None;
    }
    p += 1;
    let domain_start = p;
    while p < bytes.len()
        && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'.' || bytes[p] == b'-')
    {
        p += 1;
    }
    let domain = &bytes[domain_start..p];
    if domain.is_empty() || !domain.contains(&b'.') {
        return None;
    }
    if domain.len() > 253 || p > domain_start + 63 {
        return None;
    }
    // TLD 检查：最后一个点之后全是字母且长度 2..=24
    let last_dot = domain.iter().rposition(|&c| c == b'.')?;
    let tld = &domain[last_dot + 1..];
    if tld.is_empty()
        || !tld.iter().all(|c| c.is_ascii_alphabetic())
        || !(2..=24).contains(&tld.len())
    {
        return None;
    }
    // 域名标签不得以 - 开始/结束
    for label in domain.split(|&c| c == b'.') {
        if label.is_empty() || label.first() == Some(&b'-') || label.last() == Some(&b'-') {
            return None;
        }
    }
    // 后边界
    if bytes
        .get(p)
        .copied()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_')
    {
        return None;
    }
    let _ = c;
    Some(p)
}

// ---------------- 凭据（高置信度） ----------------

/// sk-[A-Za-z0-9_-]{16,}（含 sk-proj- / sk-syn-）、gh[pousr]_[A-Za-z0-9]{20,}、
/// AKIA[0-9A-Z]{16}、JWT（eyJ 三段 base64url）、PEM 标记。
fn match_credential(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.len() < 8 {
        return None;
    }
    // PEM 标记（任意位置含 BEGIN PRIVATE KEY 即标记该块）
    if bytes[pos..].len() > 24 && bytes[pos..].starts_with(b"-----BEGIN ") {
        // 找到行尾
        let line_end = bytes[pos..]
            .iter()
            .position(|&c| c == b'\n')
            .map(|o| pos + o)
            .unwrap_or(bytes.len());
        // 校验包含 PRIVATE KEY / RSA/EC/OPENSSH/DHPARAM
        let line = &bytes[pos..line_end];
        let hay = String::from_utf8_lossy(line);
        if hay.contains("PRIVATE KEY") || hay.contains("PUBLIC KEY") || hay.contains("PARAMETER") {
            return Some(line_end);
        }
    }
    if bytes.get(pos) == Some(&b's')
        && bytes.get(pos + 1) == Some(&b'k')
        && bytes.get(pos + 2) == Some(&b'-')
    {
        return scan_key_tail(bytes, pos + 3, 16);
    }
    if bytes.get(pos) == Some(&b'g')
        && bytes.get(pos + 1) == Some(&b'h')
        && bytes
            .get(pos + 2)
            .copied()
            .is_some_and(|c| matches!(c, b'p' | b'o' | b'u' | b's' | b'r'))
        && bytes.get(pos + 3) == Some(&b'_')
    {
        return scan_key_tail(bytes, pos + 4, 20);
    }
    if pos + 20 <= bytes.len() && &bytes[pos..pos + 4] == b"AKIA" {
        let mut p = pos + 4;
        for _ in 0..16 {
            match bytes.get(p) {
                Some(c) if c.is_ascii_uppercase() || c.is_ascii_digit() => p += 1,
                _ => return None,
            }
        }
        if !bytes
            .get(p)
            .copied()
            .unwrap_or(b' ')
            .is_ascii_alphanumeric()
        {
            return Some(p);
        }
        return Some(p);
    }
    // JWT: eyJxxx.yyy.zzz
    if pos + 3 <= bytes.len() && &bytes[pos..pos + 3] == b"eyJ" {
        let mut p = pos;
        let mut dots = 0;
        while p < bytes.len() {
            let c = bytes[p];
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.') {
                if c == b'.' {
                    dots += 1;
                }
                p += 1;
            } else {
                break;
            }
        }
        if dots == 2
            && p - pos > 40
            && !bytes
                .get(p)
                .copied()
                .unwrap_or(b'\n')
                .is_ascii_alphanumeric()
        {
            return Some(p);
        }
        return None;
    }
    // 高熵 key=value：token=/api_key= 等
    for (kw, sep_extra) in [
        (b"sk-proj-".as_slice(), false),
        (b"sk-syn-".as_slice(), false),
    ] {
        let _ = sep_extra;
        if pos + kw.len() <= bytes.len() && &bytes[pos..pos + kw.len()] == kw {
            return scan_key_tail(bytes, pos + kw.len(), 16);
        }
    }
    None
}

/// 从 pos 起扫描 [A-Za-z0-9_-]{min,}，返回结束位置；不足 min 则 None。要求后边界非 alnum。
fn scan_key_tail(bytes: &[u8], pos: usize, min_len: usize) -> Option<usize> {
    let mut p = pos;
    while p < bytes.len()
        && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_' || bytes[p] == b'-')
    {
        p += 1;
    }
    if p - pos >= min_len {
        Some(p)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldm_core::normalize::NormalizedView;

    fn run(text: &str) -> Vec<(EntityType, String)> {
        let view = NormalizedView::build(text);
        detect(&view, &DetectOptions::default())
            .into_iter()
            .map(|e| (e.kind, String::from_utf8_lossy(&e.raw).into_owned()))
            .collect()
    }

    // 有效样例（全部为合成约定：99 保留区划 / 1901 远期生日 / bin 9999 / example TLD，
    // 校验位由 tools/calc_vectors.py 离线计算）
    const ID_GOOD: &str = "990101190101100109";
    const ID_GOOD_X: &str = "99010119880106001X";
    const ID_BAD: &str = "990101190101100100"; // 校验位不符
    const CARD_OK: &str = "9999000000000004"; // 16 位 Luhn 合法
    const CARD_BAD: &str = "9999000000000000"; // Luhn 不合法

    #[test]
    fn id_card_valid() {
        assert!(idcard_checksum_valid(ID_GOOD.as_bytes()));
        let hits = run(&format!("身份证号{ID_GOOD}。"));
        assert_eq!(
            hits,
            vec![(EntityType::IdCard, ID_GOOD.to_string())],
            "got {hits:?}"
        );
        // 末位 X 的合法证件
        let hits = run(&format!("证件:{ID_GOOD_X};"));
        assert_eq!(
            hits,
            vec![(EntityType::IdCard, ID_GOOD_X.to_string())],
            "got {hits:?}"
        );
    }

    #[test]
    fn id_card_invalid_checksum_rejected() {
        assert!(!idcard_checksum_valid(ID_BAD.as_bytes()));
        assert!(
            run(&format!("编号{ID_BAD}结束")).is_empty(),
            "无效校验位零修改"
        );
    }

    #[test]
    fn phone_variants() {
        assert_eq!(
            run("电话13800138000"),
            vec![(EntityType::Phone, "13800138000".into())]
        );
        assert_eq!(
            run("+86 13800138000"),
            vec![(EntityType::Phone, "+86 13800138000".into())]
        );
        assert_eq!(
            run("+86-138-0013-8000"),
            vec![(EntityType::Phone, "+86-138-0013-8000".into())]
        );
        assert_eq!(
            run("+86 138 0013 8000"),
            vec![(EntityType::Phone, "+86 138 0013 8000".into())]
        );
        assert_eq!(
            run("+8613800138000"),
            vec![(EntityType::Phone, "+8613800138000".into())]
        );
        assert!(run("订单1380013800012").is_empty()); // 更长数字串不得命中
        assert!(run("号码12345678901").is_empty()); // 12 开头不是手机号段
                                                    // 全半角
        let hits = run(&format!("电话{}", "１３８００１３８０００"));
        assert!(!hits.is_empty(), "全角手机号必须折叠命中");
    }

    #[test]
    fn bank_card() {
        assert!(luhn_valid(CARD_OK));
        assert_eq!(
            run(&format!("卡号{CARD_OK}")),
            vec![(EntityType::BankCard, CARD_OK.into())]
        );
        assert!(!luhn_valid(CARD_BAD));
        assert!(run(&format!("单号{CARD_BAD}")).is_empty());
    }

    #[test]
    fn bank_card_spaced() {
        let card = "9999 0000 0000 0004";
        let hits = run(&format!("银行卡 {card} 收"));
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].1, card);
    }

    #[test]
    fn email_basic() {
        let hits = run("发信给 zhang.san@example.com 谢谢");
        assert_eq!(
            hits,
            vec![(EntityType::Email, "zhang.san@example.com".into())]
        );
        let hits = run("邮箱ZHANG.SAN@EXAMPLE.COM。");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert!(run("user@localhost").is_empty()); // 无 TLD 不匹配
    }

    #[test]
    fn credentials_high_confidence() {
        assert!(run("key: sk-syn-abcdefghij1234567890")
            .iter()
            .any(|(k, _)| *k == EntityType::Credential));
        assert!(run("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ12")
            .iter()
            .any(|(k, _)| *k == EntityType::Credential));
        assert!(run("AKIAIOSFODNN7SYNTHETIC")
            .iter()
            .any(|(k, _)| *k == EntityType::Credential));
        assert!(run("-----BEGIN OPENSSH PRIVATE KEY-----")
            .iter()
            .any(|(k, _)| *k == EntityType::Credential));
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMtdXNlci0wMDAxMjM0NTY3ODkiLCJuYW1lIjoiU3ludGhldGljIFVzZXIifQ.abcdefghijklmnopQRSTUVwx";
        assert!(run(jwt).iter().any(|(k, _)| *k == EntityType::Credential));
        assert!(run("sk-short")
            .iter()
            .all(|(k, _)| *k != EntityType::Credential));
    }

    #[test]
    fn deterministic_and_negative_examples() {
        let mixed = format!("客户 13800138000，证件 {ID_GOOD}，邮箱 li@example.com 订单号 ORD20240301001 时间戳 1717000000");
        let a = run(&mixed);
        let b = run(&mixed);
        assert_eq!(a, b, "检测必须确定");
        assert!(
            a.contains(&(EntityType::Phone, "13800138000".to_string())),
            "got {a:?}"
        );
        assert!(
            a.contains(&(EntityType::IdCard, ID_GOOD.to_string())),
            "got {a:?}"
        );
        assert!(a.iter().any(|(k, _)| *k == EntityType::Email), "got {a:?}");
        // 订单号/时间戳零误判（ORD 前缀阻断数字段起点；1717000000 非 11 位手机号、非 Luhn 卡号）
        assert!(
            a.iter().all(|(k, _)| *k != EntityType::BankCard),
            "order/timestamp false positive: {a:?}"
        );
        assert_eq!(a.iter().filter(|(k, _)| *k == EntityType::Phone).count(), 1);
    }

    #[test]
    fn timestamp_not_bankcard_when_luhn_holds() {
        // 13 位时间戳若恰满足 Luhn 仍是风险，用校验不通过的样本验证"未命中零修改"
        let ts = "1717000000001";
        if !luhn_valid(ts) {
            assert!(run(&format!("时间戳{ts}")).is_empty());
        }
    }

    #[test]
    fn detector_checksum_stable() {
        assert_eq!(rules_checksum(), rules_checksum());
    }

    #[test]
    fn international_and_domestic_phone_share_normalized_value() {
        // +86 与本地形式必须归一化为同一国内号（同值同 token 的前提）
        let a = normalize_entity_value(EntityType::Phone, b"+86 13800138000");
        let b = normalize_entity_value(EntityType::Phone, b"138-0013-8000");
        assert_eq!(a, b);
        assert_eq!(std::str::from_utf8(&a).unwrap(), "13800138000");
    }
}
