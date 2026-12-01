//! L0 固定规则检测器（design 2.2 / tasks 2.2）：
//! 身份证、手机号、银行卡、邮箱、高置信度凭据，以及键名上下文规则（v2 起，
//! design §2：`"password": "x"`、`password=x`、`口令x` 按标签整值遮蔽）。
//! v3 起支持结构化成员入口 `detect_member`：调用方已知值边界并给出成员键时，
//! 键作为上下文参与判定（Anthropic `tool_use.input` 的对象成员形态）。
//! 检测输入是归一化文本（全角/零宽/连接符已折叠），输出实体跨度映射回原文。
//! 保护区（既有占位符）内部不检测；数值字面量上下文标记 NumberCoerce。
//!
//! 规则以固定版本 + FNV 校验和描述，升级需显式改版本号（cache-reuse §分级处理依据）。

use ldm_core::model::{Entity, EntityType};
use ldm_core::normalize::NormalizedView;
use ldm_core::placeholder::find_placeholders;

/// 规则集版本；`DETECTOR_SECURITY_FIXES` 声明某版本修复的漏检（安全升级判据）。
pub const DETECTOR_VERSION: u32 = 3;
/// 策略版本：回填权限、阻断规则等。
pub const POLICY_VERSION: u32 = 1;
/// 修复了 L0 漏检的版本号集合：升级跨越这些版本时必须强制重扫。
pub const SECURITY_FIX_RELEASES: &[u32] = &[2, 3];

/// 规则内容校验和（顺序敏感），进入内容身份之外的诊断信息。
pub fn rules_checksum() -> u64 {
    ldm_core::base32::fnv1a64(
        b"idcard:gb11643|phone:prrc|bankcard:luhn13-19|email:rfk|cred:sk,gh,aws,jwt,pem|keyed:secret,mrn,visitno|keyed-member:object-member-context",
    )
}

#[derive(Debug, Default)]
pub struct DetectOptions {
    /// 在工具参数 JSON 上下文中，允许把"看起来像数字的实体"标记为 NumberCoerce 保留类型恢复。
    pub number_literal_context: bool,
}

// ---------------- 键名上下文规则（add-keyed-context-rules，design §2） ----------------

/// 键名清单（design §2.3，v2 固定，不做运行时配置）。
/// 中文标签与英文键名同表：中文项在文本形态按原文前缀匹配，英文项经
/// `normalize_key_label` 归一化后精确匹配。
const KEYED_SECRET: &[&str] = &[
    "密码",
    "口令",
    "密钥",
    "秘钥",
    "私钥",
    "令牌",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "clientsecret",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "token",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "bearer",
    "authorization",
    "credential",
    "credentials",
];

const KEYED_MRN: &[&str] = &[
    "病历号",
    "病案号",
    "门诊号",
    "住院号",
    "mrn",
    "medicalrecordnumber",
    "patientid",
];

const KEYED_VISIT_NO: &[&str] = &[
    "就诊号",
    "就诊编号",
    "挂号号",
    "visitno",
    "visitid",
    "visitnumber",
    "encounterid",
];

/// 键名归一化（design §2.2）：去 `` ` `` `_` `-` `.` 与空格、转小写；
/// 只用于比较，输出不改写标签原文。中文标签依赖原文前缀匹配，
/// 因此 `密 码`（含空格的中文）不会命中清单，避免跨词误判。
pub fn normalize_key_label(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '`' | '_' | '-' | '.' | ' '))
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn keyed_kind(norm: &str) -> Option<EntityType> {
    if KEYED_SECRET.contains(&norm) {
        Some(EntityType::Secret)
    } else if KEYED_MRN.contains(&norm) {
        Some(EntityType::Mrn)
    } else if KEYED_VISIT_NO.contains(&norm) {
        Some(EntityType::VisitNo)
    } else {
        None
    }
}

/// 标签起点边界（design §2.4）：行首、空白、或非标识符字符。
/// `_` 算标识符字符，因此 `mypassword=` 不会从 `password` 处命中。
fn at_label_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

/// 中文标签原文前缀匹配（中文不做大小写与分隔符处理，design §2.2）。
/// 返回（类型，标签字节长度）；同位置多命中取最长。
fn zh_label_prefix_at(bytes: &[u8], pos: usize) -> Option<(EntityType, usize)> {
    let mut best: Option<(EntityType, usize)> = None;
    for (kind, list) in [
        (EntityType::Secret, KEYED_SECRET),
        (EntityType::Mrn, KEYED_MRN),
        (EntityType::VisitNo, KEYED_VISIT_NO),
    ] {
        for label in list {
            let lb = label.as_bytes();
            if lb.first().is_some_and(|&b| b < 0x80) {
                continue; // 英文标签走 run + 归一化路径
            }
            if bytes[pos..].starts_with(lb) && best.is_none_or(|(_, l)| lb.len() > l) {
                best = Some((kind, lb.len()));
            }
        }
    }
    best
}

/// 英文标签 run（design §2.2/§2.4）：字母开头的 `[A-Za-z0-9_\-\. ]` 连续段，
/// 允许 `api key` 这类含空白/分隔符写法，整体归一化后与清单精确比较。
fn en_label_run_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if !bytes.get(pos)?.is_ascii_alphabetic() {
        return None;
    }
    let mut p = pos;
    while p < bytes.len()
        && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'_' | b'-' | b'.' | b' '))
    {
        p += 1;
    }
    Some(p)
}

/// 文本形态值扫描（design §2.4）：`<label> <ws> [:=] <ws> <value>`。
/// 值字符集 `[A-Za-z0-9_-]`（存在分隔符时追加 `.` `@`），长度 ≥ 4，
/// 以空白/中文/其他符号为界；`true`/`false`/`null` 视为无信息字面量跳过。
/// 英文标签必须带分隔符（`require_sep`），中文标签分隔符可选。
fn scan_text_value(bytes: &[u8], after_label: usize, require_sep: bool) -> Option<(usize, usize)> {
    let mut p = after_label;
    while matches!(bytes.get(p), Some(b' ') | Some(b'\t')) {
        p += 1;
    }
    let mut has_sep = false;
    if matches!(bytes.get(p), Some(b':') | Some(b'=')) {
        has_sep = true;
        p += 1;
        while matches!(bytes.get(p), Some(b' ') | Some(b'\t')) {
            p += 1;
        }
    }
    if require_sep && !has_sep {
        return None;
    }
    let vs = p;
    while p < bytes.len() {
        let c = bytes[p];
        let ok = c.is_ascii_alphanumeric()
            || c == b'_'
            || c == b'-'
            || (has_sep && (c == b'.' || c == b'@'));
        if !ok {
            break;
        }
        p += 1;
    }
    if p - vs < 4 {
        return None;
    }
    // 值字符集是 ASCII 子集；from_utf8 仅防御性
    let v = std::str::from_utf8(&bytes[vs..p]).ok()?;
    if matches!(v, "true" | "false" | "null") {
        return None;
    }
    Some((vs, p))
}

/// 结构化形态（design §2.4）：`"key" <ws> : <ws> "value"` 或 `"key" <ws> : <ws> <number>`。
/// `pos` 必须指向键的开引号。值允许空串之外的任意字符串内容（JSON 字符串形态
/// 不设长度下限），空串与 `true`/`false`/`null`/对象/数组跳过。
/// 字符串值按转义感知扫描闭合引号（`\` 与其后一字节成对跳过），
/// 遮蔽完整内部区，绝不把跨度切在转义序列中间。
fn try_structured_at(bytes: &[u8], pos: usize) -> Option<(EntityType, usize, usize, bool)> {
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let mut p = pos + 1;
    while p < bytes.len() && bytes[p] != b'"' {
        p += 1;
    }
    if p >= bytes.len() {
        return None;
    }
    let key = std::str::from_utf8(&bytes[pos + 1..p]).ok()?;
    if key.is_empty() {
        return None;
    }
    let kind = keyed_kind(&normalize_key_label(key))?;
    p += 1;
    while matches!(bytes.get(p), Some(b' ') | Some(b'\t')) {
        p += 1;
    }
    if bytes.get(p) != Some(&b':') {
        return None;
    }
    p += 1;
    while matches!(bytes.get(p), Some(b' ') | Some(b'\t')) {
        p += 1;
    }
    match bytes.get(p) {
        Some(b'"') => {
            let mut q = p + 1;
            while q < bytes.len() {
                if bytes[q] == b'\\' {
                    q += 2;
                    continue;
                }
                if bytes[q] == b'"' {
                    break;
                }
                q += 1;
            }
            if bytes.get(q) != Some(&b'"') {
                return None;
            }
            let vs = p + 1;
            if q == vs {
                return None; // 空串：无信息，跳过
            }
            Some((kind, vs, q, false))
        }
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            // JSON 数字字面量：整值遮蔽，from_number_literal = true
            let mut q = p;
            if bytes[q] == b'-' {
                q += 1;
            }
            let ds = q;
            while q < bytes.len() && bytes[q].is_ascii_digit() {
                q += 1;
            }
            if q == ds {
                return None;
            }
            if bytes.get(q) == Some(&b'.') {
                q += 1;
                let fs = q;
                while q < bytes.len() && bytes[q].is_ascii_digit() {
                    q += 1;
                }
                if q == fs {
                    return None;
                }
            }
            if matches!(bytes.get(q), Some(b'e') | Some(b'E')) {
                let mut r = q + 1;
                if matches!(bytes.get(r), Some(b'+') | Some(b'-')) {
                    r += 1;
                }
                let es = r;
                while r < bytes.len() && bytes[r].is_ascii_digit() {
                    r += 1;
                }
                if r > es {
                    q = r;
                }
            }
            Some((kind, p, q, true))
        }
        _ => None,
    }
}

/// 键名值的类型裁定（派发方裁定，add-keyed-context-rules 批 D，见 tasks 实施记录）：
/// 容器命中决定**跨度与语义来源**，但当值本身**整体**匹配高置信度凭据形态
/// （sk-/ghp_/AKIA/JWT/PEM）时，类型让给更具体的凭据规则（CRED）——
/// `仓库令牌ghp_...` 的金标是 CRED，且凭据引用的恢复语义比一律 sealed 更精确。
/// 值形态没有自身语义时（口令syn-pw-001、病历号13800900000）维持容器类型。
fn classify_keyed_value(kind: EntityType, bytes: &[u8], vs: usize, ve: usize) -> EntityType {
    if kind != EntityType::Credential && match_credential(bytes, vs) == Some(ve) {
        return EntityType::Credential;
    }
    kind
}

/// 键名容器扫描（design §2.1/§2.4）：左到右、互不重叠，遮蔽跨度为值本身。
/// 返回 (类型, 值起点, 值终点, 是否 JSON 数字字面量)。
pub fn scan_keyed(text: &[u8]) -> Vec<(EntityType, usize, usize, bool)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        // 结构化形态：键必须被双引号包裹
        if text[i] == b'"' {
            if let Some((kind, vs, ve, num)) = try_structured_at(text, i) {
                let kind = classify_keyed_value(kind, text, vs, ve);
                out.push((kind, vs, ve, num));
                i = ve;
                continue;
            }
        }
        if at_label_boundary(text, i) {
            // 中文标签：分隔符可选（含无分隔符黏连）
            if let Some((kind, label_len)) = zh_label_prefix_at(text, i) {
                if let Some((vs, ve)) = scan_text_value(text, i + label_len, false) {
                    let kind = classify_keyed_value(kind, text, vs, ve);
                    out.push((kind, vs, ve, false));
                    i = ve;
                    continue;
                }
            }
            // 英文标签：必须带分隔符
            if let Some(run_end) = en_label_run_end(text, i) {
                let label = String::from_utf8_lossy(&text[i..run_end]);
                if let Some(kind) = keyed_kind(&normalize_key_label(&label)) {
                    if let Some((vs, ve)) = scan_text_value(text, run_end, true) {
                        let kind = classify_keyed_value(kind, text, vs, ve);
                        out.push((kind, vs, ve, false));
                        i = ve;
                        continue;
                    }
                }
            }
        }
        i = advance_char(text, i);
    }
    out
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

    // 键名容器（design §2.1）：容器优先于值形态规则。与保护区重叠的容器直接丢弃——
    // 占位符标签词 SECRET/MRN/VISIT_NO 本身在键名清单里，不丢弃会自匹配、破坏幂等。
    let keyed: Vec<(EntityType, usize, usize, bool)> = scan_keyed(text.as_bytes())
        .into_iter()
        .filter(|&(_, vs, ve, _)| !spans_overlap_protected(vs, ve, &protected))
        .collect();
    let keyed_zones: Vec<(usize, usize)> = keyed.iter().map(|&(_, vs, ve, _)| (vs, ve)).collect();

    let mut cursor = 0usize;
    let bytes = text.as_bytes();
    while cursor < bytes.len() {
        if in_zones(cursor, &protected) {
            cursor = next_zone_end(cursor, &protected);
            continue;
        }
        if let Some(&(kind, vs, ve, num)) = keyed
            .iter()
            .find(|&(_, vs, ve, _)| cursor >= *vs && cursor < *ve)
        {
            let raw = bytes[vs..ve].to_vec();
            let normalized = normalize_entity_value(kind, &raw);
            out.push(Entity {
                kind,
                decoded_start: vs,
                decoded_end: ve,
                raw,
                normalized,
                from_number_literal: num,
                detector_revision: DETECTOR_VERSION,
            });
            cursor = ve;
            continue;
        }
        if let Some((kind, start, end)) = match_at(text, bytes, cursor) {
            if spans_overlap_protected(start, end, &protected)
                || spans_overlap_protected(start, end, &keyed_zones)
            {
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
/// 卡号去分隔符；证件大写；邮箱小写；键名规则值 trim（Secret）或
/// trim + 大写（Mrn/VisitNo，design §2.5）。穷尽匹配，禁止 `_` 兜底掩盖新变体。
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
        Name | Generic | Credential | CredentialRefTag | NumberCoerce | Secret => {
            s.trim().to_string().into_bytes()
        }
        Mrn | VisitNo => s.trim().to_ascii_uppercase().into_bytes(),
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

/// 结构化成员入口（add-anthropic-input-object-keyed-rules，design D2）：调用方已知值边界并给出成员键。
///
/// 四分支，顺序即优先级：
/// 1. `key` 为 `None`：不是对象成员，委托 `detect()`（其余块形态逐字节不变）；
/// 2. 值已是合法占位符：返回空（幂等——占位符标签词本身在键名清单内，不短路会自匹配）；
/// 3. 归一化后的键命中清单：整值一个实体，跨度 = 整个值，类型经凭据形态让渡；
/// 4. 未命中：退回 `detect()` 按值形态规则检测。
///
/// 键只用于匹配，不进跨度、不进检测文本、不进 token 派生输入。
pub fn detect_member(
    view: &NormalizedView,
    key: Option<&str>,
    opts: &DetectOptions,
) -> Vec<Entity> {
    let Some(key) = key else {
        return detect(view, opts);
    };
    let text = view.as_str();
    if text.is_empty() || !find_placeholders(text).is_empty() {
        return Vec::new();
    }
    let Some(kind) = keyed_kind(&normalize_key_label(key)) else {
        return detect(view, opts);
    };
    // 无信息字面量与空串：与文本形态同判据，不产出实体、不改写
    if matches!(text, "" | "true" | "false" | "null") {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    // 数值字面量标记由调用方按块的 JSON 节点类型给出（pipeline 的 number_block）。
    // 检测器只看到孤立的值文本，无法也不应臆测它是否来自数字节点。
    vec![Entity {
        kind: classify_keyed_value(kind, bytes, 0, bytes.len()),
        decoded_start: 0,
        decoded_end: bytes.len(),
        normalized: normalize_entity_value(kind, bytes),
        raw: bytes.to_vec(),
        from_number_literal: false,
        detector_revision: DETECTOR_VERSION,
    }]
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

/// 键名上下文规则测试（tasks 1.1，K1–K12）。
/// 跨度均为归一化文本坐标；全角输入（K4）断言值原文而非绝对偏移。
#[cfg(test)]
mod keyed {
    use super::*;

    /// (类型, 原文值, 归一化值, 起点, 终点, 数字字面量标记)
    type Hit = (EntityType, String, String, usize, usize, bool);

    fn detect_full(text: &str) -> Vec<Hit> {
        let view = NormalizedView::build(text);
        detect(&view, &DetectOptions::default())
            .into_iter()
            .map(|e| {
                (
                    e.kind,
                    String::from_utf8_lossy(&e.raw).into_owned(),
                    String::from_utf8_lossy(&e.normalized).into_owned(),
                    e.decoded_start,
                    e.decoded_end,
                    e.from_number_literal,
                )
            })
            .collect()
    }

    fn span_of(text: &str, needle: &str) -> (usize, usize) {
        let s = text.find(needle).expect("needle 必须存在于输入");
        (s, s + needle.len())
    }

    #[test]
    fn k1_structured_string() {
        let text = r#"{"password":"hunter2"}"#;
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        let (kind, raw, normalized, s, e, num) = &hits[0];
        assert_eq!(*kind, EntityType::Secret);
        assert_eq!(raw, "hunter2");
        assert_eq!(normalized, "hunter2", "Secret 只 trim 不改大小写");
        assert_eq!(
            &text[*s..*e],
            "hunter2",
            "遮蔽跨度仅值本身，标签与引号不参与"
        );
        assert_eq!((*s, *e), span_of(text, "hunter2"));
        assert!(!num);
    }

    #[test]
    fn k2_structured_number() {
        let text = r#"{"password":123456}"#;
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        let (kind, raw, _, _, _, num) = &hits[0];
        assert_eq!(*kind, EntityType::Secret);
        assert_eq!(raw, "123456");
        assert!(*num, "结构化裸数字必须置 from_number_literal");
        // 非密码键的数字不受影响；MRN 的结构化数字同样置位
        let hits = detect_full(r#"{"mrn": 13800900000}"#);
        assert_eq!(
            hits,
            vec![(
                EntityType::Mrn,
                "13800900000".into(),
                "13800900000".into(),
                8,
                19,
                true
            )],
            "got {hits:?}"
        );
    }

    #[test]
    fn k3_label_normalization() {
        // 四种写法归一为同一清单项 apikey；结构化与文本形态各验一遍
        for key in ["api_key", "apiKey", "API-KEY", "api key"] {
            let text = format!(r#"{{"{key}":"syn-value-0001"}}"#);
            let hits = detect_full(&text);
            assert_eq!(hits.len(), 1, "key={key} got {hits:?}");
            assert_eq!(hits[0].0, EntityType::Secret);
            assert_eq!(hits[0].1, "syn-value-0001");

            let text = format!("{key}=abcd1234");
            let hits = detect_full(&text);
            assert_eq!(hits.len(), 1, "key={key} got {hits:?}");
            assert_eq!(hits[0].0, EntityType::Secret);
            assert_eq!(hits[0].1, "abcd1234");
        }
    }

    #[test]
    fn k4_text_with_separator() {
        let cases = [
            ("password=hunter2", "hunter2"),
            ("口令: syn-pw-001", "syn-pw-001"),
            ("密码＝hunter2", "hunter2"), // 全角等号在归一化视图折叠为 '='
            ("password = hunter2", "hunter2"),
            ("就诊号：SYN-VISIT-200001", "SYN-VISIT-200001"),
        ];
        for (text, value) in cases {
            let hits = detect_full(text);
            assert_eq!(hits.len(), 1, "text={text} got {hits:?}");
            assert_eq!(hits[0].1, value, "text={text}");
        }
        assert_eq!(detect_full("password=hunter2")[0].0, EntityType::Secret);
        assert_eq!(detect_full("口令: syn-pw-001")[0].0, EntityType::Secret);
    }

    #[test]
    fn k5_zh_adjacent() {
        let text = "口令syn-pw-001需要重置。";
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        let (kind, raw, _, s, e, _) = &hits[0];
        assert_eq!(*kind, EntityType::Secret);
        assert_eq!(raw, "syn-pw-001", "黏连值止于中文，不吞后续语句");
        assert_eq!((*s, *e), span_of(text, "syn-pw-001"));
    }

    #[test]
    fn k6_negative_cases() {
        for text in [
            "口令错误",
            "密码字段必填",
            "mypassword=hunter2",
            r#""token_type":"Bearer""#,
            r#""max_tokens":1024"#,
        ] {
            let hits = detect_full(text);
            assert!(hits.is_empty(), "text={text} 不应命中，got {hits:?}");
        }
    }

    #[test]
    fn k7_mrn_beats_phone() {
        let text = "病历号13800900000已归档。";
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "容器优先：只允许一个实体，got {hits:?}");
        let (kind, raw, _, s, e, num) = &hits[0];
        assert_eq!(*kind, EntityType::Mrn);
        assert!(!hits.iter().any(|h| h.0 == EntityType::Phone));
        assert_eq!(raw, "13800900000");
        assert_eq!((*s, *e), span_of(text, "13800900000"));
        assert!(!num, "文本数字不是 JSON 字面量");
    }

    #[test]
    fn k8_visit_no() {
        let text = "就诊号SYN-VISIT-200001已生成。";
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::VisitNo);
        assert_eq!(hits[0].1, "SYN-VISIT-200001");
        // 归一化转大写：大小写两种写法同 token
        assert_eq!(hits[0].2, "SYN-VISIT-200001");
        let lower = detect_full("就诊号syn-visit-200001已生成。");
        assert_eq!(lower[0].2, hits[0].2, "大小写必须归一化到同一值");
    }

    #[test]
    fn k9_placeholder_protected() {
        // 值已是合法占位符：零命中。注意占位符标签词 SECRET 本身在键名清单里，
        // 全靠保护区优先级把容器丢弃，才保证幂等。
        for text in [
            r#"{"password":"[[MASK:SECRET:AAAAAAAA]]"}"#,
            "password=[[MASK:SECRET:AAAAAAAA]]",
        ] {
            let hits = detect_full(text);
            assert!(hits.is_empty(), "text={text} 应零命中，got {hits:?}");
        }
    }

    #[test]
    fn k10_empty_and_literals() {
        for text in [
            r#"{"password":""}"#,
            r#"{"password":null}"#,
            r#"{"password":true}"#,
            r#"{"password":false}"#,
            r#"{"token":null}"#,
            r#"{"token":{}}"#,
            r#"{"token":[]}"#,
        ] {
            let hits = detect_full(text);
            assert!(hits.is_empty(), "text={text} 应零命中，got {hits:?}");
        }
    }

    #[test]
    fn k11_right_boundary() {
        // 值终点不因右侧跟随字符不同而漂移
        let a = detect_full("病历号SYN-MRN-100001已调阅");
        let b = detect_full("病历号SYN-MRN-100001,");
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].1, "SYN-MRN-100001");
        assert_eq!((a[0].3, a[0].4), (b[0].3, b[0].4), "跨度必须一致");
        assert_eq!(a[0].2, "SYN-MRN-100001", "Mrn 归一化转大写");
    }

    #[test]
    fn k12_deterministic() {
        let mixed = "口令syn-pw-001需要重置。病历号13800900000，就诊号SYN-VISIT-200001已生成。";
        let a = detect_full(mixed);
        let b = detect_full(mixed);
        assert_eq!(a, b, "检测必须确定");
        assert_eq!(a.len(), 3, "got {a:?}");
    }

    #[test]
    fn k13_credential_form_wins_typing_inside_container() {
        // 派发方裁定（批 D）：值整体匹配高置信度凭据形态时类型让给 CRED，
        // 跨度不变、仍由容器命中产出。`仓库令牌ghp_...` 的评测金标即 CRED。
        let text = "仓库令牌ghp_SYNTH000000000000001已吊销。";
        let hits = detect_full(text);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Credential);
        assert_eq!(
            (hits[0].3, hits[0].4),
            span_of(text, "ghp_SYNTH000000000000001")
        );
        // 结构化形态同样让渡
        let hits = detect_full(r#"{"password":"sk-syn-abcdefghij1234567890"}"#);
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Credential);
        // 值形态无凭据特征时维持容器类型
        assert_eq!(
            detect_full("口令syn-pw-001需要重置。")[0].0,
            EntityType::Secret
        );
        assert_eq!(
            detect_full("病历号13800900000已归档。")[0].0,
            EntityType::Mrn
        );
        // 部分匹配不让渡：值整体不是凭据（Bearer 前缀 + JWT）保持 SECRET 整值遮蔽
        let hits = detect_full(
            r#"{"authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMtdXNlci0wMDAxMjM0NTY3ODkifQ.abcdefghijklmnopqrstuvwxyz"}"#,
        );
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Secret);
    }
}

/// 结构化成员入口（add-anthropic-input-object-keyed-rules）：调用方已知值边界并给出成员键。
/// 覆盖 masking-core「结构化成员的键名识别」与「结构化成员的对象成员值类型恢复」。
#[cfg(test)]
mod member {
    use super::*;

    /// (类型, 原文值, 归一化值, 起点, 终点, 数字字面量标记)
    type Hit = (EntityType, String, String, usize, usize, bool);

    fn run(key: Option<&str>, value: &str) -> Vec<Hit> {
        let view = NormalizedView::build(value);
        detect_member(&view, key, &DetectOptions::default())
            .into_iter()
            .map(|e| {
                (
                    e.kind,
                    String::from_utf8_lossy(&e.raw).into_owned(),
                    String::from_utf8_lossy(&e.normalized).into_owned(),
                    e.decoded_start,
                    e.decoded_end,
                    e.from_number_literal,
                )
            })
            .collect()
    }

    #[test]
    fn m1_key_hit_masks_whole_value() {
        let hits = run(Some("password"), "hunter2");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Secret);
        assert_eq!(hits[0].1, "hunter2");
        assert_eq!((hits[0].3, hits[0].4), (0, "hunter2".len()));
        assert!(!hits[0].5, "字符串成员不是数值字面量");
    }

    #[test]
    fn m2_key_miss_but_value_has_form() {
        let hits = run(Some("receiver_phone"), "13800000001");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Phone);
    }

    #[test]
    fn m3_key_miss_and_value_shapeless() {
        let hits = run(Some("note"), "hello");
        assert!(hits.is_empty(), "got {hits:?}");
    }

    #[test]
    fn m4_normalization_shared_with_text_form() {
        for key in ["api_key", "apiKey", "API-KEY", "api key"] {
            let hits = run(Some(key), "syn-secret-001");
            assert_eq!(hits.len(), 1, "key={key} got {hits:?}");
            assert_eq!(hits[0].0, EntityType::Secret, "key={key}");
        }
    }

    #[test]
    fn m5_placeholder_is_idempotent() {
        let hits = run(Some("password"), "[[MASK:SECRET:AAAAAAAA]]");
        assert!(hits.is_empty(), "占位符内部不得再产出实体，got {hits:?}");
    }

    #[test]
    fn m6_number_value_masked_caller_marks_literal() {
        // 检测器只看孤立的值文本，无法判断是否来自 JSON 数字节点：
        // from_number_literal 由调用方按块类型给出（pipeline 的 number_block），与 detect() 同口径。
        let hits = run(Some("password"), "123456");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Secret);
        assert_eq!(hits[0].1, "123456");
        assert!(
            !hits[0].5,
            "检测器不得臆测数值字面量；该标记由 pipeline 依据 NodeKind::Number 设置"
        );
    }

    #[test]
    fn m7_credential_form_wins_typing() {
        let hits = run(Some("令牌"), "ghp_SYNTH000000000000001");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, EntityType::Credential);
        assert_eq!(
            (hits[0].3, hits[0].4),
            (0, "ghp_SYNTH000000000000001".len())
        );
    }

    #[test]
    fn m8_value_with_spaces_is_masked_whole() {
        // 已知边界路径不受文本形态值字符集约束：含空格的密码必须整段遮蔽
        let hits = run(Some("password"), "my pass word");
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].1, "my pass word");
        assert_eq!((hits[0].3, hits[0].4), (0, "my pass word".len()));
    }

    #[test]
    fn m9_none_key_matches_plain_detect() {
        for text in [
            "联系 13800000001 谢谢",
            r#"{"password":"hunter2"}"#,
            "plain",
        ] {
            let view = NormalizedView::build(text);
            let via_member = detect_member(&view, None, &DetectOptions::default());
            let via_detect = detect(&view, &DetectOptions::default());
            assert_eq!(via_member, via_detect, "text={text} 必须与 detect 逐项相同");
        }
    }

    #[test]
    fn m10_empty_and_literals_produce_nothing() {
        for (key, value) in [
            ("password", ""),
            ("password", "null"),
            ("password", "true"),
            ("password", "false"),
        ] {
            let hits = run(Some(key), value);
            assert!(
                hits.is_empty(),
                "key={key} value={value} 不应命中，got {hits:?}"
            );
        }
    }
}
