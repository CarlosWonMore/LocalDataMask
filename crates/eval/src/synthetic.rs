//! 公开合成集的类型合成约定（design §3.3）。
//!
//! 覆盖全部评测类型，而不只是当前受支持类型：未支持的姓名、IP、用户名、
//! 密码、病历号同样不允许出现真实值。表面变体先规范化再校验规范值。

/// 审定的虚构姓名列表。
pub const SYNTHETIC_NAMES: &[&str] = &["张三", "李四", "王五", "老李"];

/// 审定的非患者特有诊断短语模板。
pub const DIAG_PHRASES: &[&str] = &[
    "2型糖尿病",
    "原发性高血压",
    "急性上呼吸道感染",
    "慢性胃炎",
    "高脂血症",
    "冠心病",
    "支气管哮喘",
    "甲状腺功能亢进症",
    "骨质疏松症",
    "缺铁性贫血",
];

/// 文档保留地址段前缀（RFC 5737）。
const RESERVED_IP_PREFIXES: &[&str] = &["192.0.2.", "198.51.100.", "203.0.113."];

pub fn check(ty: &str, raw: &str) -> bool {
    match ty {
        "PHONE" => phone(raw),
        "IDCARD" => idcard(raw),
        "BANKCARD" => bankcard(raw),
        "EMAIL" => email(raw),
        "CRED" => cred(raw),
        "NAME" => SYNTHETIC_NAMES.contains(&raw),
        "MRN" => mrn(raw),
        "VISIT_NO" => visit_no(raw),
        "IP" => ip(raw),
        "USERNAME" => prefixed(raw, "syn-user-"),
        // add-keyed-context-rules：PASSWORD 改名 SECRET；syn-pw- 前缀约定不变
        "SECRET" => prefixed(raw, "syn-pw-"),
        "DIAG" => DIAG_PHRASES.contains(&raw),
        "ORDER_ID" => sub_digits(raw, "ORD", 8),
        "TIMESTAMP" => raw.len() == 10 && all_digits(raw),
        "LONG_NUMBER" => raw.len() >= 12 && all_digits(raw),
        _ => false,
    }
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn digits_of(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

fn prefixed(raw: &str, prefix: &str) -> bool {
    raw.strip_prefix(prefix).is_some_and(|r| !r.is_empty())
}

fn sub_digits(raw: &str, prefix: &str, min_len: usize) -> bool {
    raw.strip_prefix(prefix)
        .is_some_and(|r| r.len() >= min_len && all_digits(r))
}

/// 全角数字与全角加号折叠为 ASCII，其余保留。
fn fold_fullwidth(s: &str) -> String {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if (0xFF10..=0xFF19).contains(&cp) {
                char::from_u32(cp - 0xFF10 + u32::from(b'0')).unwrap_or(c)
            } else if cp == 0xFF0B {
                '+'
            } else {
                c
            }
        })
        .collect()
}

fn phone(raw: &str) -> bool {
    let folded = fold_fullwidth(raw);
    let digits = digits_of(&folded);
    let national = if digits.len() > 11 && digits.starts_with("86") {
        digits[digits.len() - 11..].to_string()
    } else {
        digits
    };
    national.len() == 11 && national.starts_with("13800")
}

fn idcard(raw: &str) -> bool {
    let s = raw.trim().to_ascii_uppercase();
    let b = s.as_bytes();
    b.len() == 18
        && s.starts_with("990101")
        && b[..17].iter().all(u8::is_ascii_digit)
        && (b[17].is_ascii_digit() || b[17] == b'X')
}

fn bankcard(raw: &str) -> bool {
    let digits = digits_of(raw);
    digits.len() == 16 && digits.starts_with("9999")
}

fn email(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() {
        return false;
    }
    let Some(tld) = domain.strip_prefix("example.") else {
        return false;
    };
    !tld.is_empty() && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn cred(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("sk-syn-") {
        return !rest.is_empty();
    }
    if let Some(rest) = s.strip_prefix("AKIA") {
        return rest.len() == 16
            && rest
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return rest.len() >= 20 && rest.chars().all(|c| c.is_ascii_alphanumeric());
        }
    }
    false
}

fn mrn(raw: &str) -> bool {
    // 登记的 13800 碰撞号段（11 位）或普通合成编码
    if raw.len() == 11 && all_digits(raw) && raw.starts_with("13800") {
        return true;
    }
    sub_digits(raw, "SYN-MRN-", 6)
}

fn visit_no(raw: &str) -> bool {
    sub_digits(raw, "SYN-VISIT-", 6)
}

fn ip(raw: &str) -> bool {
    if !RESERVED_IP_PREFIXES.iter().any(|p| raw.starts_with(p)) {
        return false;
    }
    let parts: Vec<&str> = raw.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
        && parts[3]
            .parse::<u16>()
            .is_ok_and(|v| (1..=254).contains(&v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_real_looking_values() {
        assert!(!check("PHONE", "13912345678"));
        assert!(!check("IP", "10.0.0.7"));
        assert!(!check("USERNAME", "realuser"));
        // PASSWORD 已改名 SECRET：旧名不再属于合成约定，SECRET 只认 syn-pw- 前缀
        assert!(!check("SECRET", "hunter2"));
        assert!(!check("PASSWORD", "hunter2"), "改名后旧类型名必须不再注册");
        assert!(!check("NAME", "欧阳娜娜"));
        assert!(!check("DIAG", "患者自述头痛"));
    }

    #[test]
    fn accepts_surface_variants() {
        assert!(check("PHONE", "+86 138-0013-8001"));
        assert!(check("PHONE", "１３８００１３８００３"));
        assert!(check("CRED", "AKIAIOSFODNN7SYNTHET"));
        assert!(check("CRED", "ghp_ABCDEFGHIJKLMNOPQRST"));
        assert!(check("MRN", "13800123456"));
        assert!(check("MRN", "SYN-MRN-000123"));
    }
}
