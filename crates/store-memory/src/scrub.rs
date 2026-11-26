//! 秘密清理器（tasks 2.5）：日志、错误文本与 panic 输出落盘前统一清扫。
//!
//! 引擎错误/审计本身结构上不含秘密；本模块为**外部文本**（HTTP 层日志、
//! serde 报错等可能回显请求片段的文本）提供最后一道过滤：把已登记的
//! 原值与其常见变形替换为 `«scrubbed:TYPE»`。

use std::sync::Mutex;

/// 记录本请求已登记的秘密文本，供出站日志清扫。
#[derive(Default)]
pub struct SecretSentinel {
    needles: Mutex<Vec<(String, &'static str)>>,
}

impl SecretSentinel {
    pub fn new() -> Self {
        Self::default()
    }
    /// 登记一个原始秘密（仅请求生命周期内存活）。
    pub fn register(&self, secret: &str, label: &'static str) {
        if secret.is_empty() {
            return;
        }
        let mut n = self.needles.lock().expect("sentinel mutex");
        if !n.iter().any(|(s, _)| s == secret) {
            n.push((secret.to_string(), label));
            // 长秘密优先，避免短变形先替换
            n.sort_by_key(|(secret, _)| std::cmp::Reverse(secret.len()));
        }
    }
    /// 清扫任意文本：包含已登记秘密（或其去分隔符变形）的替换为占位标签。
    pub fn scrub(&self, text: &str) -> String {
        let n = self.needles.lock().expect("sentinel mutex");
        let mut out = text.to_string();
        for (secret, label) in n.iter() {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), &format!("«scrubbed:{label}»"));
            }
            // 数字型秘密的无分隔变形（如 138-0013-8000 vs 13800138000）
            let stripped: String = secret
                .chars()
                .filter(|c| !matches!(c, '-' | ' ' | '+'))
                .collect();
            if stripped.len() >= 8 && stripped != *secret && out.contains(&stripped) {
                out = out.replace(&stripped, &format!("«scrubbed:{label}»"));
            }
        }
        out
    }
    pub fn registered_count(&self) -> usize {
        self.needles.lock().expect("sentinel mutex").len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_raw_and_variant() {
        let s = SecretSentinel::new();
        s.register("13800138000", "PHONE");
        assert_eq!(
            s.scrub("上游请求含 13800138000 文本"),
            "上游请求含 «scrubbed:PHONE» 文本"
        );
    }

    #[test]
    fn long_first_prevents_partial_overlap() {
        let s = SecretSentinel::new();
        s.register("AKIATENANT0000000000", "CRED");
        s.register("AKIA", "PRE");
        let out = s.scrub("key=AKIATENANT0000000000");
        assert_eq!(out, "key=«scrubbed:CRED»");
    }
}
