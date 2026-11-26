//! ldm-fixtures — 版本化合成测试语料的清单、约定与审查工具（任务 1.2）。
//!
//! 审查方式不是关键词黑名单，而是**检测比对账本**：
//! 用生产同一检测器扫描每个文件的文本，检出集合必须与 manifest 登记完全一致；
//! 每个登记值还必须命中其类型的合成约定谓词。任何未登记的敏感值都会让测试变红。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ldm_core::model::EntityType;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct SecretEntry {
    pub value: String,
    pub stype: String,
    pub files: Vec<String>,
}

#[derive(Debug)]
pub struct Manifest {
    pub version: u64,
    pub files: Vec<String>,
    pub secrets: Vec<SecretEntry>,
    pub negative_examples: Vec<String>,
}

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

pub fn load_manifest() -> Manifest {
    let p = workspace_root().join("fixtures/manifest.json");
    let text = std::fs::read_to_string(&p).expect("read fixtures/manifest.json");
    let v: Value = serde_json::from_str(&text).expect("manifest must be valid JSON");
    let files = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    let secrets = v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| SecretEntry {
            value: s["value"].as_str().unwrap().to_string(),
            stype: s["type"].as_str().unwrap().to_string(),
            files: s["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect(),
        })
        .collect();
    let negative_examples = v["negative_examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["value"].as_str().unwrap().to_string())
        .collect();
    Manifest {
        version: v["version"].as_u64().unwrap(),
        files,
        secrets,
        negative_examples,
    }
}

/// 收集一个 JSON 文件里所有字符串叶子值（含键对应值文本）。
pub fn all_text_values(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).expect("read fixture");
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let mut out = Vec::new();
    collect(&v, &mut out);
    if out.is_empty() {
        out.push(text);
    }
    out
}

fn collect(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Object(map) => {
            for val in map.values() {
                collect(val, out);
            }
        }
        Value::Array(arr) => {
            for val in arr {
                collect(val, out);
            }
        }
        _ => {}
    }
}

/// 用生产检测器扫描文本，返回检出值集合（去重，取归一化形态与账本对齐：
/// 手机号去分隔符、身份证大写、邮箱小写）。
pub fn detected_secrets(texts: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for t in texts {
        let view = ldm_core::normalize::NormalizedView::build(t);
        for e in ldm_detector::detect(&view, &ldm_detector::DetectOptions::default()) {
            match e.kind {
                EntityType::Phone
                | EntityType::IdCard
                | EntityType::BankCard
                | EntityType::Email
                | EntityType::Credential => {
                    let norm = String::from_utf8_lossy(&e.normalized).into_owned();
                    out.insert(norm);
                }
                _ => {}
            }
        }
    }
    out
}

/// 检查合成约定谓词（任务 1.2 的"敏感来源审查"）。
pub fn matches_convention(value: &str, stype: &str) -> bool {
    match stype {
        "phone" => {
            value.len() == 11
                && value.chars().all(|c| c.is_ascii_digit())
                && value.starts_with("13800")
        }
        "idcard" => value.len() == 18 && value.starts_with("990101"),
        "bankcard" => value.len() == 16 && value.starts_with("9999"),
        "email" => {
            let at = value.split('@').nth(1).unwrap_or("");
            at.starts_with("example.")
        }
        "name" => matches!(value, "张三" | "老李" | "王五" | "李四"),
        "credential" => {
            value.starts_with("sk-syn-")
                || value.starts_with("AKIA")
                || value.contains("SYNTHETIC")
                || value.starts_with("ghp_")
        }
        _ => false,
    }
}

/// 全量审查：返回问题列表（空 = 通过）。
pub fn audit() -> Vec<String> {
    let m = load_manifest();
    let mut issues = Vec::new();
    let root = workspace_root();

    // 1. 账本内每个值命中约定
    for s in &m.secrets {
        if !matches_convention(&s.value, &s.stype) {
            issues.push(format!("账本值不符合合成约定: {} ({})", s.value, s.stype));
        }
    }

    // 2. 每个文件的检出集合必须与账本子集一致，且 manifest/账本外文件不得含检测值
    let declared_secrets: BTreeSet<String> = m
        .secrets
        .iter()
        .filter(|s| s.stype != "name")
        .map(|s| s.value.clone())
        .collect();
    let mut seen_in: std::collections::HashMap<String, BTreeSet<String>> =
        std::collections::HashMap::new();
    for f in &m.files {
        let p = root.join(f);
        if !p.exists() {
            issues.push(format!("文件缺失: {f}"));
            continue;
        }
        let texts = all_text_values(&p);
        for d in detected_secrets(&texts) {
            if !declared_secrets.contains(&d) {
                issues.push(format!("未登记的检出值: {d} @ {f}"));
            }
            seen_in.entry(d).or_default().insert(f.clone());
        }
    }

    // 3. 账本声明的 files 与实际出现一致
    for s in &m.secrets {
        if s.stype == "name" {
            continue; // 名称不被 L0 检测，只登记
        }
        let actual = seen_in.get(&s.value).cloned().unwrap_or_default();
        let declared: BTreeSet<String> = s.files.iter().cloned().collect();
        if actual != declared {
            issues.push(format!(
                "账本出现文件不一致: {} declared={declared:?} actual={actual:?}",
                s.value
            ));
        }
    }

    // 4. 负例不得被检出
    for f in &m.files {
        let texts = all_text_values(&root.join(f));
        let det = detected_secrets(&texts);
        for n in &m.negative_examples {
            if det.contains(n) {
                issues.push(format!("负例被检出（检测器误判或账本错误）: {n} @ {f}"));
            }
        }
    }

    // 5. FedPII 永不入场：仓库中不得出现 fedpii 目录/文件引用
    if Path::new(&root.join("datasets")).exists() {
        issues.push("datasets 目录出现，需合规闸门评审".to_string());
    }
    issues
}
