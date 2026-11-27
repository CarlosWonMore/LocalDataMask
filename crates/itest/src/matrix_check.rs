//! 追踪矩阵一致性校验（任务 1.4/7.3）：
//! 1. docs/scenarios.json 必须与 specs/*.md 机械抽取结果一致（防规格漂移后矩阵过期）
//! 2. docs/traceability.md 行数与场景数一致、无空测试列、状态列合法（无空行/未映射）

use std::path::Path;

fn spec_scenarios() -> Vec<(String, String)> {
    // 对齐**主规格**而不是某个 change 的中间态：change 归档后目录会移到
    // openspec/changes/archive/，主规格才是归档后的真相源（2026-11-27 归档时修正）。
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("openspec/specs");
    let mut out = Vec::new();
    // 枚举目录而不是写死能力清单：新增 capability 时不必再改这里
    // （2026-11-27 protocol-codec 归档后，写死清单导致 94 vs 82 的假红）。
    let mut caps: Vec<String> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("读 {root:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| root.join(n).join("spec.md").is_file())
        .collect();
    caps.sort();
    for cap in caps {
        let p = root.join(&cap).join("spec.md");
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("读 {p:?}: {e}"));
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("#### Scenario:") {
                out.push((cap.clone(), rest.trim().to_string()));
            }
        }
    }
    out
}

#[test]
fn scenarios_json_up_to_date_with_specs() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs/scenarios.json");
    let text = std::fs::read_to_string(&p).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let list = v.as_array().unwrap();
    let from_specs = spec_scenarios();
    assert_eq!(list.len(), from_specs.len(), "scenarios.json 与 spec.md 不一致（规格变更后须重跑 tools/extract_scenarios.py + gen_traceability.py）");
    for (i, o) in list.iter().enumerate() {
        assert_eq!(o["capability"].as_str().unwrap(), from_specs[i].0);
        assert_eq!(o["scenario"].as_str().unwrap(), from_specs[i].1);
    }
}

#[test]
fn traceability_matrix_complete_no_empty_rows() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs/traceability.md");
    let text = std::fs::read_to_string(&p).unwrap();
    let from_specs = spec_scenarios();
    let rows: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.starts_with("| ") && !l.starts_with("| Capability") && !l.starts_with("| ---")
        })
        .collect();
    assert_eq!(rows.len(), from_specs.len(), "矩阵行数须与场景数一致");
    for (i, r) in rows.iter().enumerate() {
        let cols: Vec<&str> = r
            .split('|')
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .collect();
        assert_eq!(cols.len(), 5, "行 {i} 列数异常: {r}");
        assert!(!cols[2].is_empty(), "行 {i} scenario 为空");
        assert!(
            cols[3].replace('`', "").trim().len() > 3,
            "行 {} 测试列为空: {}",
            i,
            cols[3]
        );
        assert!(
            cols[4].starts_with("通过")
                || cols[4].starts_with("阻塞")
                || cols[4].starts_with("N/A"),
            "行 {i} 状态非法: {}",
            cols[4]
        );
        // 场景名须来自规格
        assert_eq!(cols[2], from_specs[i].1, "行 {i} 场景对不上 spec 顺序");
        assert_eq!(cols[0], from_specs[i].0, "行 {i} capability 对不上");
    }
    // 至少验证一个被引用的测试函数名真实存在
    let src_all = format!(
        "{}{}",
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/e2e.rs")).unwrap(),
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/e2e_gap.rs"))
            .unwrap()
    );
    for name in [
        "content_block_exact_hit_skips_redetect",
        "admin_rescan_invalidates_cache_with_events",
        "ref_token_in_model_text_shows_label_never_secret",
        "downstream_401_is_sanitized_and_no_retry",
    ] {
        assert!(src_all.contains(name), "矩阵引用了不存在的测试 {name}");
    }
}
