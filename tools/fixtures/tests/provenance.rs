//! 敏感来源审查（任务 1.2）：检测结果比对账本；仓库不含未登记敏感值；
//! 账本值全部命中合成约定；负例零检出。

#[test]
fn provenance_ledger_matches_detector() {
    let issues = ldm_fixtures::audit();
    assert!(
        issues.is_empty(),
        "fixtures 审查未通过:\n{}",
        issues.join("\n")
    );
}

#[test]
fn manifest_files_all_parseable() {
    let m = ldm_fixtures::load_manifest();
    let root = ldm_fixtures::workspace_root();
    for f in &m.files {
        let p = root.join(f);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("缺少 {f}"));
        let v: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{f} 非法 JSON: {e}"));
        assert!(
            v.get("messages").is_some() || v.get("jsonrpc").is_some(),
            "{f} 结构不符"
        );
    }
}

#[test]
fn fedpii_blocked_marker() {
    // evaluation-data §第三方数据集闸门：本仓不得包含 FedPII 数据副本。
    let root = ldm_fixtures::workspace_root();
    let manifest = ldm_fixtures::load_manifest();
    let hits: Vec<_> = manifest
        .files
        .iter()
        .filter(|f| f.to_lowercase().contains("fedpii"))
        .collect();
    assert!(hits.is_empty());
    assert!(
        !root.join("datasets/fedpii").exists(),
        "FedPII 未获书面合规结论，禁止入库"
    );
}
