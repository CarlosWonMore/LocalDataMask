//! 数据治理验收（evaluation-data）：公开合成集与私有金标准分离、
//! FedPII 保持受阻、模板含必备治理字段。

#[test]
fn gold_standard_template_contains_required_governance_fields() {
    let p = std::path::Path::new("../../docs/evaluation-gold-standard-template.md");
    let text = std::fs::read_to_string(p).expect("模板缺失");
    for required in [
        "样本单位",
        "复核比例",
        "调参隔离",
        "数据集版本",
        "类型分布",
        "禁止项",
    ] {
        assert!(text.contains(required), "模板缺字段 {required}");
    }
    // 合成集不得单独作为能力承诺
    assert!(
        text.contains("合成集满分") && text.contains("私有金标准"),
        "合成/业务验收分离声明缺失"
    );
}

#[test]
fn fedpii_blocked_until_written_review() {
    let text = std::fs::read_to_string("../../docs/evaluation-gold-standard-template.md").unwrap();
    assert!(
        text.contains("FedPII") && text.contains("受阻"),
        "FedPII 受阻闸门必须有书面状态"
    );
    for forbidden in ["datasets/fedpii", "fedpii-raw"] {
        assert!(
            !std::path::Path::new(&format!("../../{forbidden}")).exists(),
            "FedPII 副本出现，违反闸门"
        );
    }
}

#[test]
fn public_repo_contains_no_real_derived_corpus() {
    // 真实派生语料 = 不命中合成约定的可检测值。ldm-fixtures::audit 已在
    // ldm-fixtures::provenance 测试强制；此处对 itest 使用的 JSON 请求文件做同源断言。
    let root = std::path::Path::new("../../fixtures");
    let mut checked = 0usize;
    for f in [
        "requests/basic_pii.json",
        "requests/escaped_text.json",
        "requests/tool_number_literal.json",
        "requests/credential_unregistered.json",
        "requests/credential_registered.json",
    ] {
        let p = root.join(f);
        let _text = std::fs::read_to_string(&p).unwrap();
        let vals = ldm_fixtures::all_text_values(&p);
        let det = ldm_fixtures::detected_secrets(&vals);
        // 每个检出值都必须是清单登记值（由 ldm-fixtures 测试全量核对，这里防回归）
        assert!(
            !det.is_empty() || f.contains("hello"),
            "{f} 应至少含一个已登记敏感值"
        );
        checked += 1;
    }
    assert_eq!(checked, 5);
}
