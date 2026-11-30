//! E1–E12 评测运行器验收测试（先于实现编写，RED 证据见 tasks.md 实施记录）。
//!
//! 全部测试在 `CARGO_TARGET_TMPDIR`（cargo 为集成测试准备的 target 子目录，受 gitignore
//! 覆盖）+ 进程内唯一后缀下造临时目录，不引入 tempfile，也不向版本库写入任何数据。
//! 不用 `std::env::temp_dir()`：系统 Temp 在沙箱、只读 `%TEMP%`、CI 容器里可能不可写，
//! 那会让 12 个测试全部因 `create_dir_all` 权限拒绝而假红，与代码正确性无关。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use ldm_core::model::{Entity, EntityType};
use ldm_core::normalize::NormalizedView;
use ldm_eval::{
    evaluate, load_dataset, render_json, render_markdown, run, run_with_detector, score_case,
    Detector, EvalError, Judged, LoadOptions, RunConfig,
};
use serde_json::{json, Value};

// ---------------------------------------------------------------- 临时目录

static SEQ: AtomicU32 = AtomicU32::new(0);

fn temp_base(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let root = option_env!("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = root.join(format!("ldm-eval-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp base");
    dir
}

fn write_json(path: &Path, v: &Value) {
    fs::write(path, serde_json::to_string_pretty(v).expect("serialize")).expect("write json");
}

fn write_dataset(dir: &Path, meta: &Value, cases: &[Value]) {
    fs::create_dir_all(dir).expect("create dataset dir");
    write_json(&dir.join("dataset.json"), meta);
    let mut body = String::new();
    for c in cases {
        body.push_str(&serde_json::to_string(c).expect("serialize case"));
        body.push('\n');
    }
    fs::write(dir.join("smoke.jsonl"), body).expect("write jsonl");
}

// ---------------------------------------------------------------- 夹具构造

fn checksum() -> String {
    ldm_detector::rules_checksum().to_string()
}

fn meta(kind: &str) -> Value {
    json!({
        "version": "ds-v0.1.0",
        "data_kind": kind,
        "eval_schema_version": "1",
        "unit": "entity",
        "offset_unit": "byte",
        "generator": "tests/gen_fixture",
        "generator_version": "1",
        "annotation_guide_version": "1",
        "seed": 20261127,
        "generated_at": "2026-11-27",
        "created_with": {
            "detector_revision": ldm_detector::DETECTOR_VERSION,
            "rules_checksum": checksum(),
            "normalization_version": ldm_core::normalize::NORMALIZATION_VERSION,
        },
        "review_status": "reviewed",
        "review_record": "review.json",
        "tuning_isolation": "rules predate this dataset; not used for tuning",
    })
}

fn review_for(m: &Value) -> Value {
    json!({
        "dataset_version": m["version"].clone(),
        "scope": "all-texts-gold-controls-templates",
        "result": "passed",
        "reviewed_by": "local-verification-only",
        "reviewed_at": "2026-11-28",
        "eval_schema_version": m["eval_schema_version"].clone(),
        "generator_version": m["generator_version"].clone(),
        "annotation_guide_version": m["annotation_guide_version"].clone(),
        "created_with": m["created_with"].clone(),
        "notes": "",
    })
}

/// 写一份合法的公开合成数据集（含 review.json）。
fn public_dataset(dir: &Path, cases: &[Value]) -> Value {
    let m = meta("public_synthetic");
    write_dataset(dir, &m, cases);
    write_json(&dir.join("review.json"), &review_for(&m));
    m
}

fn span_of(text: &str, needle: &str) -> (usize, usize) {
    let s = text
        .find(needle)
        .unwrap_or_else(|| panic!("needle {needle:?} not found in text"));
    (s, s + needle.len())
}

fn case(id: &str, text: &str, gold: &[(&str, &str)], controls: &[(&str, &str, &str)]) -> Value {
    let g: Vec<Value> = gold
        .iter()
        .map(|(ty, needle)| {
            let (s, e) = span_of(text, needle);
            json!({"type": ty, "start": s, "end": e})
        })
        .collect();
    let c: Vec<Value> = controls
        .iter()
        .map(|(ty, needle, intent)| {
            let (s, e) = span_of(text, needle);
            json!({"type": ty, "start": s, "end": e, "intent": intent})
        })
        .collect();
    json!({
        "id": id,
        "domain": "generic",
        "lang": "zh",
        "text": text,
        "gold": g,
        "controls": c,
    })
}

/// 显式 span 的用例（用于越界/边界对抗）。
fn case_spans(
    id: &str,
    text: &str,
    gold: &[(&str, usize, usize)],
    controls: &[(&str, usize, usize)],
) -> Value {
    let g: Vec<Value> = gold
        .iter()
        .map(|(ty, s, e)| json!({"type": ty, "start": s, "end": e}))
        .collect();
    let c: Vec<Value> = controls
        .iter()
        .map(|(ty, s, e)| json!({"type": ty, "start": s, "end": e, "intent": "near-miss"}))
        .collect();
    json!({
        "id": id,
        "domain": "generic",
        "lang": "zh",
        "text": text,
        "gold": g,
        "controls": c,
    })
}

fn public_opts(root: &Path) -> LoadOptions {
    LoadOptions {
        allow_private: false,
        audit_log: None,
        repo_root: root.to_path_buf(),
    }
}

fn cfg(dir: &Path, root: &Path) -> RunConfig {
    RunConfig {
        dataset: dir.to_path_buf(),
        report: None,
        json: None,
        min_precision: 0.90,
        min_recall: 0.90,
        allow_private: false,
        audit_log: None,
        repo_root: Some(root.to_path_buf()),
    }
}

fn run_to_strings(c: &RunConfig) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(c, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("utf8 stdout"),
        String::from_utf8(err).expect("utf8 stderr"),
    )
}

// ---------------------------------------------------------------- E1

#[test]
fn e1_public_synthetic_admission_rejects_non_conventional_values() {
    let base = temp_base("e1");

    // 非 13800 手机号
    let dir = base.join("phone");
    let text = "联系电话 13912345678 请回拨";
    public_dataset(
        &dir,
        &[case("g001", text, &[("PHONE", "13912345678")], &[])],
    );
    let err = load_dataset(&dir, &public_opts(&base))
        .unwrap_err()
        .to_string();
    assert!(err.contains("g001"), "error must name the case id: {err}");
    assert!(
        err.contains("gold[0]"),
        "error must name the field path: {err}"
    );
    assert!(
        !err.contains("13912345678"),
        "error must not echo the rejected value: {err}"
    );

    // 未登记的 IP（非文档保留段）
    let dir = base.join("ip");
    let text = "来源地址 10.0.0.7 已阻断";
    public_dataset(&dir, &[case("g002", text, &[("IP", "10.0.0.7")], &[])]);
    let err = load_dataset(&dir, &public_opts(&base))
        .unwrap_err()
        .to_string();
    assert!(err.contains("g002"), "{err}");
    assert!(err.contains("gold[0]"), "{err}");
    assert!(!err.contains("10.0.0.7"), "{err}");

    // 未登记的用户名
    let dir = base.join("user");
    let text = "账号 realuser 已登录";
    public_dataset(
        &dir,
        &[case("g003", text, &[("USERNAME", "realuser")], &[])],
    );
    let err = load_dataset(&dir, &public_opts(&base))
        .unwrap_err()
        .to_string();
    assert!(err.contains("g003") && err.contains("gold[0]"), "{err}");
    assert!(!err.contains("realuser"), "{err}");

    // 未登记的密码
    let dir = base.join("pw");
    let text = "口令 hunter2 需要更换";
    public_dataset(&dir, &[case("g004", text, &[("PASSWORD", "hunter2")], &[])]);
    let err = load_dataset(&dir, &public_opts(&base))
        .unwrap_err()
        .to_string();
    assert!(err.contains("g004") && err.contains("gold[0]"), "{err}");
    assert!(!err.contains("hunter2"), "{err}");

    // 对照组同样受检
    let dir = base.join("control");
    let text = "疑似手机号 13912345678";
    public_dataset(
        &dir,
        &[case(
            "g005",
            text,
            &[],
            &[("PHONE", "13912345678", "bad-phone")],
        )],
    );
    let err = load_dataset(&dir, &public_opts(&base))
        .unwrap_err()
        .to_string();
    assert!(err.contains("g005") && err.contains("controls[0]"), "{err}");
    assert!(!err.contains("13912345678"), "{err}");
}

// ---------------------------------------------------------------- E2

#[test]
fn e2_scoring_math_two_tp_one_fp_one_fn() {
    let gold = [
        Judged::new("PHONE", 0, 5),
        Judged::new("PHONE", 10, 15),
        Judged::new("PHONE", 20, 25),
    ];
    let preds = [
        Judged::new("PHONE", 0, 5),
        Judged::new("PHONE", 10, 15),
        Judged::new("PHONE", 30, 35),
    ];
    let s = score_case(&gold, &preds);
    assert_eq!((s.tp, s.fp, s.fn_), (2, 1, 1), "{s:?}");
    let p = 2.0 / 3.0;
    let m = ldm_eval::aggregate(&[ldm_eval::ScoredCase {
        id: "g001".into(),
        score: s,
    }]);
    let phone = m
        .supported
        .iter()
        .find(|t| t.ty == "PHONE")
        .expect("PHONE row");
    assert!(
        (phone.precision.unwrap() - p).abs() < 1e-4,
        "{:?}",
        phone.precision
    );
    assert!(
        (phone.recall.unwrap() - p).abs() < 1e-4,
        "{:?}",
        phone.recall
    );
    assert!((phone.f1.unwrap() - p).abs() < 1e-4, "{:?}", phone.f1);
}

// ---------------------------------------------------------------- E3

#[test]
fn e3_dual_view_unsupported_not_in_supported_denominator() {
    // NAME 金标，同跨度 PHONE 预测
    let s = score_case(
        &[Judged::new("NAME", 10, 16)],
        &[Judged::new("PHONE", 10, 16)],
    );
    assert_eq!((s.tp, s.fp, s.fn_), (0, 1, 1), "{s:?}");
    assert!(
        s.errors
            .iter()
            .any(|e| e.class == "fp-unsupported-overlap" && e.gold_type.as_deref() == Some("NAME")),
        "missing fp-unsupported-overlap: {:?}",
        s.errors
    );

    let m = ldm_eval::aggregate(&[ldm_eval::ScoredCase {
        id: "g001".into(),
        score: s,
    }]);
    assert!(
        m.unsupported.iter().any(|t| t == "NAME"),
        "{:?}",
        m.unsupported
    );
    let name_row = m.supported.iter().find(|t| t.ty == "NAME");
    assert!(name_row.is_none(), "NAME must not appear in supported rows");
    let phone = m.supported.iter().find(|t| t.ty == "PHONE").unwrap();
    assert_eq!(
        phone.counts.gold, 0,
        "NAME gold must not enter PHONE denominator"
    );
    assert_eq!(
        phone.counts.fp, 1,
        "same-span PHONE prediction is a PHONE FP"
    );
    assert_eq!(m.coverage.tp, 0);
    assert_eq!(
        m.coverage.gold, 1,
        "unsupported gold enters coverage denominator"
    );
    assert_eq!(m.coverage.value, Some(0.0));
}

// ---------------------------------------------------------------- E4

#[test]
fn e4_boundary_offset_and_type_mismatch() {
    let s = score_case(
        &[Judged::new("PHONE", 10, 21)],
        &[Judged::new("PHONE", 10, 20)],
    );
    assert_eq!((s.tp, s.fp, s.fn_), (0, 1, 1), "{s:?}");
    assert!(
        s.errors.iter().any(|e| e.class == "boundary"),
        "missing boundary: {:?}",
        s.errors
    );

    let s = score_case(
        &[Judged::new("PHONE", 10, 21)],
        &[Judged::new("EMAIL", 10, 21)],
    );
    assert_eq!((s.tp, s.fp, s.fn_), (0, 1, 1), "{s:?}");
    assert!(
        s.errors.iter().any(|e| e.class == "type-mismatch"),
        "missing type-mismatch: {:?}",
        s.errors
    );
}

// ---------------------------------------------------------------- E5

fn whitelist() -> &'static [&'static str] {
    &[
        "runner_version",
        "dataset",
        "version",
        "kind",
        "unit",
        "offset_unit",
        "cases",
        "gold_total",
        "created_with",
        "detector_revision",
        "rules_checksum",
        "normalization_version",
        "detector",
        "revision",
        "metrics",
        "supported",
        "gold",
        "tp",
        "fp",
        "fn",
        "precision",
        "recall",
        "f1",
        "micro",
        "coverage",
        "value",
        "unsupported",
        "errors",
        "id",
        "type",
        "class",
        "gold_type",
        "gates",
        "min_precision",
        "min_recall",
        "failed",
        "notes",
    ]
}

fn collect_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                out.push(k.clone());
                collect_keys(val, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_keys(x, out)),
        _ => {}
    }
}

#[test]
fn e5_reports_carry_no_sample_text_or_values() {
    let base = temp_base("e5");
    let dir = base.join("ds");
    let phone = "13800138001";
    let idcard = "990101190101100109";
    let email = "zhang.san@example.com";
    let cred = "sk-syn-CANARYCANARY0123456789";
    let name = "张三";
    // 额外 canary：不属于任何金标，但出现在原文中
    let canary = "SECRET-CANARY-9f3a";
    let text = format!("甲 {phone} 乙 {idcard} 丙 {email} 丁 {cred} 戊 {name} 己 {canary} 完");
    let c = case(
        "g001",
        &text,
        &[
            ("PHONE", phone),
            ("IDCARD", idcard),
            ("EMAIL", email),
            ("CRED", cred),
            ("NAME", name),
        ],
        &[],
    );
    public_dataset(&dir, &[c]);

    let mut out = Vec::new();
    let mut err = Vec::new();
    let report_path = base.join("report.md");
    let json_path = base.join("report.json");
    let mut c = cfg(&dir, &base);
    c.report = Some(report_path.clone());
    c.json = Some(json_path.clone());
    let code = run(&c, &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));

    let md = fs::read_to_string(&report_path).expect("md report");
    let js = fs::read_to_string(&json_path).expect("json report");
    for (label, hay) in [("markdown", &md), ("json", &js)] {
        assert!(!hay.contains(&text), "{label} leaks full text");
        for v in [phone, idcard, email, cred, name, canary] {
            assert!(!hay.contains(v), "{label} leaks {v}");
        }
    }
    // JSON 字段白名单
    let parsed: Value = serde_json::from_str(&js).expect("json parses");
    let mut keys = Vec::new();
    collect_keys(&parsed, &mut keys);
    let allowed = whitelist();
    for k in &keys {
        assert!(
            allowed.contains(&k.as_str()),
            "json field `{k}` outside whitelist"
        );
    }
    // 报告结构
    assert_eq!(parsed["dataset"]["gold_total"], 5);
    assert!(parsed["unsupported"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "NAME"));

    // 非法 ID / 版本
    for (tag, id) in [("name", "张伟"), ("mrn", "MR001"), ("frag", "13800138001")] {
        let d = base.join(format!("badid-{tag}"));
        let m = meta("public_synthetic");
        write_dataset(&d, &m, &[case(id, "客户电话13800138001", &[], &[])]);
        write_json(&d.join("review.json"), &review_for(&m));
        let e = load_dataset(&d, &public_opts(&base))
            .unwrap_err()
            .to_string();
        assert!(e.to_lowercase().contains("id"), "{tag}: {e}");
    }
    let d = base.join("badver");
    let mut m = meta("public_synthetic");
    m["version"] = json!("ds-1.0");
    write_dataset(&d, &m, &[case("g001", "客户电话13800138001", &[], &[])]);
    write_json(&d.join("review.json"), &review_for(&m));
    assert!(load_dataset(&d, &public_opts(&base)).is_err());
}

// ---------------------------------------------------------------- E6

#[test]
fn e6_missing_dataset_path_errors_and_cli_exit_2() {
    let base = temp_base("e6");
    let missing = base.join("does-not-exist");
    let err = load_dataset(&missing, &public_opts(&base)).unwrap_err();
    assert!(
        err.to_string().contains("does-not-exist"),
        "error must contain the path: {err}"
    );

    let c = cfg(&missing, &base);
    let (code, _out, err) = run_to_strings(&c);
    assert_eq!(code, 2, "cli exit code, stderr: {err}");
}

// ---------------------------------------------------------------- E7

#[test]
fn e7_public_review_gate_and_banner() {
    let base = temp_base("e7");
    let cases = [case(
        "g001",
        "客户电话13800138001",
        &[("PHONE", "13800138001")],
        &[],
    )];

    // pending
    let d = base.join("pending");
    let mut m = meta("public_synthetic");
    m["review_status"] = json!("pending");
    write_dataset(&d, &m, &cases);
    write_json(&d.join("review.json"), &review_for(&m));
    assert!(
        load_dataset(&d, &public_opts(&base)).is_err(),
        "pending must be rejected"
    );

    // 缺少 review_record 字段
    let d = base.join("missing-record");
    let mut m = meta("public_synthetic");
    m.as_object_mut().unwrap().remove("review_record");
    write_dataset(&d, &m, &cases);
    write_json(&d.join("review.json"), &review_for(&m));
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 复核记录文件缺失
    let d = base.join("no-file");
    let m = meta("public_synthetic");
    write_dataset(&d, &m, &cases);
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 复核未通过
    let d = base.join("failed");
    let m = meta("public_synthetic");
    write_dataset(&d, &m, &cases);
    let mut r = review_for(&m);
    r["result"] = json!("failed");
    write_json(&d.join("review.json"), &r);
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 复核记录版本不一致
    let d = base.join("version-drift");
    let m = meta("public_synthetic");
    write_dataset(&d, &m, &cases);
    let mut r = review_for(&m);
    r["generator_version"] = json!("2");
    write_json(&d.join("review.json"), &r);
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 已复核：报告首行打用途标注
    let d = base.join("ok");
    public_dataset(&d, &cases);
    let (code, out, err) = run_to_strings(&cfg(&d, &base));
    assert_eq!(code, 0, "stderr: {err}");
    let first = out.lines().next().unwrap_or_default();
    assert_eq!(first, "[!] 合成集不得作为业务能力结论", "got: {first}");
}

// ---------------------------------------------------------------- E8

struct PrivateFixture {
    base: PathBuf,
    repo: PathBuf,
    dir: PathBuf,
    review: PathBuf,
    audit: PathBuf,
}

fn private_fixture(tag: &str) -> PrivateFixture {
    let base = temp_base(tag);
    let repo = base.join("fake-repo");
    fs::create_dir_all(&repo).unwrap();
    let dir = base.join("private").join("ds");
    fs::create_dir_all(&dir).unwrap();
    let review = base.join("private").join("review.json");
    let audit = base.join("private").join("audit.log");
    let mut m = meta("private_gold");
    m["review_record"] = json!(review.to_string_lossy());
    // 私有数据故意使用非合成值：不得套用公开合成约定
    let cases = [case(
        "g001",
        "患者欧阳娜娜 电话13912345678",
        &[("PHONE", "13912345678"), ("NAME", "欧阳娜娜")],
        &[],
    )];
    write_dataset(&dir, &m, &cases);
    write_json(&review, &review_for(&m));
    PrivateFixture {
        base,
        repo,
        dir,
        review,
        audit,
    }
}

fn private_cfg(f: &PrivateFixture) -> RunConfig {
    RunConfig {
        dataset: f.dir.clone(),
        report: None,
        json: None,
        min_precision: 0.90,
        min_recall: 0.90,
        allow_private: true,
        audit_log: Some(f.audit.clone()),
        repo_root: Some(f.repo.clone()),
    }
}

#[test]
fn e8_private_gold_admission() {
    let f = private_fixture("e8");

    // 正常准入
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(&private_cfg(&f), &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let audit = fs::read_to_string(&f.audit).expect("audit log written");
    assert!(audit.contains("ds-v0.1.0"), "{audit}");
    assert!(audit.contains("load"), "{audit}");
    assert!(audit.contains("export"), "{audit}");
    assert!(
        !audit.contains("13912345678"),
        "audit leaks sample value: {audit}"
    );
    assert!(
        !audit.contains("欧阳娜娜"),
        "audit leaks sample value: {audit}"
    );

    // 缺 --allow-private
    let mut c = private_cfg(&f);
    c.allow_private = false;
    let (code, _o, e) = run_to_strings(&c);
    assert_eq!(code, 2, "{e}");

    // 缺 --audit-log
    let mut c = private_cfg(&f);
    c.audit_log = None;
    assert_eq!(run_to_strings(&c).0, 2);

    // 数据在仓库内
    let mut c = private_cfg(&f);
    c.repo_root = Some(f.base.clone());
    assert_eq!(run_to_strings(&c).0, 2);

    // 复核记录在仓库内
    let inside = f.repo.join("review.json");
    fs::copy(&f.review, &inside).unwrap();
    let mut m = meta("private_gold");
    m["review_record"] = json!(inside.to_string_lossy());
    let cases = [case(
        "g001",
        "患者欧阳娜娜 电话13912345678",
        &[("PHONE", "13912345678")],
        &[],
    )];
    write_dataset(&f.dir, &m, &cases);
    write_json(&f.review, &review_for(&m));
    assert_eq!(run_to_strings(&private_cfg(&f)).0, 2);

    // 审计日志在仓库内
    let mut m = meta("private_gold");
    m["review_record"] = json!(f.review.to_string_lossy());
    write_dataset(&f.dir, &m, &cases);
    write_json(&f.review, &review_for(&m));
    let mut c = private_cfg(&f);
    c.audit_log = Some(f.repo.join("audit.log"));
    assert_eq!(run_to_strings(&c).0, 2);

    // 复核未通过
    let mut r = review_for(&m);
    r["result"] = json!("pending");
    write_json(&f.review, &r);
    assert_eq!(run_to_strings(&private_cfg(&f)).0, 2);

    // 复核记录缺文件
    fs::remove_file(&f.review).unwrap();
    assert_eq!(run_to_strings(&private_cfg(&f)).0, 2);

    // 私有报告仍满足去原文
    let mut m2 = meta("private_gold");
    m2["review_record"] = json!(f.review.to_string_lossy());
    write_dataset(&f.dir, &m2, &cases);
    write_json(&f.review, &review_for(&m2));
    let mut c = private_cfg(&f);
    let md_path = f.base.join("private-report.md");
    let js_path = f.base.join("private-report.json");
    c.report = Some(md_path.clone());
    c.json = Some(js_path.clone());
    let (code, _o, e) = run_to_strings(&c);
    assert_eq!(code, 0, "{e}");
    let md = fs::read_to_string(&md_path).unwrap();
    let js = fs::read_to_string(&js_path).unwrap();
    for hay in [&md, &js] {
        assert!(!hay.contains("13912345678"), "private report leaks value");
        assert!(!hay.contains("欧阳娜娜"), "private report leaks value");
    }
}

// ---------------------------------------------------------------- E9

#[test]
fn e9_surface_variants_and_alternative_credential_forms() {
    let base = temp_base("e9");
    let dir = base.join("ds");
    let plus = "+86 138-0013-8001";
    let spaced = "138-0013-8002";
    let fullwidth = "１３８００１３８００３";
    let akia = "AKIAIOSFODNN7SYNTHET";
    let ghp = "ghp_ABCDEFGHIJKLMNOPQRST";
    let text = format!("甲 {plus} 乙 {spaced} 丙 {fullwidth} 丁 {akia} 戊 {ghp} 己");
    let c = case(
        "g001",
        &text,
        &[
            ("PHONE", plus),
            ("PHONE", spaced),
            ("PHONE", fullwidth),
            ("CRED", akia),
            ("CRED", ghp),
        ],
        &[],
    );
    public_dataset(&dir, &[c]);
    let ds = load_dataset(&dir, &public_opts(&base)).expect("variants must load");
    assert_eq!(ds.cases[0].gold.len(), 5);
}

// ---------------------------------------------------------------- E10

struct BrokenDetector;

impl Detector for BrokenDetector {
    fn detect(&self, _view: &NormalizedView) -> Vec<Entity> {
        vec![Entity {
            kind: EntityType::Phone,
            decoded_start: 900,
            decoded_end: 911,
            raw: Vec::new(),
            normalized: Vec::new(),
            from_number_literal: false,
            detector_revision: ldm_detector::DETECTOR_VERSION,
        }]
    }
}

#[test]
fn e10_mapping_failure_is_execution_error() {
    let base = temp_base("e10");
    let dir = base.join("ds");
    public_dataset(
        &dir,
        &[case(
            "g001",
            "客户电话13800138001",
            &[("PHONE", "13800138001")],
            &[],
        )],
    );
    let ds = load_dataset(&dir, &public_opts(&base)).unwrap();
    let e = evaluate(&ds, &BrokenDetector).unwrap_err();
    assert!(matches!(e, EvalError::Mapping { .. }), "{e}");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_detector(&cfg(&dir, &base), &BrokenDetector, &mut out, &mut err);
    assert_eq!(code, 2);
    let out = String::from_utf8(out).unwrap();
    assert!(
        !out.contains("受支持类型"),
        "must not emit a passing report: {out}"
    );
}

// ---------------------------------------------------------------- E11

#[test]
fn e11_gate_scope_single_type_below_threshold_exits_1() {
    let base = temp_base("e11");
    let dir = base.join("ds");
    let mut nums = Vec::new();
    for i in 0..40 {
        nums.push(format!("13800{i:06}"));
    }
    let bad_email = "zhang.san@example.c"; // TLD 长度 1：检测器不产出 EMAIL
    let text = format!("{} {bad_email}", nums.join("，"));
    let mut gold: Vec<(&str, &str)> = nums.iter().map(|n| ("PHONE", n.as_str())).collect();
    gold.push(("EMAIL", bad_email));
    public_dataset(&dir, &[case("g001", &text, &gold, &[])]);

    let ds = load_dataset(&dir, &public_opts(&base)).unwrap();
    let outcome = evaluate(&ds, &ldm_eval::RealDetector).unwrap();
    let micro = &outcome.metrics.micro;
    assert!(
        micro.recall.unwrap() >= 0.90,
        "micro recall should still pass: {:?}",
        micro.recall
    );
    let email = outcome
        .metrics
        .supported
        .iter()
        .find(|t| t.ty == "EMAIL")
        .unwrap();
    assert_eq!(email.recall, Some(0.0));

    let (code, out, err) = run_to_strings(&cfg(&dir, &base));
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("EMAIL"), "report should name the failing type");
}

// ---------------------------------------------------------------- E12

#[test]
fn e12_structure_validation_and_gold_count() {
    let base = temp_base("e12");

    // controls 不计入金标 N
    let dir = base.join("controls");
    let text = "电话13800138001 订单ORD20240301001 时间戳1717000000";
    let m = public_dataset(
        &dir,
        &[case(
            "g001",
            text,
            &[("PHONE", "13800138001")],
            &[
                ("ORDER_ID", "ORD20240301001", "order"),
                ("TIMESTAMP", "1717000000", "timestamp"),
            ],
        )],
    );
    let ds = load_dataset(&dir, &public_opts(&base)).unwrap();
    assert_eq!(ds.cases[0].gold.len(), 1);
    assert_eq!(ds.cases[0].controls.len(), 2);
    let outcome = evaluate(&ds, &ldm_eval::RealDetector).unwrap();
    assert_eq!(outcome.gold_total, 1, "controls must not enter gold N");
    let report = ldm_eval::build_report(&ds, &outcome, 0.90, 0.90);
    assert_eq!(report.gold_total, 1);
    let js: Value = serde_json::from_str(&render_json(&report)).unwrap();
    assert_eq!(js["dataset"]["gold_total"], 1);
    let _ = m;

    // 越界
    let d = base.join("oob");
    public_dataset(
        &d,
        &[case_spans(
            "g001",
            "电话13800138001",
            &[("PHONE", 2, 99)],
            &[],
        )],
    );
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 非 UTF-8 字符边界
    let d = base.join("boundary");
    public_dataset(
        &d,
        &[case_spans(
            "g001",
            "电话13800138001",
            &[("PHONE", 1, 14)],
            &[],
        )],
    );
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 未知类型
    let d = base.join("unknown");
    public_dataset(
        &d,
        &[case_spans(
            "g001",
            "电话13800138001",
            &[("SSN", 6, 17)],
            &[],
        )],
    );
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // gold/control 角色冲突
    let d = base.join("conflict");
    public_dataset(
        &d,
        &[case_spans(
            "g001",
            "电话13800138001",
            &[("PHONE", 6, 17)],
            &[("PHONE", 6, 17)],
        )],
    );
    assert!(load_dataset(&d, &public_opts(&base)).is_err());

    // 缺 Schema / 生成器 / 标注指南 / 创建时检测版本
    for field in [
        "eval_schema_version",
        "generator_version",
        "annotation_guide_version",
        "created_with",
    ] {
        let d = base.join(format!("missing-{field}"));
        let mut m = meta("public_synthetic");
        m.as_object_mut().unwrap().remove(field);
        write_dataset(
            &d,
            &m,
            &[case(
                "g001",
                "电话13800138001",
                &[("PHONE", "13800138001")],
                &[],
            )],
        );
        write_json(&d.join("review.json"), &review_for(&m));
        assert!(
            load_dataset(&d, &public_opts(&base)).is_err(),
            "missing {field} must be rejected"
        );
    }

    // unit / offset_unit 取值
    for (field, value) in [("unit", "text"), ("offset_unit", "char")] {
        let d = base.join(format!("bad-{field}"));
        let mut m = meta("public_synthetic");
        m[field] = json!(value);
        write_dataset(
            &d,
            &m,
            &[case(
                "g001",
                "电话13800138001",
                &[("PHONE", "13800138001")],
                &[],
            )],
        );
        write_json(&d.join("review.json"), &review_for(&m));
        assert!(load_dataset(&d, &public_opts(&base)).is_err());
    }

    // 渲染不崩
    let _ = render_markdown(&report);
}
