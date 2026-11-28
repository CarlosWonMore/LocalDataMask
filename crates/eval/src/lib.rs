//! `ldm-eval`：本地数据脱敏检测器的评测运行器。
//!
//! 只测「归一化 → 规则 → 实体跨度」，不测替换、回填或工具执行。
//! 公开合成集仅用于 CI 回归冒烟，不得作为真实业务能力结论。

use std::io::Write;
use std::path::PathBuf;

use ldm_core::model::Entity;
use ldm_core::normalize::NormalizedView;

pub mod dataset;
pub mod report;
pub mod score;
pub mod synthetic;

pub use dataset::{
    append_audit, load_dataset, repo_root_default, Case, CreatedWith, DataKind, Dataset, EvalError,
    LoadOptions, Meta, Span, CONTROL_ONLY_TYPES, SUPPORTED_TYPES, UNSUPPORTED_TYPES,
};
pub use report::{build_report, render_json, render_markdown, Gates, Report, SYNTHETIC_BANNER};
pub use score::{
    aggregate, score_case, CaseScore, Counts, Coverage, ErrorRow, Judged, Metrics, MicroMetric,
    ScoredCase, TypeMetric,
};

/// 运行器版本（与数据集版本、检测器版本分开记录）。
pub const RUNNER_VERSION: &str = "1";

// ---------------------------------------------------------------- 检测器接口

/// 检测器抽象，便于测试注入无法映射的跨度。
pub trait Detector {
    fn detect(&self, view: &NormalizedView) -> Vec<Entity>;
}

pub struct RealDetector;

impl Detector for RealDetector {
    fn detect(&self, view: &NormalizedView) -> Vec<Entity> {
        ldm_detector::detect(view, &ldm_detector::DetectOptions::default())
    }
}

// ---------------------------------------------------------------- 评测

#[derive(Debug, Clone)]
pub struct Outcome {
    pub metrics: Metrics,
    pub case_count: usize,
    pub gold_total: usize,
}

pub fn evaluate(ds: &Dataset, detector: &dyn Detector) -> Result<Outcome, EvalError> {
    let mut scored: Vec<ScoredCase> = Vec::with_capacity(ds.cases.len());
    let mut gold_total = 0usize;

    for case in &ds.cases {
        gold_total += case.gold.len();
        let view = NormalizedView::build(&case.text);
        let entities = detector.detect(&view);

        let mut preds: Vec<Judged> = Vec::with_capacity(entities.len());
        for e in &entities {
            // 映射失败表示本次执行无效：直接失败，禁止丢弃预测后继续算分。
            let (start, end) = view
                .map_back(e.decoded_start, e.decoded_end)
                .ok_or_else(|| EvalError::Mapping {
                    case: case.id.clone(),
                })?;
            if start >= end
                || end > case.text.len()
                || !case.text.is_char_boundary(start)
                || !case.text.is_char_boundary(end)
            {
                return Err(EvalError::Mapping {
                    case: case.id.clone(),
                });
            }
            preds.push(Judged::new(e.kind.tag(), start, end));
        }

        let gold: Vec<Judged> = case
            .gold
            .iter()
            .map(|g| Judged::new(&g.ty, g.start, g.end))
            .collect();

        let mut score = score::score_case(&gold, &preds);
        for row in &mut score.errors {
            row.id.clone_from(&case.id);
        }
        scored.push(ScoredCase {
            id: case.id.clone(),
            score,
        });
    }

    Ok(Outcome {
        metrics: aggregate(&scored),
        case_count: ds.cases.len(),
        gold_total,
    })
}

// ---------------------------------------------------------------- 运行配置与入口

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub dataset: PathBuf,
    pub report: Option<PathBuf>,
    pub json: Option<PathBuf>,
    pub min_precision: f64,
    pub min_recall: f64,
    pub allow_private: bool,
    pub audit_log: Option<PathBuf>,
    pub repo_root: Option<PathBuf>,
}

impl RunConfig {
    pub fn new(dataset: impl Into<PathBuf>) -> Self {
        Self {
            dataset: dataset.into(),
            report: None,
            json: None,
            min_precision: 0.90,
            min_recall: 0.90,
            allow_private: false,
            audit_log: None,
            repo_root: None,
        }
    }
}

/// CLI 入口，返回进程退出码（0 达标 / 1 底线未达标 / 2 数据或执行错误）。
pub fn run(cfg: &RunConfig, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    run_with_detector(cfg, &RealDetector, out, err)
}

pub fn run_with_detector(
    cfg: &RunConfig,
    detector: &dyn Detector,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let opts = LoadOptions {
        allow_private: cfg.allow_private,
        audit_log: cfg.audit_log.clone(),
        repo_root: cfg.repo_root.clone().unwrap_or_else(repo_root_default),
    };

    let ds = match load_dataset(&cfg.dataset, &opts) {
        Ok(ds) => ds,
        Err(e) => {
            let _ = writeln!(err, "ldm-eval: error: {e}");
            return e.exit_code();
        }
    };

    if ds.meta.data_kind == DataKind::PrivateGold {
        if let Some(audit) = opts.audit_log.as_ref() {
            if let Err(e) = append_audit(audit, &ds.meta.version, "load", "ok") {
                let _ = writeln!(err, "ldm-eval: error: {e}");
                return e.exit_code();
            }
        }
    }

    let outcome = match evaluate(&ds, detector) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "ldm-eval: error: {e}");
            return e.exit_code();
        }
    };

    let report = build_report(&ds, &outcome, cfg.min_precision, cfg.min_recall);
    let markdown = render_markdown(&report);
    let json = render_json(&report);

    if let Some(path) = cfg.report.as_ref() {
        if let Err(e) = write_output(path, markdown.as_bytes()) {
            let _ = writeln!(err, "ldm-eval: error: {e}");
            return e.exit_code();
        }
    }
    if let Some(path) = cfg.json.as_ref() {
        if let Err(e) = write_output(path, json.as_bytes()) {
            let _ = writeln!(err, "ldm-eval: error: {e}");
            return e.exit_code();
        }
    }

    let _ = write!(out, "{markdown}");

    if ds.meta.data_kind == DataKind::PrivateGold {
        if let Some(audit) = opts.audit_log.as_ref() {
            if let Err(e) = append_audit(audit, &ds.meta.version, "export", "ok") {
                let _ = writeln!(err, "ldm-eval: error: {e}");
                return e.exit_code();
            }
        }
    }

    if report.gates.passed() {
        0
    } else {
        1
    }
}

fn write_output(path: &std::path::Path, bytes: &[u8]) -> Result<(), EvalError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| EvalError::io(parent, e.to_string()))?;
        }
    }
    std::fs::write(path, bytes).map_err(|e| EvalError::io(path, e.to_string()))
}

// ---------------------------------------------------------------- 参数解析

pub fn run_cli(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match parse_args(args) {
        Ok(cfg) => run(&cfg, out, err),
        Err(msg) => {
            let _ = writeln!(err, "ldm-eval: error: {msg}\n{USAGE}");
            2
        }
    }
}

const USAGE: &str = "usage: ldm-eval --dataset <dir> [--report <md>] [--json <json>] \
[--min-precision <f>] [--min-recall <f>] [--allow-private] [--audit-log <path>]";

fn take_value(args: &[String], i: &mut usize, what: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("`{what}` requires a value"))
}

pub fn parse_args(args: &[String]) -> Result<RunConfig, String> {
    let mut cfg = RunConfig::new("");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dataset" => {
                cfg.dataset = PathBuf::from(take_value(args, &mut i, "--dataset")?);
            }
            "--report" => {
                cfg.report = Some(PathBuf::from(take_value(args, &mut i, "--report")?));
            }
            "--json" => {
                cfg.json = Some(PathBuf::from(take_value(args, &mut i, "--json")?));
            }
            "--min-precision" => {
                let v = take_value(args, &mut i, "--min-precision")?;
                cfg.min_precision = parse_ratio(&v, "--min-precision")?;
            }
            "--min-recall" => {
                let v = take_value(args, &mut i, "--min-recall")?;
                cfg.min_recall = parse_ratio(&v, "--min-recall")?;
            }
            "--allow-private" => cfg.allow_private = true,
            "--audit-log" => {
                cfg.audit_log = Some(PathBuf::from(take_value(args, &mut i, "--audit-log")?));
            }
            "-h" | "--help" => return Err(USAGE.to_string()),
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }

    if cfg.dataset.as_os_str().is_empty() {
        return Err("`--dataset` is required".to_string());
    }
    Ok(cfg)
}

fn parse_ratio(v: &str, flag: &str) -> Result<f64, String> {
    let f: f64 = v
        .parse()
        .map_err(|_| format!("`{flag}` expects a number in [0, 1]"))?;
    if !(0.0..=1.0).contains(&f) {
        return Err(format!("`{flag}` expects a number in [0, 1]"));
    }
    Ok(f)
}
