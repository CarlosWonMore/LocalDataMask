//! 安全报告 DTO 与两种渲染格式（design §4）。
//!
//! Markdown 与 JSON 共用同一份结构；JSON 使用白名单字段，
//! 不序列化任何原文、金标值、预测原值或规范化值。

use serde_json::{json, Map, Value};

use crate::dataset::{CreatedWith, Dataset};
use crate::score::Metrics;
use crate::{Outcome, RUNNER_VERSION};

#[derive(Debug, Clone)]
pub struct Gates {
    pub min_precision: f64,
    pub min_recall: f64,
    pub failed: Vec<String>,
}

impl Gates {
    pub fn passed(&self) -> bool {
        self.failed.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub dataset_version: String,
    pub data_kind: String,
    pub unit: String,
    pub offset_unit: String,
    pub cases: usize,
    pub gold_total: usize,
    pub created_with: CreatedWith,
    pub metrics: Metrics,
    pub gates: Gates,
    pub notes: Vec<String>,
    pub public_synthetic: bool,
}

/// 用于公开合成集的禁止性用途标注。
pub const SYNTHETIC_BANNER: &str = "[!] 合成集不得作为业务能力结论";

const EPS: f64 = 1e-9;

fn compute_gates(metrics: &Metrics, min_precision: f64, min_recall: f64) -> Gates {
    let mut failed = Vec::new();
    for t in &metrics.supported {
        if t.counts.gold == 0 {
            continue;
        }
        if let Some(p) = t.precision {
            if p + EPS < min_precision {
                failed.push(format!("{}.precision", t.ty));
            }
        }
        if let Some(r) = t.recall {
            if r + EPS < min_recall {
                failed.push(format!("{}.recall", t.ty));
            }
        }
    }
    if let Some(p) = metrics.micro.precision {
        if p + EPS < min_precision {
            failed.push("micro.precision".into());
        }
    }
    if let Some(r) = metrics.micro.recall {
        if r + EPS < min_recall {
            failed.push("micro.recall".into());
        }
    }
    Gates {
        min_precision,
        min_recall,
        failed,
    }
}

pub fn build_report(
    ds: &Dataset,
    outcome: &Outcome,
    min_precision: f64,
    min_recall: f64,
) -> Report {
    let metrics = outcome.metrics.clone();
    let gates = compute_gates(&metrics, min_precision, min_recall);
    let public_synthetic = ds.meta.data_kind == crate::dataset::DataKind::PublicSynthetic;
    let mut notes = Vec::new();
    if public_synthetic {
        notes.push("synthetic dataset: results are not a business capability conclusion".into());
    } else {
        notes.push("private gold dataset: report exported without sample values".into());
    }
    if metrics.unsupported.is_empty() {
        notes.push("no unsupported gold types observed".into());
    }

    Report {
        dataset_version: ds.meta.version.clone(),
        data_kind: ds.meta.data_kind.as_str().to_string(),
        unit: ds.meta.unit.clone(),
        offset_unit: ds.meta.offset_unit.clone(),
        cases: outcome.case_count,
        gold_total: outcome.gold_total,
        created_with: ds.meta.created_with.clone(),
        metrics,
        gates,
        notes,
        public_synthetic,
    }
}

// ---------------------------------------------------------------- JSON

pub fn render_json(report: &Report) -> String {
    let supported: Vec<Value> = report
        .metrics
        .supported
        .iter()
        .map(|t| {
            json!({
                "type": &t.ty,
                "gold": t.counts.gold,
                "tp": t.counts.tp,
                "fp": t.counts.fp,
                "fn": t.counts.fn_,
                "precision": t.precision,
                "recall": t.recall,
                "f1": t.f1,
            })
        })
        .collect();

    let errors: Vec<Value> = report
        .metrics
        .errors
        .iter()
        .map(|e| {
            let mut obj = Map::new();
            obj.insert("id".into(), json!(e.id));
            obj.insert("type".into(), json!(e.ty));
            obj.insert("class".into(), json!(e.class));
            if let Some(g) = &e.gold_type {
                obj.insert("gold_type".into(), json!(g));
            }
            Value::Object(obj)
        })
        .collect();

    let cw = &report.created_with;
    let value = json!({
        "runner_version": RUNNER_VERSION,
        "dataset": {
            "version": &report.dataset_version,
            "kind": &report.data_kind,
            "unit": &report.unit,
            "offset_unit": &report.offset_unit,
            "cases": report.cases,
            "gold_total": report.gold_total,
            "created_with": {
                "detector_revision": cw.detector_revision,
                "rules_checksum": &cw.rules_checksum,
                "normalization_version": cw.normalization_version,
            },
        },
        "detector": {
            "revision": ldm_detector::DETECTOR_VERSION,
            "rules_checksum": ldm_detector::rules_checksum().to_string(),
            "normalization_version": ldm_core::normalize::NORMALIZATION_VERSION,
        },
        "metrics": {
            "supported": supported,
            "micro": {
                "tp": report.metrics.micro.counts.tp,
                "fp": report.metrics.micro.counts.fp,
                "fn": report.metrics.micro.counts.fn_,
                "precision": report.metrics.micro.precision,
                "recall": report.metrics.micro.recall,
                "f1": report.metrics.micro.f1,
            },
            "coverage": {
                "tp": report.metrics.coverage.tp,
                "gold": report.metrics.coverage.gold,
                "value": report.metrics.coverage.value,
            },
        },
        "unsupported": &report.metrics.unsupported,
        "errors": errors,
        "gates": {
            "min_precision": report.gates.min_precision,
            "min_recall": report.gates.min_recall,
            "failed": &report.gates.failed,
        },
        "notes": &report.notes,
    });

    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

// ---------------------------------------------------------------- Markdown

fn fmt_ratio(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:.4}"),
        None => "-".to_string(),
    }
}

pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();

    if report.public_synthetic {
        out.push_str(SYNTHETIC_BANNER);
        out.push_str("\n\n");
    }

    out.push_str("# 评测报告\n\n");
    out.push_str(&format!(
        "数据集 {}（{} / {} / {}）· 用例 {} · 金标 {}\n",
        report.dataset_version,
        report.data_kind,
        report.unit,
        report.offset_unit,
        report.cases,
        report.gold_total
    ));
    out.push_str(&format!(
        "运行器 {} · 检测器修订 {} · 规则校验和 {} · 归一化版本 {}\n",
        RUNNER_VERSION,
        ldm_detector::DETECTOR_VERSION,
        ldm_detector::rules_checksum(),
        ldm_core::normalize::NORMALIZATION_VERSION
    ));
    out.push_str(&format!(
        "数据创建于检测器修订 {} · 规则校验和 {} · 归一化版本 {}\n\n",
        report.created_with.detector_revision,
        report.created_with.rules_checksum,
        report.created_with.normalization_version
    ));

    out.push_str("## 受支持类型\n\n");
    out.push_str("| 类型 | 金标 | TP | FP | FN | P | R | F1 |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for t in &report.metrics.supported {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            t.ty,
            t.counts.gold,
            t.counts.tp,
            t.counts.fp,
            t.counts.fn_,
            fmt_ratio(t.precision),
            fmt_ratio(t.recall),
            fmt_ratio(t.f1)
        ));
    }

    let m = &report.metrics.micro;
    out.push_str("\n## 受支持合计（micro）\n\n");
    out.push_str(&format!(
        "TP {} · FP {} · FN {} · P {} · R {} · F1 {}\n",
        m.counts.tp,
        m.counts.fp,
        m.counts.fn_,
        fmt_ratio(m.precision),
        fmt_ratio(m.recall),
        fmt_ratio(m.f1)
    ));

    let cov = report.metrics.coverage;
    out.push_str("\n## 全类型检测覆盖率\n\n");
    out.push_str(&format!(
        "{} / {} = {}\n",
        cov.tp,
        cov.gold,
        fmt_ratio(cov.value)
    ));

    out.push_str("\n## 未支持类型\n\n");
    if report.metrics.unsupported.is_empty() {
        out.push_str("-\n");
    } else {
        out.push_str(&report.metrics.unsupported.join(" / "));
        out.push('\n');
    }

    out.push_str("\n## 错误分类（不含原文）\n\n");
    if report.metrics.errors.is_empty() {
        out.push_str("-\n");
    } else {
        out.push_str("| 用例 | 类型 | 分类 | 金标类型 |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for e in &report.metrics.errors {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                e.id,
                e.ty,
                e.class,
                e.gold_type.as_deref().unwrap_or("-")
            ));
        }
    }

    out.push_str("\n## 底线\n\n");
    out.push_str(&format!(
        "min-precision {} · min-recall {}\n",
        fmt_ratio(Some(report.gates.min_precision)),
        fmt_ratio(Some(report.gates.min_recall))
    ));
    if report.gates.passed() {
        out.push_str("结果：通过\n");
    } else {
        out.push_str(&format!(
            "结果：未达标（{}）\n",
            report.gates.failed.join(", ")
        ));
    }

    out
}
