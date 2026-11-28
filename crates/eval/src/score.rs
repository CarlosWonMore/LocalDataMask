//! 实体级计分与双视角指标（design §1）。

use std::collections::BTreeMap;

use crate::dataset::{is_supported, SUPPORTED_TYPES, UNSUPPORTED_TYPES};

/// 一条参与匹配的实体跨度（金标或预测）。类型使用评测注册表标签。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub ty: String,
    pub start: usize,
    pub end: usize,
}

impl Judged {
    pub fn new(ty: &str, start: usize, end: usize) -> Self {
        Self {
            ty: ty.to_string(),
            start,
            end,
        }
    }
}

/// 不含原文的错误行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorRow {
    pub id: String,
    pub ty: String,
    pub class: String,
    pub gold_type: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct CaseScore {
    /// 全部类型的命中数（当前只会出现在受支持类型上）。
    pub tp: usize,
    /// 全部未匹配预测数。
    pub fp: usize,
    /// 全部未匹配金标数。
    pub fn_: usize,
    pub errors: Vec<ErrorRow>,
    pub gold_by_type: BTreeMap<String, usize>,
    pub tp_by_type: BTreeMap<String, usize>,
    pub fp_by_type: BTreeMap<String, usize>,
    pub fn_by_type: BTreeMap<String, usize>,
}

impl CaseScore {
    fn bump(map: &mut BTreeMap<String, usize>, key: &str) {
        *map.entry(key.to_string()).or_insert(0) += 1;
    }
}

fn overlaps(a: &Judged, b: &Judged) -> bool {
    a.start < b.end && b.start < a.end
}

/// 精确一对一匹配：类型与起止字节完全一致；重复预测只计一个 TP。
pub fn score_case(gold: &[Judged], preds: &[Judged]) -> CaseScore {
    let mut score = CaseScore::default();
    for g in gold {
        CaseScore::bump(&mut score.gold_by_type, &g.ty);
    }

    let mut pred_used = vec![false; preds.len()];
    let mut gold_matched = vec![false; gold.len()];

    for (gi, g) in gold.iter().enumerate() {
        for (pi, p) in preds.iter().enumerate() {
            if pred_used[pi] {
                continue;
            }
            if p.ty == g.ty && p.start == g.start && p.end == g.end {
                pred_used[pi] = true;
                gold_matched[gi] = true;
                score.tp += 1;
                if is_supported(&g.ty) {
                    CaseScore::bump(&mut score.tp_by_type, &g.ty);
                }
                break;
            }
        }
    }

    // 未命中的金标 -> FN + 错误分类
    for (gi, g) in gold.iter().enumerate() {
        if gold_matched[gi] {
            continue;
        }
        score.fn_ += 1;
        let mut same_type_overlap = false;
        let mut any_overlap = false;
        for (pi, p) in preds.iter().enumerate() {
            if pred_used[pi] || !overlaps(g, p) {
                continue;
            }
            any_overlap = true;
            if p.ty == g.ty {
                same_type_overlap = true;
            }
        }
        let class = if same_type_overlap {
            "boundary"
        } else if any_overlap {
            "type-mismatch"
        } else {
            "miss"
        };
        if is_supported(&g.ty) {
            CaseScore::bump(&mut score.fn_by_type, &g.ty);
        }
        score.errors.push(ErrorRow {
            id: String::new(),
            ty: g.ty.clone(),
            class: class.to_string(),
            gold_type: None,
        });
    }

    // 未匹配预测 -> FP + 错误分类
    for (pi, p) in preds.iter().enumerate() {
        if pred_used[pi] {
            continue;
        }
        score.fp += 1;
        if is_supported(&p.ty) {
            CaseScore::bump(&mut score.fp_by_type, &p.ty);
        }
        let unsupported_hit = gold
            .iter()
            .find(|g| !is_supported(&g.ty) && overlaps(g, p))
            .map(|g| g.ty.clone());
        let class = if unsupported_hit.is_some() {
            "fp-unsupported-overlap"
        } else {
            "fp-other"
        };
        score.errors.push(ErrorRow {
            id: String::new(),
            ty: p.ty.clone(),
            class: class.to_string(),
            gold_type: unsupported_hit,
        });
    }

    score
}

// ---------------------------------------------------------------- 聚合

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub gold: usize,
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
}

#[derive(Debug, Clone)]
pub struct TypeMetric {
    pub ty: String,
    pub counts: Counts,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct MicroMetric {
    pub counts: Counts,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
}

#[derive(Debug, Clone, Copy)]
pub struct Coverage {
    pub tp: usize,
    pub gold: usize,
    pub value: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct Metrics {
    pub supported: Vec<TypeMetric>,
    pub micro: MicroMetric,
    pub coverage: Coverage,
    pub unsupported: Vec<String>,
    pub errors: Vec<ErrorRow>,
}

#[derive(Debug, Clone)]
pub struct ScoredCase {
    pub id: String,
    pub score: CaseScore,
}

fn ratio(num: usize, den: usize) -> Option<f64> {
    if den == 0 {
        None
    } else {
        Some(num as f64 / den as f64)
    }
}

fn f1_of(p: Option<f64>, r: Option<f64>) -> Option<f64> {
    match (p, r) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        (Some(_), Some(_)) => Some(0.0),
        _ => None,
    }
}

fn type_metric(ty: &str, c: Counts) -> TypeMetric {
    let precision = ratio(c.tp, c.tp + c.fp);
    let recall = ratio(c.tp, c.tp + c.fn_);
    TypeMetric {
        ty: ty.to_string(),
        counts: c,
        precision,
        recall,
        f1: f1_of(precision, recall),
    }
}

pub fn aggregate(scored: &[ScoredCase]) -> Metrics {
    let mut per: BTreeMap<String, Counts> = SUPPORTED_TYPES
        .iter()
        .map(|t| ((*t).to_string(), Counts::default()))
        .collect();
    let mut unsupported: Vec<String> = Vec::new();
    let mut errors: Vec<ErrorRow> = Vec::new();
    let mut gold_all = 0usize;

    for sc in scored {
        for (t, n) in &sc.score.gold_by_type {
            gold_all += n;
            if let Some(c) = per.get_mut(t) {
                c.gold += n;
            } else if !unsupported.contains(t) {
                unsupported.push(t.clone());
            }
        }
        for (t, n) in &sc.score.tp_by_type {
            if let Some(c) = per.get_mut(t) {
                c.tp += n;
            }
        }
        for (t, n) in &sc.score.fp_by_type {
            if let Some(c) = per.get_mut(t) {
                c.fp += n;
            }
        }
        for (t, n) in &sc.score.fn_by_type {
            if let Some(c) = per.get_mut(t) {
                c.fn_ += n;
            }
        }
        errors.extend(sc.score.errors.iter().cloned());
    }

    // 未支持类型按注册表顺序稳定输出
    unsupported.sort_by_key(|t| {
        UNSUPPORTED_TYPES
            .iter()
            .position(|u| u == t)
            .unwrap_or(usize::MAX)
    });

    let supported: Vec<TypeMetric> = SUPPORTED_TYPES
        .iter()
        .map(|t| type_metric(t, per.get(*t).copied().unwrap_or_default()))
        .collect();

    let micro_counts = Counts {
        gold: supported.iter().map(|t| t.counts.gold).sum(),
        tp: supported.iter().map(|t| t.counts.tp).sum(),
        fp: supported.iter().map(|t| t.counts.fp).sum(),
        fn_: supported.iter().map(|t| t.counts.fn_).sum(),
    };
    let micro_precision = ratio(micro_counts.tp, micro_counts.tp + micro_counts.fp);
    let micro_recall = ratio(micro_counts.tp, micro_counts.tp + micro_counts.fn_);
    let micro = MicroMetric {
        counts: micro_counts,
        precision: micro_precision,
        recall: micro_recall,
        f1: f1_of(micro_precision, micro_recall),
    };

    let coverage = Coverage {
        tp: micro_counts.tp,
        gold: gold_all,
        value: ratio(micro_counts.tp, gold_all),
    };

    Metrics {
        supported,
        micro,
        coverage,
        unsupported,
        errors,
    }
}
