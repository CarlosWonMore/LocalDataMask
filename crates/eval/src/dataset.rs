//! 数据集加载与准入校验（design §2、§3）。
//!
//! 所有错误只带用例 ID、字段路径与元数据键名，绝不回显被拒的原值。

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::synthetic;

/// 当前检测器产出的、纳入受支持 P/R/F1 的类型（v2 键名规则新增 SECRET/MRN/VISIT_NO）。
/// 已知技术债：硬编码清单，应改为从检测器枚举推导（本 change 只同步值、不做重构）。
pub const SUPPORTED_TYPES: &[&str] = &[
    "PHONE", "IDCARD", "BANKCARD", "EMAIL", "CRED", "SECRET", "MRN", "VISIT_NO",
];

/// 评测 Schema 接受、但当前检测器不产出的金标类型。
pub const UNSUPPORTED_TYPES: &[&str] = &["NAME", "DIAG", "IP", "USERNAME"];

/// 仅允许出现在 controls 的负例类型。
pub const CONTROL_ONLY_TYPES: &[&str] = &["ORDER_ID", "TIMESTAMP", "LONG_NUMBER"];

pub fn is_supported(ty: &str) -> bool {
    SUPPORTED_TYPES.contains(&ty)
}

pub fn is_registry_type(ty: &str) -> bool {
    SUPPORTED_TYPES.contains(&ty) || UNSUPPORTED_TYPES.contains(&ty)
}

pub fn is_control_type(ty: &str) -> bool {
    is_registry_type(ty) || CONTROL_ONLY_TYPES.contains(&ty)
}

// ---------------------------------------------------------------- 错误

#[derive(Debug)]
pub enum EvalError {
    Io { path: String, detail: String },
    Data(String),
    Mapping { case: String },
    PrivateAdmission(String),
}

impl EvalError {
    pub fn io(path: impl AsRef<Path>, detail: impl Into<String>) -> Self {
        Self::Io {
            path: path.as_ref().display().to_string(),
            detail: detail.into(),
        }
    }

    /// 数据、IO、检测执行、跨度映射与私有准入错误统一退出码 2。
    pub fn exit_code(&self) -> i32 {
        2
    }
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, detail } => write!(f, "io error at {path}: {detail}"),
            Self::Data(m) => write!(f, "dataset error: {m}"),
            Self::Mapping { case } => write!(
                f,
                "detection span mapping failed in case {case}; evaluation aborted"
            ),
            Self::PrivateAdmission(m) => write!(f, "private dataset admission rejected: {m}"),
        }
    }
}

impl std::error::Error for EvalError {}

// ---------------------------------------------------------------- 元数据

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataKind {
    PublicSynthetic,
    PrivateGold,
}

impl DataKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PublicSynthetic => "public_synthetic",
            Self::PrivateGold => "private_gold",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedWith {
    pub detector_revision: u64,
    pub rules_checksum: String,
    pub normalization_version: u64,
}

#[derive(Debug, Clone)]
pub struct Meta {
    pub version: String,
    pub data_kind: DataKind,
    pub eval_schema_version: String,
    pub unit: String,
    pub offset_unit: String,
    pub generator: String,
    pub generator_version: String,
    pub annotation_guide_version: String,
    pub seed: u64,
    pub generated_at: String,
    pub created_with: CreatedWith,
    pub review_status: String,
    pub review_record: String,
    pub tuning_isolation: String,
}

impl Meta {
    fn parse(v: &Value) -> Result<Self, EvalError> {
        let obj = v
            .as_object()
            .ok_or_else(|| EvalError::Data("dataset.json must be a JSON object".into()))?;

        let version = req_str(obj, "version", "dataset.json")?;
        if !valid_version(&version) {
            return Err(EvalError::Data(
                "dataset.json: `version` must match ds-v<x>.<y>.<z>".into(),
            ));
        }

        let data_kind = match req_str(obj, "data_kind", "dataset.json")?.as_str() {
            "public_synthetic" => DataKind::PublicSynthetic,
            "private_gold" => DataKind::PrivateGold,
            _ => {
                return Err(EvalError::Data(
                    "dataset.json: `data_kind` must be public_synthetic or private_gold".into(),
                ))
            }
        };

        let eval_schema_version = req_str(obj, "eval_schema_version", "dataset.json")?;
        if eval_schema_version != "1" {
            return Err(EvalError::Data(
                "dataset.json: unsupported `eval_schema_version` (runner understands \"1\")".into(),
            ));
        }

        let unit = req_str(obj, "unit", "dataset.json")?;
        if unit != "entity" {
            return Err(EvalError::Data(
                "dataset.json: `unit` must be `entity`".into(),
            ));
        }

        let offset_unit = req_str(obj, "offset_unit", "dataset.json")?;
        if offset_unit != "byte" {
            return Err(EvalError::Data(
                "dataset.json: `offset_unit` must be `byte`".into(),
            ));
        }

        let generator = req_str(obj, "generator", "dataset.json")?;
        let generator_version = req_str(obj, "generator_version", "dataset.json")?;
        let annotation_guide_version = req_str(obj, "annotation_guide_version", "dataset.json")?;
        let seed = req_u64(obj, "seed", "dataset.json")?;
        let generated_at = req_str(obj, "generated_at", "dataset.json")?;

        let cw = obj
            .get("created_with")
            .and_then(Value::as_object)
            .ok_or_else(|| EvalError::Data("dataset.json: missing `created_with` object".into()))?;
        let created_with = CreatedWith {
            detector_revision: req_u64(cw, "detector_revision", "dataset.json: created_with")?,
            rules_checksum: req_str(cw, "rules_checksum", "dataset.json: created_with")?,
            normalization_version: req_u64(
                cw,
                "normalization_version",
                "dataset.json: created_with",
            )?,
        };

        let review_status = req_str(obj, "review_status", "dataset.json")?;
        let review_record = req_str(obj, "review_record", "dataset.json")?;
        let tuning_isolation = req_str(obj, "tuning_isolation", "dataset.json")?;

        Ok(Self {
            version,
            data_kind,
            eval_schema_version,
            unit,
            offset_unit,
            generator,
            generator_version,
            annotation_guide_version,
            seed,
            generated_at,
            created_with,
            review_status,
            review_record,
            tuning_isolation,
        })
    }
}

// ---------------------------------------------------------------- 用例

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub ty: String,
    pub start: usize,
    pub end: usize,
    pub intent: String,
}

#[derive(Debug, Clone)]
pub struct Case {
    pub id: String,
    pub text: String,
    pub gold: Vec<Span>,
    pub controls: Vec<Span>,
}

#[derive(Debug)]
pub struct Dataset {
    pub meta: Meta,
    pub dir: PathBuf,
    pub cases: Vec<Case>,
}

// ---------------------------------------------------------------- 加载选项

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub allow_private: bool,
    pub audit_log: Option<PathBuf>,
    pub repo_root: PathBuf,
}

impl LoadOptions {
    pub fn public(repo_root: impl Into<PathBuf>) -> Self {
        Self {
            allow_private: false,
            audit_log: None,
            repo_root: repo_root.into(),
        }
    }
}

/// 编译期定位仓库根（`<repo>/crates/eval` 的上两级）。
pub fn repo_root_default() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("eval crate lives at <repo>/crates/eval")
        .to_path_buf()
}

// ---------------------------------------------------------------- 加载主流程

pub fn load_dataset(dir: &Path, opts: &LoadOptions) -> Result<Dataset, EvalError> {
    if !dir.is_dir() {
        return Err(EvalError::io(dir, "dataset directory not found"));
    }

    let meta_path = dir.join("dataset.json");
    let meta_raw =
        fs::read_to_string(&meta_path).map_err(|e| EvalError::io(&meta_path, e.to_string()))?;
    let meta_v: Value = serde_json::from_str(&meta_raw)
        .map_err(|e| EvalError::Data(format!("dataset.json is not valid JSON: {e}")))?;
    let meta = Meta::parse(&meta_v)?;

    let review_path = resolve_review_path(dir, &opts.repo_root, &meta.review_record)?;

    if meta.data_kind == DataKind::PrivateGold {
        if !opts.allow_private {
            return Err(EvalError::PrivateAdmission(
                "`--allow-private` is required to run a private_gold dataset".into(),
            ));
        }
        let Some(audit) = opts.audit_log.as_ref() else {
            return Err(EvalError::PrivateAdmission(
                "`--audit-log` is required to run a private_gold dataset".into(),
            ));
        };
        let repo = canonical(&opts.repo_root)?;
        ensure_outside_repo(dir, &repo, "dataset path")?;
        ensure_outside_repo(&review_path, &repo, "review record")?;
        ensure_audit_outside(audit, &repo)?;
    }

    let review = read_review(&review_path)?;
    review.validate(&meta)?;

    let public = meta.data_kind == DataKind::PublicSynthetic;
    let cases = parse_cases(dir, public)?;

    Ok(Dataset {
        meta,
        dir: dir.to_path_buf(),
        cases,
    })
}

/// 私有访问与报告导出审计：只写时间、数字数据版本、操作与结果。
pub fn append_audit(path: &Path, version: &str, op: &str, result: &str) -> Result<(), EvalError> {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| EvalError::io(path, e.to_string()))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    writeln!(
        f,
        "ts={ts} dataset_version={version} op={op} result={result}"
    )
    .map_err(|e| EvalError::io(path, e.to_string()))
}

// ---------------------------------------------------------------- 复核记录

#[derive(Debug)]
struct Review {
    dataset_version: String,
    scope: String,
    result: String,
    reviewed_by: Option<String>,
    reviewed_at: Option<String>,
    eval_schema_version: String,
    generator_version: String,
    annotation_guide_version: String,
    created_with: CreatedWith,
}

fn read_review(path: &Path) -> Result<Review, EvalError> {
    let raw = fs::read_to_string(path).map_err(|e| EvalError::io(path, e.to_string()))?;
    let v: Value = serde_json::from_str(&raw)
        .map_err(|e| EvalError::Data(format!("review record is not valid JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| EvalError::Data("review record must be a JSON object".into()))?;
    let ctx = "review record";

    let cw = obj
        .get("created_with")
        .and_then(Value::as_object)
        .ok_or_else(|| EvalError::Data(format!("{ctx}: missing `created_with` object")))?;

    Ok(Review {
        dataset_version: req_str(obj, "dataset_version", ctx)?,
        scope: req_str(obj, "scope", ctx)?,
        result: req_str(obj, "result", ctx)?,
        reviewed_by: obj
            .get("reviewed_by")
            .and_then(Value::as_str)
            .map(str::to_string),
        reviewed_at: obj
            .get("reviewed_at")
            .and_then(Value::as_str)
            .map(str::to_string),
        eval_schema_version: req_str(obj, "eval_schema_version", ctx)?,
        generator_version: req_str(obj, "generator_version", ctx)?,
        annotation_guide_version: req_str(obj, "annotation_guide_version", ctx)?,
        created_with: CreatedWith {
            detector_revision: req_u64(cw, "detector_revision", ctx)?,
            rules_checksum: req_str(cw, "rules_checksum", ctx)?,
            normalization_version: req_u64(cw, "normalization_version", ctx)?,
        },
    })
}

impl Review {
    fn validate(&self, meta: &Meta) -> Result<(), EvalError> {
        let fail = |m: &str| Err(EvalError::Data(format!("review record: {m}")));
        if self.dataset_version != meta.version {
            return fail("`dataset_version` does not match dataset.json");
        }
        if self.scope.trim().is_empty() {
            return fail("`scope` must be non-empty");
        }
        if self.result != "passed" {
            return fail("`result` must be `passed`");
        }
        if self.reviewed_by.as_deref().unwrap_or("").trim().is_empty() {
            return fail("`reviewed_by` must be non-empty");
        }
        if self.reviewed_at.as_deref().unwrap_or("").trim().is_empty() {
            return fail("`reviewed_at` must be non-empty");
        }
        if self.eval_schema_version != meta.eval_schema_version
            || self.generator_version != meta.generator_version
            || self.annotation_guide_version != meta.annotation_guide_version
        {
            return fail("schema/generator/annotation-guide versions do not match dataset.json");
        }
        if self.created_with != meta.created_with {
            return fail("`created_with` does not match dataset.json");
        }
        if meta.review_status != "reviewed" {
            return Err(EvalError::Data(
                "dataset.json: `review_status` must be `reviewed` before the dataset can be loaded"
                    .into(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- 用例解析

fn parse_cases(dir: &Path, public: bool) -> Result<Vec<Case>, EvalError> {
    let path = dir.join("smoke.jsonl");
    let raw = fs::read_to_string(&path).map_err(|e| EvalError::io(&path, e.to_string()))?;
    let mut cases = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let v: Value = serde_json::from_str(line).map_err(|e| {
            EvalError::Data(format!("smoke.jsonl line {line_no}: invalid JSON: {e}"))
        })?;

        let id = v
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| EvalError::Data(format!("smoke.jsonl line {line_no}: missing `id`")))?
            .to_string();
        if !valid_case_id(&id) {
            return Err(EvalError::Data(format!(
                "smoke.jsonl line {line_no}: `id` must match g<digits> and carry no business semantics"
            )));
        }
        if !seen.insert(id.clone()) {
            return Err(EvalError::Data(format!("case {id}: duplicate id")));
        }

        let text = v
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| EvalError::Data(format!("case {id}: missing `text`")))?
            .to_string();

        let gold = parse_spans(&v, "gold", &id, &text, public, false)?;
        let controls = parse_spans(&v, "controls", &id, &text, public, true)?;

        for g in &gold {
            for c in &controls {
                if g.start == c.start && g.end == c.end {
                    return Err(EvalError::Data(format!(
                        "case {id}: span role conflict between gold and controls"
                    )));
                }
            }
        }

        cases.push(Case {
            id,
            text,
            gold,
            controls,
        });
    }

    if cases.is_empty() {
        return Err(EvalError::Data("smoke.jsonl contains no cases".into()));
    }
    Ok(cases)
}

fn parse_spans(
    v: &Value,
    key: &str,
    case_id: &str,
    text: &str,
    public: bool,
    control: bool,
) -> Result<Vec<Span>, EvalError> {
    let arr = match v.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => {
            return Err(EvalError::Data(format!(
                "case {case_id}: `{key}` must be an array"
            )))
        }
    };

    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let field = format!("{key}[{i}]");
        let obj = item
            .as_object()
            .ok_or_else(|| EvalError::Data(format!("case {case_id}: {field} must be an object")))?;

        let ty = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| EvalError::Data(format!("case {case_id}: {field}.type missing")))?
            .to_string();

        let known = if control {
            is_control_type(&ty)
        } else {
            is_registry_type(&ty)
        };
        if !known {
            return Err(EvalError::Data(format!(
                "case {case_id}: {field}.type `{ty}` is not in the evaluation registry"
            )));
        }

        let start = req_usize(obj, "start", case_id, &field)?;
        let end = req_usize(obj, "end", case_id, &field)?;
        if start >= end {
            return Err(EvalError::Data(format!(
                "case {case_id}: {field} requires start < end"
            )));
        }
        if end > text.len() {
            return Err(EvalError::Data(format!(
                "case {case_id}: {field} end is out of text bounds"
            )));
        }
        if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            return Err(EvalError::Data(format!(
                "case {case_id}: {field} is not on a UTF-8 character boundary"
            )));
        }

        if public && !synthetic::check(&ty, &text[start..end]) {
            return Err(EvalError::Data(format!(
                "case {case_id}: {field} violates the public synthetic `{ty}` convention"
            )));
        }

        out.push(Span {
            ty,
            start,
            end,
            intent: obj
                .get("intent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------- 辅助

fn req_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<String, EvalError> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| EvalError::Data(format!("{ctx}: missing or empty field `{key}`")))
}

fn req_u64(obj: &serde_json::Map<String, Value>, key: &str, ctx: &str) -> Result<u64, EvalError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| EvalError::Data(format!("{ctx}: missing integer field `{key}`")))
}

fn req_usize(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    case_id: &str,
    field: &str,
) -> Result<usize, EvalError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .ok_or_else(|| EvalError::Data(format!("case {case_id}: {field}.{key} missing")))
}

fn valid_case_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b.len() <= 9 && b[0] == b'g' && b[1..].iter().all(u8::is_ascii_digit)
}

fn valid_version(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("ds-v") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn resolve_review_path(dir: &Path, repo_root: &Path, record: &str) -> Result<PathBuf, EvalError> {
    let p = Path::new(record);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let in_dir = dir.join(p);
    if in_dir.exists() {
        return Ok(in_dir);
    }
    let in_repo = repo_root.join(p);
    if in_repo.exists() {
        return Ok(in_repo);
    }
    Err(EvalError::io(&in_dir, "review record not found"))
}

fn canonical(p: &Path) -> Result<PathBuf, EvalError> {
    p.canonicalize()
        .map_err(|e| EvalError::io(p, e.to_string()))
}

fn ensure_outside_repo(path: &Path, repo: &Path, label: &str) -> Result<(), EvalError> {
    let c = canonical(path)?;
    if c.starts_with(repo) {
        return Err(EvalError::PrivateAdmission(format!(
            "{label} must live outside the repository"
        )));
    }
    Ok(())
}

fn ensure_audit_outside(path: &Path, repo: &Path) -> Result<(), EvalError> {
    let parent = path
        .parent()
        .ok_or_else(|| EvalError::PrivateAdmission("audit log has no parent directory".into()))?;
    ensure_outside_repo(parent, repo, "audit log")
}
