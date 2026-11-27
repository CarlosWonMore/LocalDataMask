//! 下行响应处理、SSE 流式状态机与工具执行闭环（组 3.3/3.4/5.3-5.5 核心）。
//!
//! - 非流式：choices[].message.content 有界回填；tool_calls 收集给执行闭环。
//! - 流式：文本 token 跨 chunk 缓冲恢复；工具调用按 `index` 独立累积，参数完整
//!   且通过执行策略前不执行、不透传残片；未知字段与 opaque 内容原样透传。
//! - 执行：结构化恢复参数（按字段白名单）→ 恢复后 JSON Schema 校验 →
//!   凭据槽按注册表解析（真实秘密只进本次执行的局部值）→ 结果再脱敏 → 多轮循环。
//!
//! 借用设计：transformer/resolver 使用请求 vault 的**快照**（本轮 mask 后复制，
//! 本轮流内无新写入），避免与 mask_plain_text 的可变借用冲突。

use std::collections::{BTreeMap, HashMap};

use ldm_codec::json_span::{apply_patches, escape_json, parse, Node, RawPatch};
use ldm_codec::openai;
use ldm_codec::sse::{rewrite_payload, SseAssembler, SseEvent};
use ldm_core::audit::{AuditAction, AuditEvent, AuditSink};
use ldm_core::error::MaskError;
use ldm_core::model::EntityClass;
use ldm_core::placeholder::find_placeholders;
use ldm_store::engine::{
    rehydrate_patches, CredentialHook, ResolveView, ResolvedText, StreamingRehydrator,
};
use ldm_store::vault::Vault;
use serde_json::Value;

use crate::credentials::CredentialRegistry;
use crate::pipeline::{Engine, RequestCtx, ToolExecutor, CURRENT_VERSIONS};
use crate::upstream::{ToolRuntime, TransportAuth, Upstream, UpstreamOutcome};

const AUDIENCE_MODEL: &str = "model-upstream";

// ---------------------------------------------------------------- 快照解析器

#[derive(Debug, Clone)]
pub struct SnapshotEntry {
    pub value: Vec<u8>,
    pub class: EntityClass,
    pub json_number_literal: bool,
}

/// 请求 vault 的只读快照（token -> 值），供文本恢复执行。
#[derive(Default, Clone)]
pub struct Snapshot {
    map: HashMap<String, SnapshotEntry>,
}

impl Snapshot {
    pub fn from_vault(vault: &Vault) -> Self {
        let map = vault
            .snapshot_entries()
            .into_iter()
            .map(|(k, e)| {
                (
                    k,
                    SnapshotEntry {
                        value: e.0,
                        class: e.1,
                        json_number_literal: e.2,
                    },
                )
            })
            .collect();
        Self { map }
    }
    pub fn merge_from(&mut self, vault: &Vault) {
        for (k, e) in vault.snapshot_entries() {
            self.map.entry(k).or_insert(SnapshotEntry {
                value: e.0,
                class: e.1,
                json_number_literal: e.2,
            });
        }
    }
    pub fn get(&self, placeholder: &str) -> Option<&SnapshotEntry> {
        self.map.get(placeholder)
    }
    /// 遍历全部 token -> 条目（上游错误清理需要按已知原值反查 token）。
    pub fn entries(&self) -> impl Iterator<Item = (&String, &SnapshotEntry)> {
        self.map.iter()
    }
    /// 字符串恰为单个占位符时取出（数值类型恢复判据）。
    pub fn resolve_exact(&self, s: &str) -> Option<&SnapshotEntry> {
        let t = s.trim();
        if t.is_empty() || !t.starts_with("[[MASK:") {
            return None;
        }
        let found = find_placeholders(t);
        if found.len() == 1 && found[0].0 == 0 && found[0].1 == t.len() {
            self.map.get(t)
        } else {
            None
        }
    }
}

/// 目标权限：secret 永不进文本；REF 标签可显示。
pub struct TextRestore<'a> {
    pub snap: &'a Snapshot,
    pub deny_secrets: bool,
}

impl ResolveView for TextRestore<'_> {
    fn resolve(&self, placeholder: &str) -> Result<Option<ResolvedText>, MaskError> {
        match self.snap.get(placeholder) {
            None => Ok(None),
            Some(e) if self.deny_secrets && e.class == EntityClass::TransportSecret => {
                Err(MaskError::CredentialPolicyDenied {
                    reason: "secret-never-restored-in-text",
                })
            }
            Some(e) => Ok(Some(ResolvedText {
                value: e.value.clone(),
                unquote_if_wrapped: false,
            })),
        }
    }
}

// ---------------------------------------------------------------- 客户端执行参数

/// 参数恢复的目标出口：决定鉴权槽能否展开真实秘密。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    /// 代理受控执行器出口：鉴权槽按注册表换真实秘密，仅存活于本次执行局部。
    Executor,
    /// 客户端出口：鉴权槽只给不可鉴权的引用标签；真实秘密永不出代理进程。
    Client,
}

/// 客户端执行模式下的工具参数恢复器（tasks 8.1/8.2）。
///
/// 语义边界：
/// - 只恢复普通 PII（字段策略 RestorePii）；绝不能把执行秘密展开进客户端参数。
/// - 鉴权槽（AuthSlot）只允许回填不可鉴权的引用标签，真实秘密永远留在执行器侧。
/// - 未声明策略/禁止字段出现占位符时拒绝整次调用（失败关闭），不下发半成品参数。
pub struct ClientArgsRestorer<'a> {
    pub ctx: &'a RequestCtx,
    pub policies: &'a HashMap<String, ToolPolicy>,
    pub schemas: &'a HashMap<String, Value>,
    pub snap: &'a Snapshot,
    pub registry: &'a CredentialRegistry,
    pub audit: &'a dyn AuditSink,
}

impl ClientArgsRestorer<'_> {
    /// 把模型产出的 masked 参数恢复为客户端可执行形态；失败即失败关闭。
    ///
    /// 调用方只在“客户端为唯一执行者”时构造并使用本类型，因此这里不做执行者
    /// 裁决；裁决在 chat() 按 PipelineConfig::executor 完成，避免两条路径各判一次。
    pub fn restore(&self, tool: &str, args_masked: &str) -> Result<String, MaskError> {
        let trimmed = args_masked.trim();
        if trimmed.is_empty() {
            return Ok(args_masked.to_string());
        }
        let parsed: Value =
            serde_json::from_str(trimmed).map_err(|_| MaskError::InvalidToolJson {
                reason: "client arguments incomplete-or-invalid",
                at: None,
            })?;
        let mut out = parsed;
        // 未声明策略的工具按空策略处理：任何占位符都会命中 Forbidden 分支被拒绝。
        let empty = ToolPolicy::default();
        let policy = self.policies.get(tool).unwrap_or(&empty);
        restore_walk(
            self.ctx,
            tool,
            &mut out,
            "",
            policy,
            self.snap,
            self.registry,
            self.audit,
            RestoreMode::Client,
        )?;
        // 客户端执行分支不持有 Schema（Schema 缺失正是该分支的前提），
        // 因此这里不做代理侧校验；代理执行分支由 prepare_args 强制校验。
        serde_json::to_string(&out).map_err(|_| MaskError::InvalidToolJson {
            reason: "client arguments not serializable",
            at: None,
        })
    }
}

// ---------------------------------------------------------------- 完成调用

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedCall {
    pub call_id: String,
    pub name: String,
    /// 完整参数 JSON 文本（模型侧 masked 形态）
    pub arguments_masked: String,
    /// 协议内的调用序号（SSE 按 index 累积；非流式按数组下标）
    pub index: u64,
}

// ---------------------------------------------------------------- 非流式

pub struct ResponseOutcome {
    pub forwarded: Vec<u8>,
    pub calls: Vec<CompletedCall>,
}

impl Engine {
    pub fn process_response_json(
        &self,
        snap: &Snapshot,
        body: &[u8],
        audit: &dyn AuditSink,
    ) -> Result<ResponseOutcome, MaskError> {
        self.process_response_json_with(snap, body, audit, None)
    }

    /// 非流式响应处理。传入 `client_restore` 时（客户端为唯一执行者），
    /// 会在**同一份客户端字节**里把 tool_calls 参数恢复为可执行形态（tasks 8.1）。
    pub fn process_response_json_with(
        &self,
        snap: &Snapshot,
        body: &[u8],
        audit: &dyn AuditSink,
        client_restore: Option<&ClientArgsRestorer<'_>>,
    ) -> Result<ResponseOutcome, MaskError> {
        let root = parse(body)?;
        let mut patches: Vec<RawPatch> = Vec::new();
        let resolver = TextRestore {
            snap,
            deny_secrets: true,
        };
        let mut tokens_restored = 0usize;
        for block in openai::response_text_blocks(&root) {
            let (_new, mp) = rehydrate_patches(block.decoded, &resolver)?;
            tokens_restored += mp.len();
            for p in mp {
                let (ra, rb) = block.node.decoded_to_raw_span(p.start, p.end).ok_or(
                    MaskError::MalformedRequest {
                        reason: "token span unaligned",
                    },
                )?;
                patches.push(RawPatch {
                    start: ra,
                    end: rb,
                    replacement: escape_json(p.replacement.as_bytes()),
                });
            }
        }
        // 客户端执行模式：同一响应体内把工具参数恢复为可执行形态（唯一执行者出口）。
        if let Some(restorer) = client_restore {
            for tc in openai::tool_calls_nodes(&root) {
                let name = tc
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .map(|n| n.decoded.clone())
                    .unwrap_or_default();
                let Some(args) = tc.get("function").and_then(|f| f.get("arguments")) else {
                    continue;
                };
                match restorer.restore(&name, &args.decoded) {
                    Ok(restored) => patches.push(RawPatch {
                        start: args.inner.0,
                        end: args.inner.1,
                        replacement: escape_json(restored.as_bytes()),
                    }),
                    Err(_) => {
                        // 该调用不能恢复为可执行形态：保持 masked 参数下发（客户端解析不到
                        // 占位符因而无法误执行），并留审计。绝不为了“能用”而下发半成品。
                        audit.record(
                            AuditEvent::new(
                                AuditAction::ToolRejected,
                                "resp".to_string(),
                                CURRENT_VERSIONS,
                            )
                            .with_block("tool_args", format!("client:{name}")),
                        );
                    }
                }
            }
        }

        if tokens_restored > 0 {
            audit.record(
                AuditEvent::new(
                    AuditAction::Rehydrated,
                    "resp".to_string(),
                    CURRENT_VERSIONS,
                )
                .with_block("text", "choices")
                .with_count(tokens_restored),
            );
        }
        let forwarded = apply_patches(body, patches)?;
        Ok(ResponseOutcome {
            forwarded,
            calls: collect_calls(&root),
        })
    }
}

fn collect_calls(root: &Node<'_>) -> Vec<CompletedCall> {
    let mut calls = Vec::new();
    for (i, tc) in openai::tool_calls_nodes(root).into_iter().enumerate() {
        let id = tc.get("id").map(|n| n.decoded.clone()).unwrap_or_default();
        let name = tc
            .get("function")
            .and_then(|f| f.get("name"))
            .map(|n| n.decoded.clone())
            .unwrap_or_default();
        let args = tc
            .get("function")
            .and_then(|f| f.get("arguments"))
            .map(|n| n.decoded.clone())
            .unwrap_or_default();
        let index = tc
            .get("index")
            .and_then(|n| n.decoded.parse::<u64>().ok())
            .unwrap_or(i as u64);
        calls.push(CompletedCall {
            call_id: id,
            name,
            arguments_masked: args,
            index,
        });
    }
    calls
}

// ---------------------------------------------------------------- SSE 流式

pub struct StreamPart {
    pub bytes: Vec<Vec<u8>>,
    pub calls: Vec<CompletedCall>,
    pub error: Option<MaskError>,
}

/// 一次上游流式响应的客户端变换。
pub struct StreamTransformer<'a> {
    asm: SseAssembler,
    text: Option<StreamingRehydrator<'a, TextRestore<'a>>>,
    calls: BTreeMap<u64, CallBuf>,
    finish_event: Option<SseEvent>,
    done_event: Option<SseEvent>,
    first_id: Option<String>,
    out: Vec<Vec<u8>>,
    error: Option<MaskError>,
    /// 客户端执行模式下的参数恢复器：合成 delta 必须携带可执行参数（tasks 8.2）。
    client_restore: Option<&'a ClientArgsRestorer<'a>>,
}

#[derive(Debug, Default)]
struct CallBuf {
    id: String,
    name: String,
    args: Vec<u8>,
}

impl<'a> StreamTransformer<'a> {
    pub fn new(resolver: &'a TextRestore<'a>) -> Self {
        Self::with_client_restore(resolver, None)
    }

    /// 指定客户端执行参数恢复器；Some 时必须保证下发的工具参数可执行。
    pub fn with_client_restore(
        resolver: &'a TextRestore<'a>,
        client_restore: Option<&'a ClientArgsRestorer<'a>>,
    ) -> Self {
        Self {
            asm: SseAssembler::new(),
            text: Some(StreamingRehydrator::new(resolver)),
            calls: BTreeMap::new(),
            finish_event: None,
            done_event: None,
            first_id: None,
            out: Vec::new(),
            error: None,
            client_restore,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.error.is_some() {
            return;
        }
        for ev in self.asm.push(chunk) {
            self.on_event(ev);
        }
    }

    pub fn finish(mut self) -> StreamPart {
        if let Some(last) = self.asm.finish() {
            self.on_event(last);
        }
        let residual = self.text.take().map(|t| t.finish());
        match residual {
            Some(Ok(rest)) if !rest.is_empty() => {
                self.out.push(synth_text_delta(&self.first_id, &rest))
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => self.fail(e),
            None => {}
        }
        // 缓冲的工具调用：完整 args 一次性合法发出（不透传残片）
        let mut pending: Vec<Vec<u8>> = Vec::new();
        for (idx, c) in &self.calls {
            match self.client_restore {
                None => pending.push(synth_tool_delta(
                    &self.first_id,
                    *idx,
                    &c.id,
                    &c.name,
                    &c.args,
                )),
                Some(r) => {
                    let masked = String::from_utf8_lossy(&c.args).into_owned();
                    match r.restore(&c.name, &masked) {
                        Ok(restored) => pending.push(synth_tool_delta(
                            &self.first_id,
                            *idx,
                            &c.id,
                            &c.name,
                            restored.as_bytes(),
                        )),
                        Err(e) => {
                            // 参数无法恢复/校验不通过：失败关闭，不下发不可执行参数
                            self.fail(e);
                            break;
                        }
                    }
                }
            }
        }
        for ev in pending {
            self.out.push(ev);
        }
        if let Some(fe) = self.finish_event.take() {
            self.out.push(fe.raw.clone());
        }
        let mut calls: Vec<CompletedCall> = self
            .calls
            .iter()
            .map(|(idx, c)| CompletedCall {
                call_id: c.id.clone(),
                name: c.name.clone(),
                arguments_masked: String::from_utf8_lossy(&c.args).into_owned(),
                index: *idx,
            })
            .collect();
        calls.sort_by(|a, b| a.call_id.cmp(&b.call_id));
        if let Some(de) = self.done_event.take() {
            self.out.push(de.raw.clone());
        }
        StreamPart {
            bytes: std::mem::take(&mut self.out),
            calls,
            error: self.error.take(),
        }
    }

    fn on_event(&mut self, ev: SseEvent) {
        if ev.done {
            self.done_event = Some(ev);
            return;
        }
        if ev.payload.is_empty() {
            self.out.push(ev.raw.clone());
            return;
        }
        let payload = ev.payload.as_bytes();
        let root = match parse(payload) {
            Ok(r) => r,
            Err(_) => {
                // 无法解析的事件：不猜测，opaque 透传
                self.out.push(ev.raw.clone());
                return;
            }
        };
        if self.first_id.is_none() {
            self.first_id = root.get("id").map(|n| n.decoded.clone());
        }

        let has_tool_delta = choices_have_tool_calls(&root);
        let is_finish = openai::finish_reasons(&root).contains(&"tool_calls");

        if has_tool_delta {
            // 残片按 index 独立累积，事件整体持有（3.4 不提前执行/不串参数）
            for tc in delta_tool_call_nodes(&root) {
                let idx = tc
                    .get("index")
                    .and_then(|n| n.decoded.parse::<u64>().ok())
                    .unwrap_or(self.calls.len() as u64);
                let buf = self.calls.entry(idx).or_default();
                if let Some(id) = tc.get("id") {
                    if !id.decoded.is_empty() {
                        buf.id = id.decoded.clone();
                    }
                }
                if let Some(f) = tc.get("function") {
                    if let Some(nm) = f.get("name") {
                        if !nm.decoded.is_empty() {
                            buf.name = nm.decoded.clone();
                        }
                    }
                    if let Some(arg) = f.get("arguments") {
                        buf.args.extend_from_slice(arg.decoded.as_bytes());
                    }
                }
            }
            if is_finish {
                self.finish_event = Some(ev);
            }
            return;
        }

        // 纯文本/其它 delta：content 走有界回填，其余字节不动
        let mut patches: Vec<RawPatch> = Vec::new();
        if let Some(choices) = root.get("choices") {
            for ch in &choices.items {
                let content = match ch.get("delta").and_then(|d| d.get("content")) {
                    Some(c) if c.kind == ldm_codec::json_span::NodeKind::Str => c,
                    _ => continue,
                };
                let pushed = match self.text.as_mut() {
                    Some(t) => t.push(&content.decoded),
                    None => Ok(String::new()),
                };
                match pushed {
                    Ok(recovered) => {
                        patches.push(RawPatch {
                            start: content.inner.0,
                            end: content.inner.1,
                            replacement: escape_json(recovered.as_bytes()),
                        });
                    }
                    Err(e) => {
                        self.fail(e);
                        return;
                    }
                }
            }
        }
        let out_event = if patches.is_empty() {
            ev.raw.clone()
        } else {
            match apply_patches(payload, patches)
                .ok()
                .and_then(|np| rewrite_payload(&ev, &np).ok())
            {
                Some(b) => b,
                None => {
                    self.fail(MaskError::MalformedRequest {
                        reason: "unpatchable sse text delta",
                    });
                    return;
                }
            }
        };
        self.out.push(out_event);
    }

    fn fail(&mut self, e: MaskError) {
        if self.error.is_none() {
            self.out
                .push(format!("data: {}\n\n", sse_error_json(e.code())).into_bytes());
            self.error = Some(e);
        }
    }
}

fn choices_have_tool_calls(root: &Node<'_>) -> bool {
    !delta_tool_call_nodes(root).is_empty()
}

fn delta_tool_call_nodes<'a>(root: &'a Node<'a>) -> Vec<&'a Node<'a>> {
    let mut out = Vec::new();
    if let Some(choices) = root.get("choices") {
        for ch in &choices.items {
            if let Some(tcs) = ch.get("delta").and_then(|d| d.get("tool_calls")) {
                for tc in &tcs.items {
                    out.push(tc);
                }
            }
        }
    }
    out
}

fn sse_error_json(code: &str) -> String {
    format!("{{\"error\":{{\"code\":\"{code}\"}}}}")
}

fn synth_text_delta(id: &Option<String>, text: &str) -> Vec<u8> {
    let mut envelope = serde_json::Map::new();
    if let Some(i) = id {
        envelope.insert("id".into(), Value::String(i.clone()));
    }
    envelope.insert(
        "object".into(),
        Value::String("chat.completion.chunk".into()),
    );
    envelope.insert(
        "choices".into(),
        Value::Array(vec![
            serde_json::json!({"index": 0, "delta": {"content": text}}),
        ]),
    );
    format!(
        "data: {}\n\n",
        serde_json::to_string(&Value::Object(envelope)).unwrap_or_default()
    )
    .into_bytes()
}

fn synth_tool_delta(
    id: &Option<String>,
    idx: u64,
    call_id: &str,
    name: &str,
    args: &[u8],
) -> Vec<u8> {
    let id_label = Value::String(call_id.to_string());
    let args_text = String::from_utf8_lossy(args).into_owned();
    let mut envelope = serde_json::Map::new();
    if let Some(i) = id {
        envelope.insert("id".into(), Value::String(i.clone()));
    }
    envelope.insert(
        "object".into(),
        Value::String("chat.completion.chunk".into()),
    );
    envelope.insert(
        "choices".into(),
        Value::Array(vec![serde_json::json!({
            "index": 0,
            "delta": { "tool_calls": [{
                "index": idx,
                "id": id_label,
                "type": "function",
                "function": { "name": name, "arguments": args_text }
            }] }
        })]),
    );
    format!(
        "data: {}\n\n",
        serde_json::to_string(&Value::Object(envelope)).unwrap_or_default()
    )
    .into_bytes()
}

// ---------------------------------------------------------------- 字段策略与执行

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldPolicy {
    /// 普通 PII 可恢复（未知 token 仍失败关闭）
    RestorePii,
    /// 凭据鉴权槽：值必须是已注册引用标签
    AuthSlot,
    /// 完全禁止：出现任何占位符即拒绝
    Forbidden,
}

#[derive(Debug, Clone, Default)]
pub struct ToolPolicy {
    pub fields: HashMap<String, FieldPolicy>,
    /// 嵌套动态键前缀（如 "headers."）
    pub path_prefix: Vec<(String, FieldPolicy)>,
    pub target_service: Option<String>,
}

impl ToolPolicy {
    pub fn lookup(&self, path: &str) -> Option<FieldPolicy> {
        if let Some(p) = self.fields.get(path) {
            return Some(*p);
        }
        for (prefix, pol) in &self.path_prefix {
            if path.starts_with(prefix.as_str()) {
                return Some(*pol);
            }
        }
        None
    }
}

impl Engine {
    /// 结构化参数恢复 + 目标授权 + 恢复后 Schema 校验（tasks 5.3/5.4/5.5）。
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_args(
        &self,
        ctx: &RequestCtx,
        tool: &str,
        args: &Value,
        schema: Option<&Value>,
        policy: &ToolPolicy,
        registry: &CredentialRegistry,
        snap: &Snapshot,
        audit: &dyn AuditSink,
    ) -> Result<Value, MaskError> {
        let mut out = args.clone();
        restore_walk(
            ctx,
            tool,
            &mut out,
            "",
            policy,
            snap,
            registry,
            audit,
            RestoreMode::Executor,
        )?;
        if let Some(s) = schema {
            crate::schema::validate(&out, s, "$")?;
        } else if !out.is_object() {
            return Err(MaskError::InvalidToolJson {
                reason: "tool arguments must be a JSON object",
                at: None,
            });
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_walk(
    ctx: &RequestCtx,
    tool: &str,
    v: &mut Value,
    path: &str,
    policy: &ToolPolicy,
    snap: &Snapshot,
    registry: &CredentialRegistry,
    audit: &dyn AuditSink,
    mode: RestoreMode,
) -> Result<(), MaskError> {
    match v {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let np = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(child) = map.get_mut(&k) {
                    restore_walk(ctx, tool, child, &np, policy, snap, registry, audit, mode)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, child) in items.iter_mut().enumerate() {
                let np = format!("{path}[{i}]");
                restore_walk(ctx, tool, child, &np, policy, snap, registry, audit, mode)?;
            }
            Ok(())
        }
        Value::String(s) => {
            let has_tokens = !find_placeholders(s).is_empty();
            let pol = policy.lookup(path);
            match pol {
                None | Some(FieldPolicy::Forbidden) => {
                    if !has_tokens {
                        return Ok(());
                    }
                    // 非白名单字段包含占位符（秘密/凭据展开请求）：拒绝执行
                    audit.record(
                        AuditEvent::new(
                            AuditAction::ToolRejected,
                            ctx.correlation.clone(),
                            CURRENT_VERSIONS,
                        )
                        .with_block("tool_args", format!("{tool}#{path}")),
                    );
                    Err(MaskError::CredentialPolicyDenied {
                        reason: "field-not-whitelisted",
                    })
                }
                Some(FieldPolicy::AuthSlot) => {
                    // 单 REF 占位符或裸标签文本
                    let label = match snap.resolve_exact(s) {
                        Some(e) if e.class != EntityClass::TransportSecret => {
                            String::from_utf8_lossy(&e.value).into_owned()
                        }
                        Some(_) => {
                            return Err(MaskError::CredentialPolicyDenied {
                                reason: "secret-in-auth-slot-rejected",
                            })
                        }
                        None => s.clone(),
                    };
                    if !is_ref_label_shape(&label) {
                        return Err(MaskError::CredentialPolicyDenied {
                            reason: "malformed-credential-ref",
                        });
                    }
                    let cred = registry
                        .get(&label)
                        .ok_or(MaskError::CredentialPolicyDenied {
                            reason: "unknown-ref",
                        })?;
                    if cred.tenant != ctx.token.tenant {
                        return Err(MaskError::CredentialPolicyDenied {
                            reason: "cross-tenant",
                        });
                    }
                    if !cred.allowed_tools.iter().any(|t| t == tool) {
                        return Err(MaskError::CredentialPolicyDenied {
                            reason: "tool-not-allowed",
                        });
                    }
                    if !cred.allowed_fields.iter().any(|f| f == path) {
                        return Err(MaskError::CredentialPolicyDenied {
                            reason: "field-not-allowed",
                        });
                    }
                    if let Some(target) = &policy.target_service {
                        if target != &cred.target_service {
                            return Err(MaskError::CredentialPolicyDenied {
                                reason: "audience-mismatch",
                            });
                        }
                    }
                    match mode {
                        // 执行器出口：真实秘密只进入本次执行的局部 args 副本。
                        // 仅标签凭据没有秘密材料，必须失败关闭，绝不注入空值。
                        RestoreMode::Executor => match cred.secret_view() {
                            Some(v) => *s = String::from_utf8_lossy(&v).into_owned(),
                            None => {
                                return Err(MaskError::CredentialPolicyDenied {
                                    reason: "no-secret-material",
                                })
                            }
                        },
                        // 客户端出口：只下发不可鉴权的引用标签，秘密永不出代理进程。
                        RestoreMode::Client => {
                            *s = label;
                        }
                    }
                    Ok(())
                }
                Some(FieldPolicy::RestorePii) => {
                    // 数值字面量恢复原类型（单一完整 token 时）
                    if let Some(e) = snap.resolve_exact(s) {
                        if e.json_number_literal {
                            if let Ok(num) = parse_number(&e.value) {
                                *v = num;
                                return Ok(());
                            }
                        }
                    }
                    if !has_tokens {
                        return Ok(());
                    }
                    let resolver = TextRestore {
                        snap,
                        deny_secrets: true,
                    };
                    let (new, _) = rehydrate_patches(s, &resolver)?;
                    *s = new;
                    Ok(())
                }
            }
        }
        _ => Ok(()),
    }
}

fn is_ref_label_shape(label: &str) -> bool {
    label.starts_with("cred/") && label.len() > 6 && !label.contains(' ')
}

fn parse_number(v: &[u8]) -> Result<Value, ()> {
    let s = std::str::from_utf8(v).map_err(|_| ())?;
    if !s.bytes().all(|c| {
        c.is_ascii_digit() || c == b'-' || c == b'.' || c == b'+' || c == b'e' || c == b'E'
    }) {
        return Err(());
    }
    match serde_json::from_str::<Value>(s) {
        Ok(val) if val.is_number() => Ok(val),
        _ => Err(()),
    }
}

// ---------------------------------------------------------------- 对话循环

pub struct ChatIo<'a> {
    pub upstream: &'a dyn Upstream,
    pub runtime: &'a mut dyn ToolRuntime,
    pub auth: &'a dyn TransportAuth,
}

pub struct ChatOutcome {
    pub client_bytes: Vec<u8>,
    pub turns: usize,
    pub executions: usize,
}

impl Engine {
    /// 从请求提取工具 Schema（只读，不改动请求）。
    pub fn extract_schemas(body: &[u8]) -> HashMap<String, Value> {
        let mut out = HashMap::new();
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return out;
        };
        if let Some(tools) = val.get("tools").and_then(|t| t.as_array()) {
            for t in tools {
                if let Some(f) = t.get("function") {
                    if let (Some(name), Some(params)) =
                        (f.get("name").and_then(|n| n.as_str()), f.get("parameters"))
                    {
                        out.insert(name.to_string(), params.clone());
                    }
                }
            }
        }
        out
    }

    /// 端到端一轮入站：脱敏 -> 上游 -> （工具闭环再入）-> 客户端字节。
    /// stream=true 走 SSE 变换收集（测试用），生产 HTTP 层按块推流。
    #[allow(clippy::too_many_arguments)]
    pub fn chat(
        &mut self,
        ctx: &RequestCtx,
        creds: &dyn CredentialHook,
        registry: &CredentialRegistry,
        tool_policies: &HashMap<String, ToolPolicy>,
        body: &[u8],
        stream: bool,
        io: &mut ChatIo<'_>,
        audit: &dyn AuditSink,
    ) -> Result<ChatOutcome, MaskError> {
        let schemas = Self::extract_schemas(body);
        let executor = self.cfg.executor;
        let mut current = self.mask_request(body, ctx, creds, audit)?;
        let mut client_bytes = Vec::new();
        let mut turns = 0usize;
        let mut executions = 0usize;
        loop {
            turns += 1;
            if turns > 8 {
                return Err(MaskError::InvalidToolJson {
                    reason: "tool loop limit exceeded",
                    at: None,
                });
            }
            let headers: Vec<(String, String)> =
                io.auth.header_for(AUDIENCE_MODEL).into_iter().collect();
            let response = io
                .upstream
                .send("/v1/chat/completions", &headers, &current, stream);

            let calls: Vec<CompletedCall> = match response {
                UpstreamOutcome::Status {
                    code,
                    body: err_body,
                } => {
                    // 传输失败（含上游 401）：不执行工具、不重试。
                    // 错误体在**公共引擎边界**清理：任何 Upstream 实现回显的请求敏感值
                    // 都会在此被换回占位符或折叠为通用错误，不能只依赖 HTTP 实现自律。
                    let sanitized =
                        self.sanitize_upstream_error(ctx, creds, code, &err_body, audit);
                    client_bytes.extend_from_slice(&sanitized);
                    break;
                }
                UpstreamOutcome::Json(resp) => {
                    let snap = self.snapshot(ctx);
                    let restorer = ClientArgsRestorer {
                        ctx,
                        policies: tool_policies,
                        schemas: &schemas,
                        snap: &snap,
                        registry,
                        audit,
                    };
                    // 唯一执行者：只有客户端执行模式才在出口给出可执行参数（8.1）。
                    // 代理执行模式下这些调用由代理消化，绝不能再以可执行形态下发给客户端。
                    let client_restore = if executor == ToolExecutor::Client {
                        Some(&restorer)
                    } else {
                        None
                    };
                    let outcome =
                        self.process_response_json_with(&snap, &resp, audit, client_restore)?;
                    client_bytes.extend_from_slice(&outcome.forwarded);
                    outcome.calls
                }
                UpstreamOutcome::Chunks(chunks) => {
                    let snap = self.snapshot(ctx);
                    let resolver = TextRestore {
                        snap: &snap,
                        deny_secrets: true,
                    };
                    // 客户端执行模式下，合成工具 delta 的参数必须是可执行形态（tasks 8.2）。
                    let restorer = ClientArgsRestorer {
                        ctx,
                        policies: tool_policies,
                        schemas: &schemas,
                        snap: &snap,
                        registry,
                        audit,
                    };
                    // SSE 出口同样只在客户端执行模式恢复可执行参数（8.2）。
                    let client_restore = if executor == ToolExecutor::Client {
                        Some(&restorer)
                    } else {
                        None
                    };
                    let mut st = StreamTransformer::with_client_restore(&resolver, client_restore);
                    for bytes in chunks {
                        st.feed(&bytes);
                        if st.error.is_some() {
                            break;
                        }
                    }
                    let part = st.finish();
                    for b in part.bytes {
                        client_bytes.extend_from_slice(&b);
                    }
                    if let Some(e) = part.error {
                        return Err(e);
                    }
                    part.calls
                }
            };
            if calls.is_empty() {
                break;
            }
            // 唯一执行者：客户端模式下这些调用已随响应体下发，代理绝不重复执行。
            if executor == ToolExecutor::Client {
                audit.record(
                    AuditEvent::new(
                        AuditAction::UpstreamForwarded,
                        ctx.correlation.clone(),
                        CURRENT_VERSIONS,
                    )
                    .with_block("tool_args", format!("client_executor:{}", calls.len())),
                );
                break;
            }
            // 助手 tool_calls + 工具结果消息回填对话（masked 形态）
            let mut additions: Vec<Value> = Vec::new();
            let assistant_tcs: Vec<Value> = calls
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.call_id, "type": "function",
                        "function": { "name": c.name, "arguments": c.arguments_masked }
                    })
                })
                .collect();
            additions.push(serde_json::json!({"role": "assistant", "content": Value::Null, "tool_calls": assistant_tcs}));
            for call in &calls {
                let snap = self.snapshot(ctx);
                let exec_result = self.run_call(
                    ctx,
                    call,
                    registry,
                    tool_policies,
                    &schemas,
                    &snap,
                    &mut *io.runtime,
                    audit,
                );
                let content = match exec_result {
                    Ok(result_json) => {
                        executions += 1;
                        self.mask_plain_text(ctx, creds, &result_json, audit)?
                    }
                    Err(e) => {
                        audit.record(
                            AuditEvent::new(
                                AuditAction::ToolRejected,
                                ctx.correlation.clone(),
                                CURRENT_VERSIONS,
                            )
                            .with_block("tool_result", format!("tool:{}", call.name)),
                        );
                        // ExecutionFailed 保留上游机器码（已净化），其余用统一错误分类
                        let code = match &e {
                            MaskError::ExecutionFailed { code } => code.clone(),
                            other => other.code().to_string(),
                        };
                        serde_json::to_string(&serde_json::json!({ "error": code }))
                            .unwrap_or_default()
                    }
                };
                additions.push(serde_json::json!({"role": "tool", "tool_call_id": call.call_id, "content": content}));
            }
            current = append_messages(&current, &additions);
        }
        Ok(ChatOutcome {
            client_bytes,
            turns,
            executions,
        })
    }

    pub fn snapshot(&self, ctx: &RequestCtx) -> Snapshot {
        match self.vault_ref_read(&ctx.vault) {
            Some(v) => Snapshot::from_vault(v),
            None => Snapshot::default(),
        }
    }

    pub(crate) fn vault_ref_read<'a>(
        &'a self,
        visibility: &ldm_core::scope::VaultVisibility,
    ) -> Option<&'a Vault> {
        match visibility {
            ldm_core::scope::VaultVisibility::Request(uuid) => self.vaults.request_vault_ref(uuid),
            ldm_core::scope::VaultVisibility::Trusted(session) => {
                self.vaults.trusted_vault_ref(session)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_call(
        &mut self,
        ctx: &RequestCtx,
        call: &CompletedCall,
        registry: &CredentialRegistry,
        tool_policies: &HashMap<String, ToolPolicy>,
        schemas: &HashMap<String, Value>,
        snap: &Snapshot,
        runtime: &mut dyn ToolRuntime,
        audit: &dyn AuditSink,
    ) -> Result<String, MaskError> {
        if !runtime.tool_exists(&call.name) {
            return Err(MaskError::CredentialPolicyDenied {
                reason: "tool-not-registered",
            });
        }
        let Some(policy) = tool_policies.get(&call.name) else {
            return Err(MaskError::CredentialPolicyDenied {
                reason: "tool-no-policy",
            });
        };
        // 8.5：恢复后的参数必须能按声明 Schema 校验。请求未声明该工具 Schema 时
        // 代理没有校验依据，失败关闭——不执行、也不下发可执行参数。
        let Some(schema) = schemas.get(&call.name) else {
            audit.record(
                AuditEvent::new(
                    AuditAction::ToolRejected,
                    ctx.correlation.clone(),
                    CURRENT_VERSIONS,
                )
                .with_block("tool_args", format!("tool:{}#schema-missing", call.name)),
            );
            return Err(MaskError::InvalidToolJson {
                reason: "tool schema not declared by request",
                at: None,
            });
        };
        let parsed: Value = serde_json::from_str(call.arguments_masked.trim()).map_err(|_| {
            MaskError::InvalidToolJson {
                reason: "arguments incomplete-or-invalid",
                at: None,
            }
        })?;
        let restored = self.prepare_args(
            ctx,
            &call.name,
            &parsed,
            Some(schema),
            policy,
            registry,
            snap,
            audit,
        )?;
        let restored_json = serde_json::to_string(&restored).unwrap_or_default();
        audit.record(
            AuditEvent::new(
                AuditAction::ToolExecuted,
                ctx.correlation.clone(),
                CURRENT_VERSIONS,
            )
            .with_block("tool_args", format!("tool:{}", call.name)),
        );
        runtime
            .execute(&call.name, &restored_json)
            .map_err(|fail| MaskError::ExecutionFailed { code: fail.code })
    }

    /// 上游错误响应的公共清理（8.6）。
    ///
    /// 必须在**引擎边界**统一执行，而不是依赖某个具体的 HTTP Upstream 实现：
    /// 任何自定义 Transport 都可能把请求里的敏感值原样回显在错误体里。
    /// 策略 = 先用请求 vault 已知原值反查替换为对应 token，再对残留文本跑一次
    /// 常规检测脱敏；无法解码或清理失败的错误体一律折叠为通用错误码（失败关闭）。
    pub fn sanitize_upstream_error(
        &mut self,
        ctx: &RequestCtx,
        creds: &dyn CredentialHook,
        status: u16,
        body: &[u8],
        audit: &dyn AuditSink,
    ) -> Vec<u8> {
        let generic = || {
            format!("{{\"error\":{{\"code\":\"upstream_error\",\"status\":{status}}}}}")
                .into_bytes()
        };
        let Ok(text) = std::str::from_utf8(body) else {
            return generic();
        };
        // 1) 已知 vault 原值 -> 对应占位符（长值优先，避免短值先切开长值）
        let snap = self.snapshot(ctx);
        let mut scrubbed = text.to_string();
        let mut known: Vec<(String, String)> = snap
            .entries()
            .map(|(token, e)| {
                (
                    String::from_utf8_lossy(&e.value).into_owned(),
                    token.clone(),
                )
            })
            .filter(|(v, _)| !v.is_empty())
            .collect();
        known.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        for (value, token) in known {
            if scrubbed.contains(&value) {
                scrubbed = scrubbed.replace(&value, &token);
            }
        }
        // 2) 残留文本按正常检测规则再脱敏（未注册秘密会直接失败关闭）
        let masked = match self.mask_plain_text(ctx, creds, &scrubbed, audit) {
            Ok(m) => m,
            Err(_) => return generic(),
        };
        audit.record(
            AuditEvent::new(
                AuditAction::UpstreamBlocked,
                ctx.correlation.clone(),
                CURRENT_VERSIONS,
            )
            .with_block("error", format!("upstream_status:{status}"))
            .with_count(0),
        );
        masked.into_bytes()
    }

    /// 工具结果 / 任意文本再脱敏（与请求块同一套规则）。
    pub fn mask_plain_text(
        &mut self,
        ctx: &RequestCtx,
        creds: &dyn CredentialHook,
        text: &str,
        audit: &dyn AuditSink,
    ) -> Result<String, MaskError> {
        let view = ldm_core::normalize::NormalizedView::build(text);
        let entities = ldm_detector::detect(&view, &ldm_detector::DetectOptions::default());
        let mut items = Vec::new();
        let mut cur = 0usize;
        for e in entities {
            let (ds, de) = view
                .map_back(e.decoded_start, e.decoded_end)
                .unwrap_or((e.decoded_start, e.decoded_end));
            if ds < cur {
                continue;
            }
            cur = de;
            items.push(ldm_store::engine::MaskItemWire {
                entity: e,
                src_start: ds,
                src_end: de,
            });
        }
        let masked = {
            let vault = self.vaults.vault_for(&ctx.vault);
            let (m, _) =
                ldm_store::engine::mask(text, items, &self.keys, &ctx.token, vault, creds)?;
            m
        };
        audit.record(
            AuditEvent::new(
                AuditAction::Masked,
                ctx.correlation.clone(),
                CURRENT_VERSIONS,
            )
            .with_block("tool_result", "loop")
            .with_count(masked.matches("[[MASK:").count()),
        );
        Ok(masked)
    }
}

/// 把新消息以字节方式追加到 messages 数组（既有字节逐字保持，3.x 零触碰）。
pub fn append_messages(current_body: &[u8], additions: &[Value]) -> Vec<u8> {
    let Ok(root) = parse(current_body) else {
        return current_body.to_vec();
    };
    let Some(messages) = root.get("messages") else {
        return current_body.to_vec();
    };
    if messages.kind != ldm_codec::json_span::NodeKind::Array || additions.is_empty() {
        return current_body.to_vec();
    }
    let inner_empty = messages.items.is_empty();
    let mut seg = Vec::new();
    for (i, a) in additions.iter().enumerate() {
        if !(inner_empty && i == 0) {
            seg.push(b',');
        }
        seg.extend_from_slice(&serde_json::to_vec(a).unwrap_or_default());
    }
    let insert_at = messages.span.1 - 1;
    let mut out = Vec::with_capacity(current_body.len() + seg.len());
    out.extend_from_slice(&current_body[..insert_at]);
    out.extend_from_slice(&seg);
    out.extend_from_slice(&current_body[insert_at..]);
    out
}
