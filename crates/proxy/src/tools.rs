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
use crate::pipeline::{Engine, RequestCtx, CURRENT_VERSIONS};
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

// ---------------------------------------------------------------- 完成调用

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedCall {
    pub call_id: String,
    pub name: String,
    /// 完整参数 JSON 文本（模型侧 masked 形态）
    pub arguments_masked: String,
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
    for tc in openai::tool_calls_nodes(root) {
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
        calls.push(CompletedCall {
            call_id: id,
            name,
            arguments_masked: args,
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
}

#[derive(Debug, Default)]
struct CallBuf {
    id: String,
    name: String,
    args: Vec<u8>,
}

impl<'a> StreamTransformer<'a> {
    pub fn new(resolver: &'a TextRestore<'a>) -> Self {
        Self {
            asm: SseAssembler::new(),
            text: Some(StreamingRehydrator::new(resolver)),
            calls: BTreeMap::new(),
            finish_event: None,
            done_event: None,
            first_id: None,
            out: Vec::new(),
            error: None,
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
        for (idx, c) in &self.calls {
            self.out.push(synth_tool_delta(&self.first_id, *idx, c));
        }
        if let Some(fe) = self.finish_event.take() {
            self.out.push(fe.raw.clone());
        }
        let mut calls: Vec<CompletedCall> = self
            .calls
            .values()
            .map(|c| CompletedCall {
                call_id: c.id.clone(),
                name: c.name.clone(),
                arguments_masked: String::from_utf8_lossy(&c.args).into_owned(),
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

fn synth_tool_delta(id: &Option<String>, idx: u64, c: &CallBuf) -> Vec<u8> {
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
                "id": c.id,
                "type": "function",
                "function": { "name": c.name, "arguments": String::from_utf8_lossy(&c.args).into_owned() }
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
        restore_walk(ctx, tool, &mut out, "", policy, snap, registry, audit)?;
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
                    restore_walk(ctx, tool, child, &np, policy, snap, registry, audit)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, child) in items.iter_mut().enumerate() {
                let np = format!("{path}[{i}]");
                restore_walk(ctx, tool, child, &np, policy, snap, registry, audit)?;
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
                    // 真实秘密只进入执行局部的 args 副本
                    *s = String::from_utf8_lossy(&cred.secret_view()).into_owned();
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
                    // 传输失败（含上游 401）：错误 body 原样转发，不执行工具、不重试
                    let _ = code;
                    client_bytes.extend_from_slice(&err_body);
                    break;
                }
                UpstreamOutcome::Json(resp) => {
                    let snap = self.snapshot(ctx);
                    let outcome = self.process_response_json(&snap, &resp, audit)?;
                    client_bytes.extend_from_slice(&outcome.forwarded);
                    outcome.calls
                }
                UpstreamOutcome::Chunks(chunks) => {
                    let snap = self.snapshot(ctx);
                    let resolver = TextRestore {
                        snap: &snap,
                        deny_secrets: true,
                    };
                    let mut st = StreamTransformer::new(&resolver);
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
            schemas.get(&call.name),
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
