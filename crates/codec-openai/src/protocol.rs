//! 协议分派层。
//!
//! `Protocol::OpenAi` 分支逐条转调 `crate::openai::*`，行为与调用方直调完全一致；
//! `Protocol::Anthropic` 分支转调 `crate::anthropic::*`（非流式视图 + SSE 事件识别）。

use ldm_core::error::MaskError;
use serde_json::Value;

use crate::json_span::{Node, NodeKind};
use crate::openai::WireBlock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    OpenAi,
    Anthropic,
}

pub enum ArgsCarrier<'a> {
    /// OpenAI：`function.arguments` 是 JSON 字符串
    JsonString(&'a Node<'a>),
    /// Anthropic：`tool_use.input` 是 JSON 对象
    Object(&'a Node<'a>),
}

pub struct ToolCallView<'a> {
    pub index: u64,
    pub call_id: Option<&'a Node<'a>>,
    pub name: Option<&'a str>,
    pub args: Option<ArgsCarrier<'a>>,
}

pub enum SseDelta<'a> {
    /// 文本增量。Anthropic 携带 `content_block.index`（合成残留文本时用）；
    /// OpenAI 分支恒为 `None`，多 choice 的逐段回填仍由消费方完成。
    Text {
        index: Option<u64>,
        node: &'a Node<'a>,
    },
    ToolArgs(Vec<ToolArgFragment<'a>>),
    /// Anthropic `content_block_start` 且 `content_block.type=tool_use`。
    ToolBlockStart {
        index: u64,
        call_id: Option<&'a str>,
        name: Option<&'a str>,
    },
    /// Anthropic `content_block_stop`（消费方按 index 判定是否属于工具块）。
    ToolBlockStop {
        index: u64,
    },
    Other,
}

pub struct ToolArgFragment<'a> {
    /// 上游给出的调用序号；缺省时由消费方按「已累积调用数」兜底
    pub index: Option<u64>,
    pub call_id: Option<&'a str>,
    pub name: Option<&'a str>,
    pub args: Option<&'a Node<'a>>,
}

/// 请求形状校验。
///
/// OpenAI：非空对象 + `messages`（沿用既有实现）。
/// Anthropic：`messages` 必须是数组，`max_tokens` 必填（OpenAI 形状请求在此被拒）。
pub fn ensure_request_shape(p: Protocol, root: &Node<'_>) -> Result<(), MaskError> {
    match p {
        Protocol::OpenAi => crate::openai::ensure_request_shape(root),
        Protocol::Anthropic => crate::anthropic::ensure_request_shape(root),
    }
}

pub fn request_blocks<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    match p {
        Protocol::OpenAi => crate::openai::request_blocks(root),
        Protocol::Anthropic => crate::anthropic::request_blocks(root),
    }
}

pub fn tool_definition_strings<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<&'a str> {
    match p {
        Protocol::OpenAi => crate::openai::tool_definition_strings(root),
        Protocol::Anthropic => crate::anthropic::tool_definition_strings(root),
    }
}

pub fn response_text_blocks<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    match p {
        Protocol::OpenAi => crate::openai::response_text_blocks(root),
        Protocol::Anthropic => crate::anthropic::response_text_blocks(root),
    }
}

pub fn tool_calls<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<ToolCallView<'a>> {
    match p {
        Protocol::OpenAi => crate::openai::tool_calls_nodes(root)
            .into_iter()
            .enumerate()
            .map(|(i, tc)| ToolCallView {
                index: tc
                    .get("index")
                    .and_then(|n| n.decoded.parse::<u64>().ok())
                    .unwrap_or(i as u64),
                call_id: tc.get("id"),
                name: tc
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .map(|n| n.decoded.as_str()),
                args: tc
                    .get("function")
                    .and_then(|f| f.get("arguments"))
                    .map(ArgsCarrier::JsonString),
            })
            .collect(),
        Protocol::Anthropic => crate::anthropic::tool_calls(root),
    }
}

pub fn finish_reasons<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<&'a str> {
    match p {
        Protocol::OpenAi => crate::openai::finish_reasons(root),
        Protocol::Anthropic => crate::anthropic::finish_reasons(root),
    }
}

pub fn sse_delta<'a>(p: Protocol, root: &'a Node<'a>) -> SseDelta<'a> {
    match p {
        Protocol::OpenAi => {
            let mut frags = Vec::new();
            if let Some(choices) = root.get("choices") {
                for ch in &choices.items {
                    if let Some(tcs) = ch.get("delta").and_then(|d| d.get("tool_calls")) {
                        for tc in &tcs.items {
                            frags.push(ToolArgFragment {
                                index: tc.get("index").and_then(|n| n.decoded.parse::<u64>().ok()),
                                call_id: tc
                                    .get("id")
                                    .map(|n| n.decoded.as_str())
                                    .filter(|s| !s.is_empty()),
                                name: tc
                                    .get("function")
                                    .and_then(|f| f.get("name"))
                                    .map(|n| n.decoded.as_str())
                                    .filter(|s| !s.is_empty()),
                                args: tc.get("function").and_then(|f| f.get("arguments")),
                            });
                        }
                    }
                }
            }
            if !frags.is_empty() {
                return SseDelta::ToolArgs(frags);
            }
            if let Some(choices) = root.get("choices") {
                for ch in &choices.items {
                    if let Some(c) = ch.get("delta").and_then(|d| d.get("content")) {
                        if c.kind == NodeKind::Str {
                            return SseDelta::Text {
                                index: None,
                                node: c,
                            };
                        }
                    }
                }
            }
            SseDelta::Other
        }
        Protocol::Anthropic => crate::anthropic::sse_delta(root),
    }
}

/// 文本 delta 帧。`index` 仅 Anthropic 使用（`content_block.index`），OpenAI 忽略。
pub fn synth_text_delta(p: Protocol, index: u64, id: Option<&str>, text: &str) -> Vec<u8> {
    match p {
        Protocol::OpenAi => {
            let mut envelope = serde_json::Map::new();
            if let Some(i) = id {
                envelope.insert("id".into(), Value::String(i.to_string()));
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
        Protocol::Anthropic => {
            let escaped = String::from_utf8_lossy(&crate::json_span::escape_json(text.as_bytes()))
                .into_owned();
            format!(
                "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"type\":\"text_delta\",\"text\":\"{escaped}\"}}}}\n\n"
            )
            .into_bytes()
        }
    }
}

pub fn synth_tool_delta(
    p: Protocol,
    id: Option<&str>,
    index: u64,
    call_id: &str,
    name: &str,
    args: &[u8],
) -> Vec<u8> {
    match p {
        Protocol::OpenAi => {
            let id_label = Value::String(call_id.to_string());
            let args_text = String::from_utf8_lossy(args).into_owned();
            let mut envelope = serde_json::Map::new();
            if let Some(i) = id {
                envelope.insert("id".into(), Value::String(i.to_string()));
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
                        "index": index,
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
        Protocol::Anthropic => {
            // Anthropic 工具块生命周期固定为 start -> delta -> stop，且参数只能一次性
            // 给全（代理替换参数，不能边到边发）。三帧按序拼接，由 SSE 切分器再拆帧。
            let id = if call_id.is_empty() {
                format!("toolu_proxy_{index}")
            } else {
                call_id.to_string()
            };
            let id_lit = serde_json::to_string(&id).unwrap_or_else(|_| "\"\"".to_string());
            let name_lit = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".to_string());
            let partial =
                String::from_utf8_lossy(&crate::json_span::escape_json(args)).into_owned();
            format!(
                "event: content_block_start\n\
data: {{\"type\":\"content_block_start\",\"index\":{index},\"content_block\":{{\"type\":\"tool_use\",\"id\":{id_lit},\"name\":{name_lit},\"input\":{{}}}}}}\n\n\
event: content_block_delta\n\
data: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{partial}\"}}}}\n\n\
event: content_block_stop\n\
data: {{\"type\":\"content_block_stop\",\"index\":{index}}}\n\n"
            )
            .into_bytes()
        }
    }
}

/// SSE 错误帧（含 `event:` 行与结尾空行），调用方直接写入输出流。
pub fn sse_error(p: Protocol, code: &str) -> String {
    match p {
        Protocol::OpenAi => format!("data: {{\"error\":{{\"code\":\"{code}\"}}}}\n\n"),
        Protocol::Anthropic => format!(
            "event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"api_error\",\"message\":\"{code}\"}}}}\n\n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_span::parse;

    const OPENAI_REQUEST: &str = include_str!("../../../fixtures/requests/basic_pii.json");

    /// P1：同一 OpenAI 请求，分派层与直调 openai::request_blocks 逐项相同。
    #[test]
    fn p1_dispatch_matches_openai_request_blocks() {
        let root = parse(OPENAI_REQUEST.as_bytes()).unwrap();
        let direct = crate::openai::request_blocks(&root);
        let via = request_blocks(Protocol::OpenAi, &root);
        assert_eq!(direct.len(), via.len());
        for (a, b) in direct.iter().zip(via.iter()) {
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.role, b.role);
            assert_eq!(a.location, b.location);
            assert_eq!(a.decoded, b.decoded);
            assert_eq!(a.number_literal, b.number_literal);
        }
    }

    /// P2：OpenAI 形状请求缺少 max_tokens，Anthropic 形状校验必须拒绝。
    #[test]
    fn p2_anthropic_rejects_openai_shape() {
        let root = parse(OPENAI_REQUEST.as_bytes()).unwrap();
        let err = ensure_request_shape(Protocol::Anthropic, &root).unwrap_err();
        assert!(matches!(err, MaskError::MalformedRequest { .. }));
    }
}
