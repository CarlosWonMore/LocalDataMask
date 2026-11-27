//! 协议分派层（阶段 1）。
//!
//! `Protocol::OpenAi` 分支逐条转调 `crate::openai::*`，行为与调用方直调完全一致；
//! `Protocol::Anthropic` 在本阶段只做请求形状校验的最小骨架（`messages` 数组 +
//! `max_tokens` 必填），其余函数返回空值，真实解析留给阶段 2/3。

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
    Text(&'a Node<'a>),
    ToolArgs(Vec<ToolArgFragment<'a>>),
    Other,
}

pub struct ToolArgFragment<'a> {
    pub index: u64,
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
        Protocol::Anthropic => {
            if root.kind != NodeKind::Object {
                return Err(MaskError::MalformedRequest {
                    reason: "request root is not an object",
                });
            }
            match root.get("messages") {
                Some(m) if m.kind == NodeKind::Array => {}
                _ => {
                    return Err(MaskError::MalformedRequest {
                        reason: "request missing messages array",
                    })
                }
            }
            if root.get("max_tokens").is_none() {
                return Err(MaskError::MalformedRequest {
                    reason: "request missing max_tokens",
                });
            }
            Ok(())
        }
    }
}

pub fn request_blocks<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    match p {
        Protocol::OpenAi => crate::openai::request_blocks(root),
        Protocol::Anthropic => Vec::new(),
    }
}

pub fn tool_definition_strings<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<&'a str> {
    match p {
        Protocol::OpenAi => crate::openai::tool_definition_strings(root),
        Protocol::Anthropic => Vec::new(),
    }
}

pub fn response_text_blocks<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    match p {
        Protocol::OpenAi => crate::openai::response_text_blocks(root),
        Protocol::Anthropic => Vec::new(),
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
        Protocol::Anthropic => Vec::new(),
    }
}

pub fn finish_reasons<'a>(p: Protocol, root: &'a Node<'a>) -> Vec<&'a str> {
    match p {
        Protocol::OpenAi => crate::openai::finish_reasons(root),
        Protocol::Anthropic => Vec::new(),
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
                                index: tc
                                    .get("index")
                                    .and_then(|n| n.decoded.parse::<u64>().ok())
                                    .unwrap_or(frags.len() as u64),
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
                            return SseDelta::Text(c);
                        }
                    }
                }
            }
            SseDelta::Other
        }
        Protocol::Anthropic => SseDelta::Other,
    }
}

pub fn synth_text_delta(p: Protocol, id: Option<&str>, text: &str) -> Vec<u8> {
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
        Protocol::Anthropic => Vec::new(),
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
        Protocol::Anthropic => Vec::new(),
    }
}

pub fn sse_error(p: Protocol, code: &str) -> String {
    match p {
        Protocol::OpenAi => format!("{{\"error\":{{\"code\":\"{code}\"}}}}"),
        Protocol::Anthropic => String::new(),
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
