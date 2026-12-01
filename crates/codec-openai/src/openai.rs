//! OpenAI Chat Completions 协议视图（3.1/3.2）。
//!
//! 把请求/响应 JSON 映射为一组内容块 + 补丁目标；保留所有控制字段
//! （工具名、调用 ID、鉴权头、缓存元数据）不动：本模块只认识
//! messages / tool_calls / tool 结果 / tools 定义 / choices 文本这些结构。

use ldm_core::error::MaskError;
use ldm_core::model::BlockKind;

use crate::json_span::{Node, NodeKind};

/// 一个可脱敏/回填的字符串块在 buffer 中的定位。
#[derive(Debug, Clone)]
pub struct WireBlock<'a> {
    pub kind: BlockKind,
    pub role: Option<&'a str>,
    /// 块定位别名（审计安全，不含内容）
    pub location: String,
    /// 解码文本
    pub decoded: &'a str,
    /// 承载内容的字符串节点（含 raw span 与转义映射）
    pub node: &'a Node<'a>,
    /// 是否来自 JSON 数字字面量（数值恢复标记），仅 tool args 内有意义
    pub number_literal: bool,
    /// 结构化成员的键（仅对象成员块填写）。键只作上下文，不进检测文本、不进跨度、
    /// 不进审计；进入复用身份哈希是必要的（否则键不同的两个成员会互相复用）。
    pub member_key: Option<&'a str>,
}

/// 提取请求中的可处理内容块。
///
/// 规则：
/// - messages[].content：string → Text；数组 → 逐个 {type:text} part（Multimodal 其余仅登记）
/// - messages[].tool_calls[].function.arguments（历史 assistant）→ ToolCallArgs
/// - role=tool 的 content → ToolResult
/// - name / 工具定义 / 其余字段：不提取（原样保留）；工具定义另行扫描凭据
pub fn request_blocks<'a>(root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    let mut out = Vec::new();
    let Some(messages) = root.get("messages") else {
        return out;
    };
    for (mi, msg) in messages.items.iter().enumerate() {
        let role = msg.get("role").map(|r| r.decoded.as_str());
        if let Some(content) = msg.get("content") {
            match content.kind {
                NodeKind::Str => {
                    let kind = if role == Some("tool") {
                        BlockKind::ToolResult
                    } else {
                        BlockKind::Text
                    };
                    out.push(WireBlock {
                        kind,
                        role,
                        location: format!("messages[{mi}].content"),
                        decoded: &content.decoded,
                        node: content,
                        number_literal: false,
                        member_key: None,
                    });
                }
                NodeKind::Array => {
                    for (pi, part) in content.items.iter().enumerate() {
                        let ptype = part.get("type").map(|t| t.decoded.as_str()).unwrap_or("");
                        if ptype == "text" {
                            if let Some(t) = part.get("text") {
                                out.push(WireBlock {
                                    kind: BlockKind::Text,
                                    role,
                                    location: format!("messages[{mi}].content[{pi}]"),
                                    decoded: &t.decoded,
                                    node: t,
                                    number_literal: false,
                                    member_key: None,
                                });
                            }
                        } else {
                            // 非文本多模态 part：登记但不脱敏
                            out.push(WireBlock {
                                kind: BlockKind::Multimodal,
                                role,
                                location: format!("messages[{mi}].content[{pi}]"),
                                decoded: "",
                                node: part,
                                number_literal: false,
                                member_key: None,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(tcs) = msg.get("tool_calls") {
            for (ci, tc) in tcs.items.iter().enumerate() {
                if let Some(args) = tc.get("function").and_then(|f| f.get("arguments")) {
                    out.push(WireBlock {
                        kind: BlockKind::ToolCallArgs,
                        role,
                        location: format!("messages[{mi}].tool_calls[{ci}].function.arguments"),
                        decoded: &args.decoded,
                        node: args,
                        number_literal: false,
                        member_key: None,
                    });
                }
            }
        }
    }
    out
}

/// 响应（非流式）中的文本块：choices[].message.content。
pub fn response_text_blocks<'a>(root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    let mut out = Vec::new();
    let Some(choices) = root.get("choices") else {
        return out;
    };
    for (ci, ch) in choices.items.iter().enumerate() {
        let Some(msg) = ch.get("message") else {
            continue;
        };
        let role = msg.get("role").map(|r| r.decoded.as_str());
        if let Some(content) = msg.get("content") {
            if content.kind == NodeKind::Str {
                out.push(WireBlock {
                    kind: BlockKind::Text,
                    role,
                    location: format!("choices[{ci}].message.content"),
                    decoded: &content.decoded,
                    node: content,
                    number_literal: false,
                    member_key: None,
                });
            }
        }
    }
    out
}

/// 提取响应/流式 chunk 中的完整 tool_calls 数组节点。
pub fn tool_calls_nodes<'a>(root: &'a Node<'a>) -> Vec<&'a Node<'a>> {
    let mut out = Vec::new();
    if let Some(choices) = root.get("choices") {
        for ch in &choices.items {
            let holder = ch.get("message").or_else(|| ch.get("delta"));
            if let Some(tcs) = holder.and_then(|m| m.get("tool_calls")) {
                if tcs.kind == NodeKind::Array {
                    for tc in &tcs.items {
                        out.push(tc);
                    }
                }
            }
        }
    }
    out
}

/// 提取 choices[].finish_reason（若有）。
pub fn finish_reasons<'a>(root: &'a Node<'a>) -> Vec<&'a str> {
    let mut out = Vec::new();
    if let Some(choices) = root.get("choices") {
        for ch in &choices.items {
            if let Some(fr) = ch.get("finish_reason") {
                if fr.kind == NodeKind::Str {
                    out.push(fr.decoded.as_str());
                }
            }
        }
    }
    out
}

/// 请求里的模型绑定文本全集（用于 unregistered_credential 检测范围）：
/// messages 文本 + 历史 arguments + system prompt。工具定义单独由 tool_definitions 处理。
pub fn credentials_scan_blocks<'a>(root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    request_blocks(root)
        .into_iter()
        .filter(|b| {
            matches!(
                b.kind,
                BlockKind::Text | BlockKind::ToolCallArgs | BlockKind::ToolResult
            )
        })
        .collect()
}

/// 工具定义（tools[] 或 functions[]）的字符串值节点遍历（检测真实凭据用）。
pub fn tool_definition_strings<'a>(root: &'a Node<'a>) -> Vec<&'a str> {
    let mut out = Vec::new();
    let defs = root.get("tools").or_else(|| root.get("functions"));
    let Some(defs) = defs else { return out };
    fn walk<'b>(node: &'b Node<'b>, out: &mut Vec<&'b str>) {
        match node.kind {
            NodeKind::Str => out.push(&node.decoded),
            NodeKind::Object => {
                for m in &node.members {
                    walk(&m.value, out);
                }
            }
            NodeKind::Array => {
                for it in &node.items {
                    walk(it, out);
                }
            }
            _ => {}
        }
    }
    walk(defs, &mut out);
    out
}

/// 校验根节点必须是非空对象。
pub fn ensure_request_shape(root: &Node<'_>) -> Result<(), MaskError> {
    if root.kind != NodeKind::Object {
        return Err(MaskError::MalformedRequest {
            reason: "request root is not an object",
        });
    }
    if root.get("messages").is_none() {
        return Err(MaskError::MalformedRequest {
            reason: "request missing messages",
        });
    }
    Ok(())
}
