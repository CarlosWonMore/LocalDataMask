//! Anthropic Messages 协议视图（非流式 + SSE 事件识别）。
//!
//! 与 `openai` 模块同构：只认识 system / messages.content / tool_use.input /
//! tool_result / tools[].input_schema / content[].text 这些结构，控制字段一律不动。
//! `tool_use.input` 是 JSON 对象，参数按叶子逐个登记，保持键序与字节保真。

use ldm_core::error::MaskError;
use ldm_core::model::BlockKind;

use crate::json_span::{Node, NodeKind};
use crate::openai::WireBlock;
use crate::protocol::{ArgsCarrier, SseDelta, ToolArgFragment, ToolCallView};

/// 校验 Anthropic Messages 请求形状：顶层对象 + `messages` 数组 + `max_tokens` 数字。
pub fn ensure_request_shape(root: &Node<'_>) -> Result<(), MaskError> {
    if root.kind != NodeKind::Object {
        return Err(MaskError::MalformedRequest {
            reason: "request root is not an object",
        });
    }
    match root.get("messages") {
        Some(m) if m.kind == NodeKind::Array => {}
        Some(_) => {
            return Err(MaskError::MalformedRequest {
                reason: "messages must be an array",
            })
        }
        None => {
            return Err(MaskError::MalformedRequest {
                reason: "request missing messages array",
            })
        }
    }
    match root.get("max_tokens") {
        Some(n) if n.kind == NodeKind::Number => Ok(()),
        Some(_) => Err(MaskError::MalformedRequest {
            reason: "max_tokens must be a number",
        }),
        None => Err(MaskError::MalformedRequest {
            reason: "request missing max_tokens",
        }),
    }
}

/// 提取请求中的可处理内容块（design §4 映射）。
pub fn request_blocks<'a>(root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    let mut out = Vec::new();

    if let Some(system) = root.get("system") {
        match system.kind {
            NodeKind::Str => out.push(block(
                BlockKind::Text,
                Some("system"),
                "system",
                system,
                false,
            )),
            NodeKind::Array => {
                for (i, part) in system.items.iter().enumerate() {
                    if part_type(part) == Some("text") {
                        if let Some(t) = text_node(part) {
                            out.push(block(
                                BlockKind::Text,
                                Some("system"),
                                format!("system[{i}].text"),
                                t,
                                false,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let Some(messages) = root.get("messages") else {
        return out;
    };
    for (mi, msg) in messages.items.iter().enumerate() {
        let role = msg.get("role").map(|r| r.decoded.as_str());
        if let Some(content) = msg.get("content") {
            match content.kind {
                NodeKind::Str => out.push(block(
                    BlockKind::Text,
                    role,
                    format!("messages[{mi}].content"),
                    content,
                    false,
                )),
                NodeKind::Array => {
                    for (ci, part) in content.items.iter().enumerate() {
                        let location = format!("messages[{mi}].content[{ci}]");
                        match part_type(part) {
                            Some("text") => {
                                if let Some(t) = text_node(part) {
                                    out.push(block(
                                        BlockKind::Text,
                                        role,
                                        format!("{location}.text"),
                                        t,
                                        false,
                                    ));
                                }
                            }
                            Some("tool_use") => {
                                if let Some(input) = part.get("input") {
                                    collect_input_leaves(
                                        input,
                                        "",
                                        &format!("{location}.input"),
                                        role,
                                        None,
                                        &mut out,
                                    );
                                }
                            }
                            Some("tool_result") => {
                                let Some(c) = part.get("content") else {
                                    continue;
                                };
                                match c.kind {
                                    NodeKind::Str => out.push(block(
                                        BlockKind::ToolResult,
                                        role,
                                        format!("{location}.content"),
                                        c,
                                        false,
                                    )),
                                    NodeKind::Array => {
                                        for (ti, tp) in c.items.iter().enumerate() {
                                            if part_type(tp) == Some("text") {
                                                if let Some(t) = text_node(tp) {
                                                    out.push(block(
                                                        BlockKind::ToolResult,
                                                        role,
                                                        format!("{location}.content[{ti}].text"),
                                                        t,
                                                        false,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    // 防御性覆盖（design D5）：规范不允许 content 是对象，
                                    // 但静默丢弃会让不合规形状成为完整漏检通道。按成员提取处理。
                                    NodeKind::Object => collect_input_leaves(
                                        c,
                                        "",
                                        &format!("{location}.content"),
                                        role,
                                        None,
                                        &mut out,
                                    ),
                                    _ => {}
                                }
                            }
                            Some("image") => {
                                // 多模态：仅登记，不检测/不脱敏
                                out.push(WireBlock {
                                    kind: BlockKind::Multimodal,
                                    role,
                                    location,
                                    decoded: "",
                                    node: part,
                                    number_literal: false,
                                    member_key: None,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// `tools[].input_schema` 内所有字符串叶子（凭据闸门扫描范围）。
pub fn tool_definition_strings<'a>(root: &'a Node<'a>) -> Vec<&'a str> {
    let mut out = Vec::new();
    let Some(tools) = root.get("tools") else {
        return out;
    };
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
    for tool in &tools.items {
        if let Some(schema) = tool.get("input_schema") {
            walk(schema, &mut out);
        }
    }
    out
}

/// 响应（非流式）中的文本块：`content[].text`。
pub fn response_text_blocks<'a>(root: &'a Node<'a>) -> Vec<WireBlock<'a>> {
    let mut out = Vec::new();
    let Some(content) = root.get("content") else {
        return out;
    };
    for (i, part) in content.items.iter().enumerate() {
        if part_type(part) != Some("text") {
            continue;
        }
        if let Some(t) = text_node(part) {
            out.push(block(
                BlockKind::Text,
                Some("assistant"),
                format!("content[{i}].text"),
                t,
                false,
            ));
        }
    }
    out
}

/// `content[]` 中 `type=tool_use` 的调用视图；`index` 取数组下标。
pub fn tool_calls<'a>(root: &'a Node<'a>) -> Vec<ToolCallView<'a>> {
    let mut out = Vec::new();
    let Some(content) = root.get("content") else {
        return out;
    };
    for (i, part) in content.items.iter().enumerate() {
        if part_type(part) != Some("tool_use") {
            continue;
        }
        out.push(ToolCallView {
            index: i as u64,
            call_id: part.get("id"),
            name: part.get("name").map(|n| n.decoded.as_str()),
            args: part.get("input").map(ArgsCarrier::Object),
        });
    }
    out
}

/// `stop_reason == "tool_use"` 归一化为 `tool_calls`，其余为 `stop`。
pub fn finish_reasons<'a>(root: &'a Node<'a>) -> Vec<&'a str> {
    if root.get("stop_reason").map(|n| n.decoded.as_str()) == Some("tool_use") {
        vec!["tool_calls"]
    } else {
        vec!["stop"]
    }
}

/// SSE 事件识别（design §5）。
///
/// 只认识四类事件：工具块 start、`input_json_delta`、`text_delta`、块 stop。
/// 其余（`message_start` / `ping` / `message_delta` / `message_stop` / 文本块
/// start·stop）一律 `Other`，由消费方原样透传或按缓冲状态暂存。
pub fn sse_delta<'a>(root: &'a Node<'a>) -> SseDelta<'a> {
    let event_type = root
        .get("type")
        .filter(|n| n.kind == NodeKind::Str)
        .map(|n| n.decoded.as_str());
    match event_type {
        Some("content_block_start") => {
            let block = root.get("content_block");
            let is_tool = block
                .and_then(|b| b.get("type"))
                .map(|t| t.decoded.as_str())
                == Some("tool_use");
            if !is_tool {
                return SseDelta::Other;
            }
            SseDelta::ToolBlockStart {
                index: index_of(root).unwrap_or(0),
                call_id: block
                    .and_then(|b| b.get("id"))
                    .map(|n| n.decoded.as_str())
                    .filter(|s| !s.is_empty()),
                name: block
                    .and_then(|b| b.get("name"))
                    .map(|n| n.decoded.as_str())
                    .filter(|s| !s.is_empty()),
            }
        }
        Some("content_block_delta") => {
            let delta = root.get("delta");
            match delta
                .and_then(|d| d.get("type"))
                .map(|n| n.decoded.as_str())
            {
                Some("input_json_delta") => SseDelta::ToolArgs(vec![ToolArgFragment {
                    index: index_of(root),
                    call_id: None,
                    name: None,
                    args: delta
                        .and_then(|d| d.get("partial_json"))
                        .filter(|n| n.kind == NodeKind::Str),
                }]),
                Some("text_delta") => match delta
                    .and_then(|d| d.get("text"))
                    .filter(|n| n.kind == NodeKind::Str)
                {
                    Some(node) => SseDelta::Text {
                        index: index_of(root),
                        node,
                    },
                    None => SseDelta::Other,
                },
                _ => SseDelta::Other,
            }
        }
        Some("content_block_stop") => match index_of(root) {
            Some(index) => SseDelta::ToolBlockStop { index },
            None => SseDelta::Other,
        },
        _ => SseDelta::Other,
    }
}

fn index_of(root: &Node<'_>) -> Option<u64> {
    root.get("index")
        .and_then(|n| n.decoded.parse::<u64>().ok())
}

fn part_type<'a>(part: &'a Node<'a>) -> Option<&'a str> {
    part.get("type")
        .filter(|t| t.kind == NodeKind::Str)
        .map(|t| t.decoded.as_str())
}

fn text_node<'a>(part: &'a Node<'a>) -> Option<&'a Node<'a>> {
    part.get("text").filter(|t| t.kind == NodeKind::Str)
}

fn block<'a>(
    kind: BlockKind,
    role: Option<&'a str>,
    location: impl Into<String>,
    node: &'a Node<'a>,
    number_literal: bool,
) -> WireBlock<'a> {
    block_member(kind, role, location, node, number_literal, None)
}

/// 带成员键的块构造：对象成员的键作为上下文随块传递（design D1）。
fn block_member<'a>(
    kind: BlockKind,
    role: Option<&'a str>,
    location: impl Into<String>,
    node: &'a Node<'a>,
    number_literal: bool,
    member_key: Option<&'a str>,
) -> WireBlock<'a> {
    WireBlock {
        kind,
        role,
        location: location.into(),
        decoded: &node.decoded,
        node,
        number_literal,
        member_key,
    }
}

/// `tool_use.input` 的叶子遍历：字符串与数值叶子都产出参数块。
fn collect_input_leaves<'a>(
    node: &'a Node<'a>,
    path: &str,
    base: &str,
    role: Option<&'a str>,
    member_key: Option<&'a str>,
    out: &mut Vec<WireBlock<'a>>,
) {
    // 下标段（以 '[' 开头）直接拼接，不加点：`input[0]` 而不是 `input.[0]`。
    let location = if path.is_empty() {
        base.to_string()
    } else if path.starts_with('[') {
        format!("{base}{path}")
    } else {
        format!("{base}.{path}")
    };
    match node.kind {
        NodeKind::Str => out.push(block_member(
            BlockKind::ToolCallArgs,
            role,
            location,
            node,
            false,
            member_key,
        )),
        NodeKind::Number => out.push(block_member(
            BlockKind::ToolCallArgs,
            role,
            location,
            node,
            true,
            member_key,
        )),
        NodeKind::Object => {
            for (i, m) in node.members.iter().enumerate() {
                // 定位别名只用下标，绝不拼成员键：键可能是敏感值（如键本身是手机号），
                // 而 location 会进审计事件，审计契约要求「仅含下标、不含内容」。
                let child = format!("{path}[{i}]");
                // 成员键只取直接键：嵌套路径不参与键名匹配（与文本形态语义一致）
                collect_input_leaves(&m.value, &child, base, role, Some(m.key), out);
            }
        }
        NodeKind::Array => {
            for (i, item) in node.items.iter().enumerate() {
                collect_input_leaves(item, &format!("{path}[{i}]"), base, role, member_key, out);
            }
        }
        _ => {}
    }
}
