//! 编译期依赖方向审计（design.md §1、tasks 2.1）：
//! 读 Cargo.toml 断言 ldm-core 的 [dependencies] 为空——即不含 HTTP、
//! OpenAI/MCP 厂商结构或任何第三方 SDK。

use std::fs;

#[test]
fn core_has_zero_third_party_dependencies() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let text = fs::read_to_string(format!("{manifest}/Cargo.toml")).expect("read Cargo.toml");
    // 截取 [dependencies] 段（到下一个 [section] 或文件结束）
    let deps_section = extract_section(&text, "dependencies").unwrap_or_default();
    let deps = deps_section
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect::<Vec<_>>();
    assert!(
        deps.is_empty(),
        "ldm-core 必须零第三方运行时依赖，实得: {deps:?}"
    );
}

#[test]
fn core_never_mentions_vendor_or_http_types() {
    // 源码级护栏：core 内不得出现 serde/hyper/reqwest/openai/mcp 等关键字（注释除外）
    let manifest = env!("CARGO_MANIFEST_DIR");
    let mut offenders = Vec::new();
    for entry in walkdir_test(manifest) {
        if let Some(name) = entry.strip_suffix(".rs") {
            let path = format!("{manifest}/{name}");
            let src = fs::read_to_string(&path).unwrap_or_default();
            let code_only = strip_comments(&src);
            for kw in [
                "serde", "hyper", "reqwest", "axum", "openai", "mcp", "tokio",
            ] {
                if code_only.contains(kw) {
                    offenders.push(format!("{name}:{kw}"));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "core 源码含厂商/HTTP 关键字: {offenders:?}"
    );
}

fn extract_section(text: &str, name: &str) -> Option<String> {
    let header = format!("[{name}]");
    let start = text.find(&header)? + header.len();
    let rest = &text[start..];
    let end = rest.find('[').unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// 极简递归列出 src 相对路径（不引入 walkdir 依赖）。
fn walkdir_test(root: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec!["src".to_string()];
    while let Some(dir) = stack.pop() {
        let full = format!("{root}/{dir}");
        if let Ok(rd) = fs::read_dir(&full) {
            for e in rd.flatten() {
                let p = e.path();
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .display()
                    .to_string()
                    .replace('\\', "/");
                if p.is_dir() {
                    stack.push(rel.clone());
                } else if rel.ends_with(".rs") && !rel.contains("/tests/") {
                    out.push(rel);
                }
            }
        }
    }
    out
}
