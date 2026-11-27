//! 工具策略配置解析：把外部 JSON 装载成 `HashMap<String, ToolPolicy>`。
//!
//! 纯函数，不读文件、不碰环境变量；调用方（serve）负责来源选择与错误出口。
//! 未知键、未知策略取值、类型不符一律报错，不做静默降级。

use std::collections::HashMap;

use serde_json::Value;

use crate::tools::{FieldPolicy, ToolPolicy};

/// 解析 `{"tools": {"<tool>": {"target_service": "...", "fields": {...}}}}`。
///
/// `fields` 的键是点路径（如 `headers.authorization`），值只接受
/// `"pii"` / `"auth"` / `"forbidden"`（大小写敏感）。`path_prefix` 本次不实现。
pub fn parse_policy(text: &str) -> Result<HashMap<String, ToolPolicy>, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let root = root
        .as_object()
        .ok_or_else(|| "顶层必须是 JSON 对象".to_string())?;

    for key in root.keys() {
        if key != "tools" {
            return Err(format!("{key}: 未知顶层键"));
        }
    }
    let tools = root
        .get("tools")
        .ok_or_else(|| "缺少必填键 tools".to_string())?
        .as_object()
        .ok_or_else(|| "tools: 必须是对象".to_string())?;

    let mut out: HashMap<String, ToolPolicy> = HashMap::new();
    for (name, spec) in tools {
        let base = format!("tools.{name}");
        let spec = spec
            .as_object()
            .ok_or_else(|| format!("{base}: 必须是对象"))?;
        for key in spec.keys() {
            if key != "target_service" && key != "fields" {
                return Err(format!("{base}.{key}: 未知工具键"));
            }
        }

        let target_service = match spec.get("target_service") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(format!("{base}.target_service: 必须是字符串")),
        };

        let fields = spec
            .get("fields")
            .ok_or_else(|| format!("{base}.fields: 缺少必填键"))?
            .as_object()
            .ok_or_else(|| format!("{base}.fields: 必须是对象"))?;

        let mut map: HashMap<String, FieldPolicy> = HashMap::new();
        for (path, raw) in fields {
            let policy = match raw.as_str() {
                Some("pii") => FieldPolicy::RestorePii,
                Some("auth") => FieldPolicy::AuthSlot,
                Some("forbidden") => FieldPolicy::Forbidden,
                Some(other) => return Err(format!("{base}.fields.{path}: 未知策略 \"{other}\"")),
                None => return Err(format!("{base}.fields.{path}: 策略必须是字符串")),
            };
            map.insert(path.clone(), policy);
        }

        if target_service.is_none() && map.values().any(|p| matches!(p, &FieldPolicy::AuthSlot)) {
            return Err(format!(
                "{base}.target_service: 含 auth 字段时必须声明目标服务"
            ));
        }

        out.insert(
            name.clone(),
            ToolPolicy {
                fields: map,
                path_prefix: Vec::new(),
                target_service,
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "tools": {
        "crm.push": {
          "target_service": "crm",
          "fields": {
            "receiver_phone": "pii",
            "headers.authorization": "auth",
            "note": "forbidden"
          }
        }
      }
    }"#;

    #[test]
    fn parses_sample_policy() {
        let got = parse_policy(SAMPLE).expect("样例应解析成功");
        let push = got.get("crm.push").expect("应含 crm.push");
        assert_eq!(push.target_service.as_deref(), Some("crm"));
        assert!(push.path_prefix.is_empty());
        assert_eq!(push.fields.len(), 3);
        assert_eq!(push.fields["receiver_phone"], FieldPolicy::RestorePii);
        assert_eq!(push.fields["headers.authorization"], FieldPolicy::AuthSlot);
        assert_eq!(push.fields["note"], FieldPolicy::Forbidden);
    }

    #[test]
    fn rejects_unknown_policy_value() {
        let text = r#"{"tools":{"crm.push":{"fields":{"receiver_phone":"restore"}}}}"#;
        let err = parse_policy(text).expect_err("未知策略取值必须报错");
        assert_eq!(
            err,
            "tools.crm.push.fields.receiver_phone: 未知策略 \"restore\""
        );
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_policy(r#"{"tools": {"crm.push": }"#).is_err());
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        let text = r#"{"tool":{"crm.push":{"fields":{}}}}"#;
        let err = parse_policy(text).expect_err("未知顶层键必须报错");
        assert!(err.contains("tool"), "错误应指出未知键: {err}");
    }

    #[test]
    fn rejects_auth_field_without_target_service() {
        // T5：含 auth 字段却缺少 target_service 的工具无法证明受众，启动期即拒绝。
        let text = r#"{"tools":{"crm.push":{"fields":{"headers.authorization":"auth"}}}}"#;
        let err = parse_policy(text).expect_err("含 auth 字段但缺 target_service 必须报错");
        assert!(
            err.contains("tools.crm.push.target_service"),
            "错误应定位到工具: {err}"
        );
    }
}
