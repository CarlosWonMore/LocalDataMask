//! 凭据标签配置解析：把外部 JSON 装载成 `Vec<LabelSpec>`。
//!
//! 配置只允许标签元数据（引用标识、租户、受众、目标服务、允许工具、允许字段），
//! 任何秘密类或未知键一律拒绝，避免秘密写进可提交的配置文件。
//! 纯函数，不读文件、不碰环境变量；调用方（serve）负责来源选择与错误出口。

use std::collections::HashSet;

use serde_json::{Map, Value};

/// 一条仅标签凭据的元数据（不含秘密材料）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelSpec {
    pub label: String,
    pub tenant: String,
    pub audience: String,
    pub target_service: String,
    pub allowed_tools: Vec<String>,
    pub allowed_fields: Vec<String>,
}

const ALLOWED_KEYS: [&str; 6] = [
    "label",
    "tenant",
    "audience",
    "target_service",
    "allowed_tools",
    "allowed_fields",
];

/// 解析 `{"credentials": [{...}]}`；六个键全部必填，出现任何未知键即拒绝。
pub fn parse_credentials(text: &str) -> Result<Vec<LabelSpec>, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("JSON 解析失败: {e}"))?;
    let root = root
        .as_object()
        .ok_or_else(|| "顶层必须是 JSON 对象".to_string())?;

    for key in root.keys() {
        if key != "credentials" {
            return Err(format!("{key}: 未知顶层键"));
        }
    }
    let items = root
        .get("credentials")
        .ok_or_else(|| "缺少必填键 credentials".to_string())?
        .as_array()
        .ok_or_else(|| "credentials: 必须是数组".to_string())?;

    let mut out = Vec::with_capacity(items.len());
    let mut seen: HashSet<String> = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let base = format!("credentials[{i}]");
        let spec = item
            .as_object()
            .ok_or_else(|| format!("{base}: 必须是对象"))?;

        for key in spec.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "{base}.{key}: 不允许的字段（配置只允许标签，不含秘密）"
                ));
            }
        }

        let label = required_string(spec, &base, "label")?;
        let tenant = required_string(spec, &base, "tenant")?;
        let audience = required_string(spec, &base, "audience")?;
        let target_service = required_string(spec, &base, "target_service")?;
        let allowed_tools = required_string_array(spec, &base, "allowed_tools")?;
        let allowed_fields = required_string_array(spec, &base, "allowed_fields")?;

        if !seen.insert(label.clone()) {
            return Err(format!("{base}.label: 重复标签 \"{label}\""));
        }

        out.push(LabelSpec {
            label,
            tenant,
            audience,
            target_service,
            allowed_tools,
            allowed_fields,
        });
    }
    Ok(out)
}

fn required_string(spec: &Map<String, Value>, base: &str, key: &str) -> Result<String, String> {
    match spec.get(key) {
        None => Err(format!("{base}.{key}: 缺少必填键")),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("{base}.{key}: 必须是字符串")),
    }
}

fn required_string_array(
    spec: &Map<String, Value>,
    base: &str,
    key: &str,
) -> Result<Vec<String>, String> {
    let items = match spec.get(key) {
        None => return Err(format!("{base}.{key}: 缺少必填键")),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(format!("{base}.{key}: 必须是字符串数组")),
    };
    if items.is_empty() {
        return Err(format!("{base}.{key}: 不能是空数组"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (j, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(s) => out.push(s.to_string()),
            None => return Err(format!("{base}.{key}[{j}]: 必须是字符串")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "credentials": [
        {
          "label": "cred/local/crm",
          "tenant": "local",
          "audience": "crm",
          "target_service": "crm",
          "allowed_tools": ["crm.push"],
          "allowed_fields": ["headers.authorization"]
        }
      ]
    }"#;

    #[test]
    fn parses_labels() {
        let got = parse_credentials(SAMPLE).expect("合法配置应解析成功");
        assert_eq!(got.len(), 1);
        let s = &got[0];
        assert_eq!(s.label, "cred/local/crm");
        assert_eq!(s.tenant, "local");
        assert_eq!(s.audience, "crm");
        assert_eq!(s.target_service, "crm");
        assert_eq!(s.allowed_tools, vec!["crm.push".to_string()]);
        assert_eq!(s.allowed_fields, vec!["headers.authorization".to_string()]);
    }

    #[test]
    fn rejects_secret_field() {
        let text = r#"{"credentials":[{
          "label":"cred/local/crm","tenant":"local","audience":"crm",
          "target_service":"crm","allowed_tools":["crm.push"],
          "allowed_fields":["headers.authorization"],"secret":"sk-live-abc"
        }]}"#;
        let err = parse_credentials(text).expect_err("含 secret 键必须拒绝");
        assert!(
            err.contains("credentials[0].secret"),
            "错误必须指明具体路径: {err}"
        );
    }

    #[test]
    fn rejects_duplicate_label() {
        let text = r#"{"credentials":[
          {"label":"cred/local/crm","tenant":"local","audience":"crm",
           "target_service":"crm","allowed_tools":["crm.push"],
           "allowed_fields":["headers.authorization"]},
          {"label":"cred/local/crm","tenant":"local","audience":"crm",
           "target_service":"crm","allowed_tools":["crm.lookup"],
           "allowed_fields":["headers.authorization"]}
        ]}"#;
        let err = parse_credentials(text).expect_err("重复标签必须拒绝");
        assert!(err.contains("重复"), "错误应说明重复: {err}");
    }
}
