//! 工具 JSON Schema 子集校验器（恢复后重新校验；5.4 / tool-calling）。
//!
//! 支持：type(string/number/integer/boolean/object/array/null)、properties、
//! required、additionalProperties(bool)、items、enum、minLength/maxLength、
//! minimum/maximum、minItems/maxItems。够声明式工具参数使用，不引入重型依赖。

use serde_json::Value;

use ldm_core::error::MaskError;

pub fn validate(value: &Value, schema: &Value, path: &str) -> Result<(), MaskError> {
    let fail = |expected: &'static str| MaskError::SchemaValidationFailed {
        path: path.to_string(),
        expected,
    };
    // type 可为字符串或数组
    if let Some(ty) = schema.get("type") {
        let ok = match ty {
            Value::String(t) => type_matches(value, t),
            Value::Array(ts) => ts
                .iter()
                .any(|t| t.as_str().map(|t| type_matches(value, t)).unwrap_or(false)),
            _ => return Err(fail("valid type keyword")),
        };
        if !ok {
            return Err(fail("declared type"));
        }
    }
    if let Some(en) = schema.get("enum").and_then(|e| e.as_array()) {
        if !en.iter().any(|c| c == value) {
            return Err(fail("enum membership"));
        }
    }
    match value {
        Value::Object(map) => {
            if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                for (k, v) in map {
                    if let Some(sub) = props.get(k) {
                        validate(v, sub, &format!("{path}.{k}"))?;
                    } else if schema.get("additionalProperties").and_then(|a| a.as_bool())
                        == Some(false)
                    {
                        return Err(MaskError::SchemaValidationFailed {
                            path: format!("{path}.{k}"),
                            expected: "no additional properties",
                        });
                    }
                }
            }
            if let Some(req) = schema.get("required").and_then(|r| r.as_array()) {
                for r in req {
                    if let Some(name) = r.as_str() {
                        if !map.contains_key(name) {
                            return Err(MaskError::SchemaValidationFailed {
                                path: format!("{path}.{name}"),
                                expected: "required property",
                            });
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(items) = schema.get("items") {
                for (i, v) in arr.iter().enumerate() {
                    validate(v, items, &format!("{path}[{i}]"))?;
                }
            }
            if let Some(min) = schema.get("minItems").and_then(|m| m.as_u64()) {
                if (arr.len() as u64) < min {
                    return Err(fail("minItems"));
                }
            }
            if let Some(max) = schema.get("maxItems").and_then(|m| m.as_u64()) {
                if (arr.len() as u64) > max {
                    return Err(fail("maxItems"));
                }
            }
        }
        Value::String(s) => {
            if let Some(min) = schema.get("minLength").and_then(|m| m.as_u64()) {
                if (s.chars().count() as u64) < min {
                    return Err(fail("minLength"));
                }
            }
            if let Some(max) = schema.get("maxLength").and_then(|m| m.as_u64()) {
                if (s.chars().count() as u64) > max {
                    return Err(fail("maxLength"));
                }
            }
        }
        Value::Number(n) => {
            if let Some(min) = schema.get("minimum").and_then(|m| m.as_f64()) {
                if n.as_f64().map(|f| f < min).unwrap_or(false) {
                    return Err(fail("minimum"));
                }
            }
            if let Some(max) = schema.get("maximum").and_then(|m| m.as_f64()) {
                if n.as_f64().map(|f| f > max).unwrap_or(false) {
                    return Err(fail("maximum"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn type_matches(v: &Value, t: &str) -> bool {
    match t {
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => {
            v.is_i64() || v.is_u64() || v.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false)
        }
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "null" => v.is_null(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scalar_types() {
        assert!(validate(&json!("x"), &json!({"type":"string"}), "$").is_ok());
        assert!(validate(&json!(1), &json!({"type":"string"}), "$").is_err());
        assert!(validate(&json!(1.5), &json!({"type":"integer"}), "$").is_err());
        assert!(validate(&json!(2.0), &json!({"type":"integer"}), "$").is_ok());
    }

    #[test]
    fn object_recursive() {
        let schema = json!({
            "type":"object",
            "properties": {"phone": {"type":"string","minLength":11,"maxLength":13}},
            "required": ["phone"],
            "additionalProperties": false
        });
        assert!(validate(&json!({"phone":"13800138000"}), &schema, "$").is_ok());
        assert!(validate(&json!({"phone":"138"}), &schema, "$").is_err());
        assert!(validate(&json!({}), &schema, "$").is_err());
        assert!(validate(&json!({"phone":"13800138000","x":1}), &schema, "$").is_err());
    }

    #[test]
    fn enum_and_items() {
        let schema = json!({"type":"array","items":{"enum":["sms","call"]}});
        assert!(validate(&json!(["sms", "call"]), &schema, "$").is_ok());
        assert!(validate(&json!(["fax"]), &schema, "$").is_err());
    }
}
