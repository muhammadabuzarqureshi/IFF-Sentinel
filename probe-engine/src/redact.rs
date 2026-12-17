//! Keeps live tokens out of the report, which people share and commit.

use serde_json::Value;

const SECRET_FIELDS: [&str; 6] =
    ["access_token", "refresh_token", "id_token", "session", "session_id", "token"];

/// Shows the start of a secret, so two secrets can be told apart.
pub fn mask(secret: &str) -> String {
    let count = secret.chars().count();
    if count < 12 {
        return "[hidden]".to_string();
    }
    let start: String = secret.chars().take(4).collect();
    format!("{start}...[{count} characters]")
}

/// Hides token fields in a JSON body and any of the given secrets in other text.
pub fn body(text: &str, secrets: &[&str]) -> String {
    let mut text = match serde_json::from_str::<Value>(text) {
        Ok(mut json) if json.is_object() || json.is_array() => {
            hide_fields(&mut json);
            json.to_string()
        }
        _ => text.to_string(),
    };
    for secret in secrets.iter().filter(|s| s.len() >= 6) {
        text = text.replace(secret, &mask(secret));
    }
    text
}

/// Hides codes and tokens in an address, in the part after `?` or `#`.
pub fn address(url: &str) -> String {
    let mut out = String::new();
    for part in url.split_inclusive(['?', '#', '&']) {
        let (text, end) = match part.strip_suffix(['?', '#', '&']) {
            Some(text) => (text, &part[text.len()..]),
            None => (part, ""),
        };
        match text.split_once('=') {
            Some((name, value))
                if name == "code" || SECRET_FIELDS.contains(&name.to_lowercase().as_str()) =>
            {
                out += &format!("{name}={}", mask(value));
            }
            _ => out += text,
        }
        out += end;
    }
    out
}

fn hide_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                match item {
                    Value::String(s) if SECRET_FIELDS.contains(&key.to_lowercase().as_str()) => *s = mask(s),
                    _ => hide_fields(item),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(hide_fields),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_tokens_in_json_and_text() {
        let json = r#"{"data":[{"access_token":"abcdefghijklmnop"}],"note":"ok"}"#;
        let out = body(json, &[]);
        assert!(!out.contains("efghijklmnop") && out.contains("\"note\":\"ok\""), "{out}");
        assert_eq!(body("id=supersecretvalue", &["supersecretvalue"]), "id=supe...[16 characters]");
        assert_eq!(mask("short"), "[hidden]");
    }

    #[test]
    fn hides_codes_in_addresses() {
        let url = "https://a.example/cb?code=abcdefghijklmnop&state=x#access_token=abcdefghijklmnop";
        let hidden =
            "https://a.example/cb?code=abcd...[16 characters]&state=x#access_token=abcd...[16 characters]";
        assert_eq!(address(url), hidden);
        assert_eq!(address("/login?next=/home"), "/login?next=/home");
    }
}
