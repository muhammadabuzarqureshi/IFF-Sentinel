use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, SET_COOKIE};
use reqwest::redirect::Policy;
use std::time::Duration;

/// Redirects and cookies are handled by each check itself, because they are part of the answer.
pub fn build_http_client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
        .user_agent(concat!("IFF-Sentinel/", env!("CARGO_PKG_VERSION")))
        .build()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub same_site: Option<String>,
}

impl Cookie {
    pub fn new(name: &str, value: &str) -> Self {
        Self { name: name.to_string(), value: value.to_string(), same_site: None }
    }
}

/// The cookies a response sets.
pub fn set_cookies(headers: &HeaderMap) -> Vec<Cookie> {
    headers.get_all(SET_COOKIE).iter().filter_map(|v| parse_cookie(v.to_str().ok()?)).collect()
}

fn parse_cookie(text: &str) -> Option<Cookie> {
    let mut parts = text.split(';').map(str::trim);
    let (name, value) = parts.next()?.split_once('=')?;
    let mut cookie = Cookie::new(name.trim(), value.trim());
    for part in parts {
        let (key, setting) = part.split_once('=').unwrap_or((part, ""));
        if key.eq_ignore_ascii_case("samesite") {
            cookie.same_site = Some(setting.to_string());
        }
        if key.eq_ignore_ascii_case("max-age") && setting.parse::<i64>().is_ok_and(|s| s <= 0) {
            cookie.value.clear(); // the server deletes this cookie
        }
    }
    Some(cookie)
}

/// The `Cookie` header a browser would send.
pub fn cookie_header(cookies: &[Cookie]) -> String {
    cookies.iter().map(|c| format!("{}={}", c.name, c.value)).collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cookies() {
        let cookie = parse_cookie("sid=a=b; Path=/; samesite=Lax").unwrap();
        assert_eq!((cookie.name.as_str(), cookie.value.as_str()), ("sid", "a=b"));
        assert_eq!(cookie.same_site.as_deref(), Some("Lax"));
        assert_eq!(parse_cookie("sid=x; Max-Age=0").unwrap().value, "");
        assert!(parse_cookie("nonsense").is_none());
    }
}
