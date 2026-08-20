use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use std::time::Duration;

pub fn build_http_client(follow_redirects: bool) -> Result<Client, reqwest::Error> {
    // Note: Automatic cookie store is intentionally not enabled on the builder,
    // ensuring cookies are managed explicitly per probe per the Gate 1 audit.
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(10));

    if follow_redirects {
        builder = builder.redirect(Policy::limited(10));
    } else {
        builder = builder.redirect(Policy::none());
    }

    builder.build()
}

#[allow(dead_code)]
pub fn extract_cookie(headers: &reqwest::header::HeaderMap, cookie_name: &str) -> Option<String> {
    for value in headers.get_all(reqwest::header::SET_COOKIE) {
        if let Ok(cookie_str) = value.to_str() {
            for part in cookie_str.split(';') {
                let part = part.trim();
                if let Some((name, val)) = part.split_once('=') {
                    if name.trim() == cookie_name {
                        return Some(val.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn extract_all_cookies(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    let mut cookies = Vec::new();
    for value in headers.get_all(reqwest::header::SET_COOKIE) {
        if let Ok(cookie_str) = value.to_str() {
            if let Some(first_part) = cookie_str.split(';').next() {
                if let Some((name, val)) = first_part.split_once('=') {
                    cookies.push((name.trim().to_string(), val.trim().to_string()));
                }
            }
        }
    }
    cookies
}
