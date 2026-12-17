//! The rules that turn answers into PASS, FAIL or ERROR.

use probe_engine::entropy::evaluate_token_entropy;
use probe_engine::probes::api_key::{eval_error_leakage, eval_rate_limiting, find_leak};
use probe_engine::probes::oauth::{
    eval_redirect_uri, eval_referrer_leak, eval_state_replay, forge_tokens, is_safe_policy,
};
use probe_engine::probes::session::{classify_access, eval_csrf};
use probe_engine::probes::{classify, verdict, Reply};
use probe_engine::report::ResultStatus::{Error, Fail, Pass};
use reqwest::header::{HeaderMap, HeaderValue};

#[test]
fn only_a_clear_refusal_counts_as_one() {
    for status in [400, 401, 403, 422] {
        assert_eq!(classify(status), Reply::Rejected, "{status}");
    }
    for status in [302, 404, 405, 429, 500, 503] {
        assert_eq!(classify(status), Reply::Unclear, "{status}");
    }
    assert_eq!(verdict(&[Reply::Rejected, Reply::Rejected]), Pass);
    assert_eq!(verdict(&[Reply::Rejected, Reply::Accepted]), Fail);
    assert_eq!(verdict(&[Reply::Unclear, Reply::Accepted]), Fail);
    assert_eq!(verdict(&[Reply::Rejected, Reply::Unclear]), Error);
    assert_eq!(verdict(&[]), Error);
}

#[test]
fn state_replay() {
    assert_eq!(eval_state_replay((200, None), (400, None)), Pass);
    assert_eq!(eval_state_replay((200, None), (200, None)), Fail);
    assert_eq!(eval_state_replay((302, Some("/home")), (302, Some("/home"))), Fail);
    assert_eq!(eval_state_replay((302, Some("/home")), (302, Some("/login?error=state"))), Pass);
    assert_eq!(eval_state_replay((302, Some("/home")), (302, Some("/other"))), Error);
    assert_eq!(eval_state_replay((404, None), (404, None)), Error);
    assert_eq!(eval_state_replay((200, None), (500, None)), Error);
}

#[test]
fn redirect_uri() {
    let evil = "https://attacker.example/cb";
    assert_eq!(eval_redirect_uri(400, None, "", evil), Pass);
    assert_eq!(eval_redirect_uri(302, Some("https://app.example/cb?error=x"), "", evil), Pass);
    assert_eq!(eval_redirect_uri(302, Some("https://attacker.example/cb?code=1"), "", evil), Fail);
    assert_eq!(eval_redirect_uri(200, None, "<form action='https://attacker.example/cb'>", evil), Fail);
    // An error page sent with HTTP 200 is not an open redirect.
    assert_eq!(eval_redirect_uri(200, None, "Something went wrong", evil), Error);
    assert_eq!(eval_redirect_uri(404, None, "", evil), Error);
    assert_eq!(eval_redirect_uri(500, None, "", evil), Error);
}

#[test]
fn referrer() {
    assert!(is_safe_policy("no-referrer"));
    assert!(is_safe_policy("unsafe-url, strict-origin-when-cross-origin"));
    assert!(!is_safe_policy("no-referrer, unsafe-url"));
    assert!(!is_safe_policy("no-referrer-when-downgrade"));
    assert!(!is_safe_policy("something-else"));

    assert_eq!(eval_referrer_leak(200, None, Some("no-referrer")), Pass);
    assert_eq!(eval_referrer_leak(200, None, None), Fail);
    assert_eq!(eval_referrer_leak(302, Some("/home"), None), Pass);
    assert_eq!(eval_referrer_leak(302, Some("/home?code=1"), None), Fail);
    assert_eq!(eval_referrer_leak(404, None, Some("no-referrer")), Error);
}

#[test]
fn forged_tokens_are_still_readable() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine;
    let token = format!(
        "{}.{}.{}",
        B64.encode(r#"{"alg":"HS256"}"#),
        B64.encode(r#"{"sub":"me","aud":"x"}"#),
        B64.encode("sig")
    );
    let forged = forge_tokens(&token).unwrap();
    for (name, forged) in &forged {
        assert_ne!(forged, &token, "{name}");
        let claims = B64.decode(forged.split('.').nth(1).unwrap()).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(claims["aud"], "x", "{name}");
    }
    assert!(forge_tokens("header.payload.signature").is_none());
    assert!(forge_tokens("opaque").is_none());
}

#[test]
fn rate_limiting() {
    assert_eq!(eval_rate_limiting(200, &[200, 200, 429]), Pass);
    assert_eq!(eval_rate_limiting(200, &[200, 200, 200]), Fail);
    assert_eq!(eval_rate_limiting(200, &[500, 500]), Error);
    assert_eq!(eval_rate_limiting(200, &[200, 500]), Error);
    assert_eq!(eval_rate_limiting(403, &[403, 403]), Error);
    assert_eq!(eval_rate_limiting(200, &[]), Error);
}

#[test]
fn error_leakage() {
    let none = HeaderMap::new();
    let key = "bad_key_12345";
    assert_eq!(find_leak(r#"{"error":"invalid key"}"#, &none, key), None);
    assert!(find_leak("Traceback (most recent call last):\n File", &none, key).is_some());
    assert!(find_leak("unknown key bad_key_12345", &none, key).is_some());
    let mut headers = HeaderMap::new();
    headers.insert("X-Debug-Trace", HeaderValue::from_static("auth.py"));
    assert!(find_leak("", &headers, key).is_some());

    assert_eq!(eval_error_leakage(401, false), Pass);
    assert_eq!(eval_error_leakage(500, true), Fail);
    for status in [200, 404, 500] {
        assert_eq!(eval_error_leakage(status, false), Error, "{status}");
    }
}

#[test]
fn csrf() {
    assert_eq!(eval_csrf(200, 403, ""), Pass);
    assert_eq!(eval_csrf(403, 403, "CSRF token missing"), Pass);
    assert_eq!(eval_csrf(419, 419, ""), Pass);
    assert_eq!(eval_csrf(200, 200, ""), Fail);
    assert_eq!(eval_csrf(403, 302, ""), Fail);
    // Refused from the own site too, for example because the test data is wrong.
    assert_eq!(eval_csrf(400, 400, "email is invalid"), Error);
    assert_eq!(eval_csrf(404, 404, ""), Error);
}

#[test]
fn a_redirect_to_the_login_page_is_a_refusal() {
    assert_eq!(classify_access(302, 302), Reply::Rejected);
    assert_eq!(classify_access(200, 302), Reply::Accepted);
    assert_eq!(classify_access(500, 302), Reply::Unclear);
}

#[test]
fn entropy() {
    assert_eq!(evaluate_token_entropy("aB9$zK2#vP8@mQ5!xL7*wR4&yT1%cN6^").0, Pass);
    for weak in ["abc12", "abcdefghijklmnop", "aaaaaaaaaaaaaaaaaaaa", "user-1001"] {
        assert_eq!(evaluate_token_entropy(weak).0, Fail, "{weak}");
    }
    assert_eq!(evaluate_token_entropy("").0, Error);
}
