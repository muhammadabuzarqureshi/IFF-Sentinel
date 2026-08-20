use probe_engine::entropy::{evaluate_token_entropy, MIN_ENTROPY_BITS};
use probe_engine::probes::api_key::{eval_error_leakage, eval_rate_limiting, eval_scope_escalation};
use probe_engine::probes::oauth::{
    eval_id_token_validation, eval_pkce_stripping, eval_redirect_uri, eval_referrer_leak,
    eval_refresh_reuse, eval_state_replay,
};
use probe_engine::probes::session::{eval_csrf, eval_logout_invalidation, eval_session_fixation};
use probe_engine::report::ResultStatus;
use reqwest::header::{HeaderMap, HeaderValue};

#[test]
fn test_eval_state_replay_decision_logic() {
    // Positive baseline control: if initial callback failed (non-2xx/3xx), MUST produce ERROR
    assert_eq!(eval_state_replay(401, 400), ResultStatus::Error);
    assert_eq!(eval_state_replay(500, 400), ResultStatus::Error);

    // Normal pass: 1st callback ok (200), 2nd callback rejected (400)
    assert_eq!(eval_state_replay(200, 400), ResultStatus::Pass);
    assert_eq!(eval_state_replay(200, 403), ResultStatus::Pass);
    assert_eq!(eval_state_replay(200, 401), ResultStatus::Pass);

    // Negative mutation test: 2nd callback accepted (200 or 302) MUST produce FAIL
    assert_eq!(eval_state_replay(200, 200), ResultStatus::Fail);
    assert_eq!(eval_state_replay(200, 302), ResultStatus::Fail);
}

#[test]
fn test_eval_pkce_stripping_decision_logic() {
    // Pass: both omitted and mismatched verifiers are rejected (400)
    assert_eq!(eval_pkce_stripping(400, 400), ResultStatus::Pass);
    assert_eq!(eval_pkce_stripping(401, 400), ResultStatus::Pass);

    // Negative mutation tests: if either subcheck succeeds (200), MUST fail
    assert_eq!(eval_pkce_stripping(200, 400), ResultStatus::Fail);
    assert_eq!(eval_pkce_stripping(400, 200), ResultStatus::Fail);
    assert_eq!(eval_pkce_stripping(200, 200), ResultStatus::Fail);
}

#[test]
fn test_eval_redirect_uri_decision_logic() {
    let unreg = "https://attacker.example/cb";

    // Pass: rejected with 400 or redirected elsewhere
    assert_eq!(eval_redirect_uri(400, None, unreg), ResultStatus::Pass);
    assert_eq!(eval_redirect_uri(302, Some("https://trusted.example/error"), unreg), ResultStatus::Pass);

    // Negative mutation tests: redirected to attacker URI or accepted
    assert_eq!(eval_redirect_uri(302, Some("https://attacker.example/cb?code=123"), unreg), ResultStatus::Fail);
    assert_eq!(eval_redirect_uri(200, None, unreg), ResultStatus::Fail);
}

#[test]
fn test_eval_referrer_leak_decision_logic() {
    // Pass: no token in URL
    assert_eq!(eval_referrer_leak(false, None), ResultStatus::Pass);

    // Pass: token in URL but strict Referrer-Policy header present
    assert_eq!(eval_referrer_leak(true, Some("no-referrer")), ResultStatus::Pass);
    assert_eq!(eval_referrer_leak(true, Some("same-origin")), ResultStatus::Pass);
    assert_eq!(eval_referrer_leak(true, Some("strict-origin-when-cross-origin")), ResultStatus::Pass);

    // Negative mutation tests: token in URL with missing or unsafe policy
    assert_eq!(eval_referrer_leak(true, None), ResultStatus::Fail);
    assert_eq!(eval_referrer_leak(true, Some("unsafe-url")), ResultStatus::Fail);
}

#[test]
fn test_eval_refresh_reuse_decision_logic() {
    // Positive baseline control: if initial rotation exchange failed (non-2xx), MUST produce ERROR
    assert_eq!(eval_refresh_reuse(400, 400), ResultStatus::Error);
    assert_eq!(eval_refresh_reuse(401, 400), ResultStatus::Error);
    assert_eq!(eval_refresh_reuse(500, 400), ResultStatus::Error);

    // Pass: rotation succeeded (200), replay rejected (400)
    assert_eq!(eval_refresh_reuse(200, 400), ResultStatus::Pass);
    assert_eq!(eval_refresh_reuse(200, 401), ResultStatus::Pass);

    // Negative mutation test: replay accepted (200) MUST fail
    assert_eq!(eval_refresh_reuse(200, 200), ResultStatus::Fail);
}

#[test]
fn test_eval_id_token_validation_positive_control_and_tampering() {
    // Positive baseline control check: if baseline untampered token is rejected (e.g. 401/404), MUST return ERROR
    assert_eq!(eval_id_token_validation(401, 401, 401), ResultStatus::Error);
    assert_eq!(eval_id_token_validation(404, 401, 401), ResultStatus::Error);
    assert_eq!(eval_id_token_validation(500, 401, 401), ResultStatus::Error);

    // Normal pass: baseline accepted (200), both tampered tokens rejected (401)
    assert_eq!(eval_id_token_validation(200, 401, 401), ResultStatus::Pass);
    assert_eq!(eval_id_token_validation(200, 400, 400), ResultStatus::Pass);

    // Negative mutation tests: baseline accepted, but tampered token accepted -> MUST fail
    assert_eq!(eval_id_token_validation(200, 200, 401), ResultStatus::Fail);
    assert_eq!(eval_id_token_validation(200, 401, 200), ResultStatus::Fail);
    assert_eq!(eval_id_token_validation(200, 200, 200), ResultStatus::Fail);
}

#[test]
fn test_eval_scope_escalation_decision_logic() {
    // Pass: write rejected (403 or 401)
    assert_eq!(eval_scope_escalation(403), ResultStatus::Pass);
    assert_eq!(eval_scope_escalation(401), ResultStatus::Pass);

    // Negative mutation test: write allowed (200/201) MUST fail
    assert_eq!(eval_scope_escalation(200), ResultStatus::Fail);
    assert_eq!(eval_scope_escalation(204), ResultStatus::Fail);
}

#[test]
fn test_eval_rate_limiting_decision_logic() {
    // Pass: contains at least one 429
    let mixed_statuses = vec![200, 200, 200, 429, 429, 429];
    assert_eq!(eval_rate_limiting(&mixed_statuses), ResultStatus::Pass);

    // Negative mutation test: all 200s with zero 429s MUST fail
    let all_ok = vec![200; 50];
    assert_eq!(eval_rate_limiting(&all_ok), ResultStatus::Fail);

    // Error case: server instability (all 500s) without rate limiting signal
    let all_500s = vec![500; 10];
    assert_eq!(eval_rate_limiting(&all_500s), ResultStatus::Error);
}

#[test]
fn test_eval_error_leakage_decision_logic() {
    let headers = HeaderMap::new();

    // Pass: clean generic error
    let clean_body = "{\"error\": \"Invalid API key\"}";
    assert_eq!(eval_error_leakage(401, clean_body, &headers, "bad_key_12345"), ResultStatus::Pass);

    // Negative mutation test 1: traceback in body MUST fail
    let traceback_body = "Traceback (most recent call last):\n  File 'auth.py', line 42";
    assert_eq!(eval_error_leakage(500, traceback_body, &headers, "bad_key_12345"), ResultStatus::Fail);

    // Negative mutation test 2: echoed raw key in body MUST fail
    let key_echo_body = "Invalid key supplied: bad_key_12345 at server";
    assert_eq!(eval_error_leakage(400, key_echo_body, &headers, "bad_key_12345"), ResultStatus::Fail);

    // Negative mutation test 3: debug header leakage MUST fail
    let mut debug_headers = HeaderMap::new();
    debug_headers.insert("X-Debug-Trace", HeaderValue::from_static("auth_internal_exception"));
    assert_eq!(eval_error_leakage(500, clean_body, &debug_headers, "bad_key_12345"), ResultStatus::Fail);
}

#[test]
fn test_eval_session_fixation_decision_logic() {
    // Positive baseline control: if login failed (e.g. 500/401), MUST return ERROR
    assert_eq!(eval_session_fixation(500, "pre", "post"), ResultStatus::Error);
    assert_eq!(eval_session_fixation(401, "pre", "post"), ResultStatus::Error);

    // Pass: session identifier changes after login
    assert_eq!(eval_session_fixation(200, "pre_auth_123", "post_auth_456"), ResultStatus::Pass);

    // Negative mutation test: session identifier unchanged MUST fail
    assert_eq!(eval_session_fixation(200, "fixed_session_123", "fixed_session_123"), ResultStatus::Fail);
    assert_eq!(eval_session_fixation(200, "pre_auth_123", ""), ResultStatus::Fail);
}

#[test]
fn test_eval_csrf_decision_logic() {
    // Positive baseline control: if auth failed (e.g. 500/401), MUST return ERROR
    assert_eq!(eval_csrf(500, 403), ResultStatus::Error);
    assert_eq!(eval_csrf(401, 403), ResultStatus::Error);

    // Pass: cross-origin state change rejected (403, 400, 401)
    assert_eq!(eval_csrf(200, 403), ResultStatus::Pass);
    assert_eq!(eval_csrf(200, 400), ResultStatus::Pass);
    assert_eq!(eval_csrf(200, 401), ResultStatus::Pass);

    // Negative mutation test: cross-origin state change succeeded (200, 302) MUST fail
    assert_eq!(eval_csrf(200, 200), ResultStatus::Fail);
    assert_eq!(eval_csrf(200, 302), ResultStatus::Fail);
}

#[test]
fn test_eval_logout_invalidation_decision_logic() {
    // Positive baseline control: if pre-logout access was not 2xx, MUST return ERROR
    assert_eq!(eval_logout_invalidation(401, 401), ResultStatus::Error);
    assert_eq!(eval_logout_invalidation(403, 401), ResultStatus::Error);
    assert_eq!(eval_logout_invalidation(500, 401), ResultStatus::Error);

    // Pass: pre-logout was 200, and replaying session cookie post-logout is rejected (401, 403)
    assert_eq!(eval_logout_invalidation(200, 401), ResultStatus::Pass);
    assert_eq!(eval_logout_invalidation(200, 403), ResultStatus::Pass);

    // Negative mutation test: replaying session cookie succeeds post-logout (200) MUST fail
    assert_eq!(eval_logout_invalidation(200, 200), ResultStatus::Fail);
}

#[test]
fn test_entropy_evaluation_thresholds_and_patterns() {
    // High-entropy random 32-char alphanumeric key -> Pass
    let strong_key = "aB9$zK2#vP8@mQ5!xL7*wR4&yT1%cN6^";
    let (status, bits, _) = evaluate_token_entropy(strong_key);
    assert_eq!(status, ResultStatus::Pass);
    assert!(bits >= MIN_ENTROPY_BITS);

    // Weak key 1: short string
    let short_key = "abc12";
    let (status, _, _) = evaluate_token_entropy(short_key);
    assert_eq!(status, ResultStatus::Fail);

    // Weak key 2: sequential ascending pattern
    let seq_key = "abcdefghijklmnop";
    let (status, _, _) = evaluate_token_entropy(seq_key);
    assert_eq!(status, ResultStatus::Fail);

    // Weak key 3: all repeated characters
    let rep_key = "aaaaaaaaaaaaaaaaaaaa";
    let (status, _, _) = evaluate_token_entropy(rep_key);
    assert_eq!(status, ResultStatus::Fail);
}

#[test]
fn test_utf8_safe_evidence_truncation() {
    use probe_engine::report::{ProbeResult, ResultStatus, Severity};

    // Construct a 3000-byte string filled with 4-byte UTF-8 characters (e.g. 🦀 or 🔒)
    let multi_byte_evidence = "🔒".repeat(1000); // 4000 bytes
    let result = ProbeResult::new(
        "test_probe",
        "oauth",
        "Test probe description",
        None,
        "Expected behavior",
        "Actual behavior",
        ResultStatus::Pass,
        Severity::High,
        multi_byte_evidence,
    );

    assert!(result.evidence.ends_with("... [truncated]"));
    assert!(result.evidence.len() <= 2000);
}
