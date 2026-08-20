use probe_engine::config::{ApiKeyConfig, ErrorTriggeringRequest, OAuthConfig, SessionConfig, TargetConfig, TestCredentials};
use probe_engine::http::build_http_client;
use probe_engine::probes::api_key::{ApiKeyEntropyCheckProbe, ApiKeyErrorLeakageProbe, ApiKeyRateLimitingProbe, ApiKeyScopeEscalationProbe};
use probe_engine::probes::oauth::{
    OAuthIdTokenValidationProbe, OAuthPkceStrippingProbe, OAuthRedirectUriManipulationProbe,
    OAuthRefreshTokenReuseProbe, OAuthStateReplayProbe, OAuthTokenLeakageReferrerProbe,
};
use probe_engine::probes::session::{SessionCsrfMissingProbe, SessionFixationProbe, SessionLogoutInvalidationProbe, SessionTokenEntropyProbe};
use probe_engine::probes::{run_probe_safely, Probe};
use probe_engine::report::{ProbeResults, ResultStatus};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn test_full_mock_pipeline_and_contract_compliance() {
    let mock_server = MockServer::start().await;
    let base_url = mock_server.uri();

    // 1. Mock OAuth Endpoints
    // Authorize endpoint: returns 302 with Location
    Mock::given(method("GET"))
        .and(path("/oauth/authorize"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{}/oauth/callback?code=mock_auth_code_123&state=mock_state_123", base_url).as_str()),
        )
        .mount(&mock_server)
        .await;

    // Callback endpoint: 1st returns 200, 2nd returns 400 (yields PASS for oauth_state_replay)
    Mock::given(method("GET"))
        .and(path("/oauth/callback"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Referrer-Policy", "no-referrer")
                .set_body_string("{\"status\": \"callback_ok\"}"),
        )
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/oauth/callback"))
        .respond_with(ResponseTemplate::new(400).set_body_string("{\"error\": \"state_already_used\"}"))
        .mount(&mock_server)
        .await;

    // Token endpoint: deliberately returns 200 for PKCE stripping subcheck (yields FAIL for oauth_pkce_stripping)
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "mock_access_token_123",
                "refresh_token": "mock_refresh_token_123",
                "id_token": "header.payload.signature"
            })),
        )
        .mount(&mock_server)
        .await;

    // Third party resource endpoint
    Mock::given(method("GET"))
        .and(path("/external"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock_server)
        .await;

    // 2. Mock API Key Endpoints
    // Write endpoint: returns 403 (yields PASS for api_key_scope_escalation)
    Mock::given(method("POST"))
        .and(path("/api/write-route"))
        .respond_with(ResponseTemplate::new(403).set_body_string("{\"error\": \"Forbidden: Read-only key\"}"))
        .mount(&mock_server)
        .await;

    // Error endpoint: deliberately returns stack trace (yields FAIL for api_key_error_leakage)
    Mock::given(method("GET"))
        .and(path("/api/error-trigger"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Traceback (most recent call last):\n  File 'auth.py', line 12"))
        .mount(&mock_server)
        .await;

    // Rate limit endpoint: normal 200
    Mock::given(method("GET"))
        .and(path("/api/read-only-route"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"data\": \"read_ok\"}"))
        .mount(&mock_server)
        .await;

    // 3. Mock Session Endpoints
    // Login endpoint: returns 200 with new Set-Cookie (yields PASS for session_fixation)
    Mock::given(method("GET"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).insert_header("Set-Cookie", "session=pre_auth_cookie_123"))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(ResponseTemplate::new(200).insert_header("Set-Cookie", "session=post_auth_cookie_456"))
        .mount(&mock_server)
        .await;

    // Protected endpoint: accepts stale cookie post-logout (yields FAIL for session_logout_invalidation)
    Mock::given(method("GET"))
        .and(path("/api/protected"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"data\": \"secret\"}"))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"status\": \"logged_out\"}"))
        .mount(&mock_server)
        .await;

    // Build configuration targeting the mock server (with deliberate unreachable endpoint for ERROR generation)
    let config = TargetConfig {
        oauth: Some(OAuthConfig {
            authorize_url: format!("{}/oauth/authorize", base_url),
            callback_url: format!("{}/oauth/callback", base_url),
            token_url: format!("{}/oauth/token", base_url),
            client_id: "test_client_id".to_string(),
            client_secret: Some("test_client_secret".to_string()),
            redirect_uri: "https://example.com/callback".to_string(),
            unregistered_redirect_uri: "https://attacker.example/callback".to_string(),
            third_party_resource_url: format!("{}/external", base_url),
            // Unreachable port to generate deliberate ERROR in oauth_id_token_validation
            id_token_validation_endpoint: Some("http://127.0.0.1:1/invalid-endpoint".to_string()),
        }),
        api_key: Some(ApiKeyConfig {
            read_endpoint: format!("{}/api/read-only-route", base_url),
            write_endpoint: format!("{}/api/write-route", base_url),
            valid_readonly_key: "k_read_strong_random_key_entropy_1234567890!@#$".to_string(),
            header_name: Some("Authorization".to_string()),
            // Unreachable port to generate deliberate ERROR in api_key_rate_limiting
            rate_limit_test_endpoint: "http://127.0.0.1:1/invalid-rate-limit".to_string(),
            rate_limit_request_count: 5,
            error_triggering_request: ErrorTriggeringRequest {
                endpoint: format!("{}/api/error-trigger", base_url),
                malformed_key: "invalid_key_format_xyz".to_string(),
            },
        }),
        session: Some(SessionConfig {
            login_url: format!("{}/login", base_url),
            protected_endpoint: format!("{}/api/protected", base_url),
            // Unreachable port to generate deliberate ERROR in session_csrf_missing
            csrf_target_endpoint: "http://127.0.0.1:1/invalid-csrf".to_string(),
            logout_url: format!("{}/logout", base_url),
            test_credentials: TestCredentials {
                username: "testuser".to_string(),
                password: "password123".to_string(),
            },
        }),
    };

    let results = tokio::task::spawn_blocking(move || {
        let client = build_http_client(false).unwrap();
        let all_probes: Vec<Box<dyn Probe>> = vec![
            Box::new(OAuthStateReplayProbe),
            Box::new(OAuthPkceStrippingProbe),
            Box::new(OAuthRedirectUriManipulationProbe),
            Box::new(OAuthTokenLeakageReferrerProbe),
            Box::new(OAuthRefreshTokenReuseProbe),
            Box::new(OAuthIdTokenValidationProbe),
            Box::new(ApiKeyScopeEscalationProbe),
            Box::new(ApiKeyEntropyCheckProbe),
            Box::new(ApiKeyRateLimitingProbe),
            Box::new(ApiKeyErrorLeakageProbe),
            Box::new(SessionFixationProbe),
            Box::new(SessionCsrfMissingProbe),
            Box::new(SessionTokenEntropyProbe),
            Box::new(SessionLogoutInvalidationProbe),
        ];

        let mut probe_results = Vec::new();
        for probe in &all_probes {
            let res = run_probe_safely(&**probe, &client, &config);
            probe_results.push(res);
        }
        probe_results
    })
    .await
    .unwrap();

    assert_eq!(results.len(), 14);

    // Gate 1 Checklist Validation: Assert at least 1 PASS, 1 FAIL, and 1 ERROR per category
    let oauth_passes = results.iter().filter(|p| p.category == "oauth" && p.result == ResultStatus::Pass).count();
    let oauth_fails = results.iter().filter(|p| p.category == "oauth" && p.result == ResultStatus::Fail).count();
    let oauth_errors = results.iter().filter(|p| p.category == "oauth" && p.result == ResultStatus::Error).count();
    assert!(oauth_passes >= 1, "OAuth category must have at least 1 PASS (found {})", oauth_passes);
    assert!(oauth_fails >= 1, "OAuth category must have at least 1 FAIL (found {})", oauth_fails);
    assert!(oauth_errors >= 1, "OAuth category must have at least 1 ERROR (found {})", oauth_errors);

    let api_key_passes = results.iter().filter(|p| p.category == "api_key" && p.result == ResultStatus::Pass).count();
    let api_key_fails = results.iter().filter(|p| p.category == "api_key" && p.result == ResultStatus::Fail).count();
    let api_key_errors = results.iter().filter(|p| p.category == "api_key" && p.result == ResultStatus::Error).count();
    assert!(api_key_passes >= 1, "API Key category must have at least 1 PASS (found {})", api_key_passes);
    assert!(api_key_fails >= 1, "API Key category must have at least 1 FAIL (found {})", api_key_fails);
    assert!(api_key_errors >= 1, "API Key category must have at least 1 ERROR (found {})", api_key_errors);

    let session_passes = results.iter().filter(|p| p.category == "session" && p.result == ResultStatus::Pass).count();
    let session_fails = results.iter().filter(|p| p.category == "session" && p.result == ResultStatus::Fail).count();
    let session_errors = results.iter().filter(|p| p.category == "session" && p.result == ResultStatus::Error).count();
    assert!(session_passes >= 1, "Session category must have at least 1 PASS (found {})", session_passes);
    assert!(session_fails >= 1, "Session category must have at least 1 FAIL (found {})", session_fails);
    assert!(session_errors >= 1, "Session category must have at least 1 ERROR (found {})", session_errors);

    // Verify Contract 1 schema serialization
    let probe_results = ProbeResults::new(base_url.clone(), Some("commit_sha_12345".to_string()), results);
    let json_output = serde_json::to_string_pretty(&probe_results).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_output).unwrap();

    assert!(parsed.get("run_id").is_some());
    assert_eq!(parsed.get("target").unwrap(), &base_url);
    assert_eq!(parsed.get("git_ref").unwrap(), "commit_sha_12345");
    assert!(parsed.get("timestamp").is_some());
    assert_eq!(parsed.get("probes").unwrap().as_array().unwrap().len(), 14);
}
