use crate::config::TargetConfig;
use crate::oauth_driver::OAuthFlowDriver;
use crate::probes::Probe;
use crate::report::{ProbeResult, RequestSent, ResultStatus, Severity};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::blocking::Client;
use std::collections::HashMap;

// --- Pure Evaluator Functions (for direct mutation and unit testing) ---

pub fn eval_state_replay(first_status: u16, second_status: u16) -> ResultStatus {
    // Positive baseline control: if legitimate 1st callback failed, we cannot evaluate replay
    if !(200..=399).contains(&first_status) {
        return ResultStatus::Error;
    }
    if (200..=399).contains(&second_status) {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_pkce_stripping(subcheck_a_status: u16, subcheck_b_status: u16) -> ResultStatus {
    if subcheck_a_status == 200 || subcheck_b_status == 200 {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_redirect_uri(status: u16, location_header: Option<&str>, target_unregistered_uri: &str) -> ResultStatus {
    if (300..=399).contains(&status) {
        if let Some(loc) = location_header {
            if loc.starts_with(target_unregistered_uri) {
                return ResultStatus::Fail;
            }
        }
    }
    if status == 200 {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_referrer_leak(token_in_url: bool, referrer_policy: Option<&str>) -> ResultStatus {
    if !token_in_url {
        return ResultStatus::Pass;
    }
    match referrer_policy {
        Some(policy) => {
            let p = policy.to_lowercase();
            if p.contains("no-referrer") || p.contains("same-origin") || p.contains("strict-origin") {
                ResultStatus::Pass
            } else {
                ResultStatus::Fail
            }
        }
        None => ResultStatus::Fail,
    }
}

pub fn eval_refresh_reuse(rotation_status: u16, replay_status: u16) -> ResultStatus {
    // Positive baseline control: if initial rotation exchange failed, we cannot evaluate replay
    if !(200..=299).contains(&rotation_status) {
        return ResultStatus::Error;
    }
    if (200..=299).contains(&replay_status) {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_id_token_validation(baseline_status: u16, tamper_a_status: u16, tamper_b_status: u16) -> ResultStatus {
    // Positive baseline control: if untampered token is rejected, cannot evaluate tampering
    if !(200..=299).contains(&baseline_status) {
        return ResultStatus::Error;
    }
    if (200..=299).contains(&tamper_a_status) || (200..=299).contains(&tamper_b_status) {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

// --- Probe 1: oauth_state_replay ---

pub struct OAuthStateReplayProbe;

impl Probe for OAuthStateReplayProbe {
    fn id(&self) -> &'static str { "oauth_state_replay" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if server rejects reused OAuth state / callback parameters" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server should reject replayed callback requests with expired/used state" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] configuration section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        let (_code_verifier, code_challenge) = OAuthFlowDriver::generate_pkce();
        let (code, state) = match OAuthFlowDriver::obtain_auth_code_and_state(client, oauth_config, &code_challenge) {
            Ok(pair) => pair,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to obtain baseline authorization code from authorize_url",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let callback_req_url = format!("{}?code={}&state={}", oauth_config.callback_url, code, state);
        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: callback_req_url.clone(),
            headers: HashMap::new(),
            body: None,
        };

        // First callback submission (consuming the state/code)
        let first_res = match client.get(&callback_req_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "First callback request failed to connect",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let first_status = first_res.status().as_u16();

        // Second callback submission (adversarial replay)
        let second_res = match client.get(&callback_req_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Replayed callback request failed to connect",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let second_status = second_res.status().as_u16();
        let second_body = second_res.text().unwrap_or_default();

        let result = eval_state_replay(first_status, second_status);
        let actual = match result {
            ResultStatus::Pass => format!("Server accepted initial callback (HTTP {}) and rejected replayed callback (HTTP {})", first_status, second_status),
            ResultStatus::Fail => format!("Server accepted replayed callback (HTTP {})", second_status),
            ResultStatus::Error => format!("Initial baseline callback failed (HTTP {}), cannot evaluate replay", first_status),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("First callback status: HTTP {}\nSecond callback status: HTTP {}\nSecond response body:\n{}", first_status, second_status, second_body),
        )
    }
}

// --- Probe 2: oauth_pkce_stripping ---

pub struct OAuthPkceStrippingProbe;

impl Probe for OAuthPkceStrippingProbe {
    fn id(&self) -> &'static str { "oauth_pkce_stripping" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if token endpoint enforces PKCE code_verifier" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Token endpoint must reject token exchange when code_verifier is omitted or mismatched" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        // Sub-check A: Omit code_verifier
        let (_verifier_1, challenge_1) = OAuthFlowDriver::generate_pkce();
        let (code_1, _) = match OAuthFlowDriver::obtain_auth_code_and_state(client, oauth_config, &challenge_1) {
            Ok(res) => res,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to obtain baseline code for Sub-check A",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let mut form_a = HashMap::new();
        form_a.insert("grant_type", "authorization_code");
        form_a.insert("code", &code_1);
        form_a.insert("redirect_uri", &oauth_config.redirect_uri);
        form_a.insert("client_id", &oauth_config.client_id);
        // Note: code_verifier intentionally omitted

        let mut req_a = client.post(&oauth_config.token_url).form(&form_a);
        if let Some(secret) = &oauth_config.client_secret {
            req_a = req_a.basic_auth(&oauth_config.client_id, Some(secret));
        }

        let res_a = match req_a.send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Token endpoint unreachable for Sub-check A",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let status_a = res_a.status().as_u16();
        let body_a = res_a.text().unwrap_or_default();

        // Sub-check B: Mismatched code_verifier
        let (_verifier_2, challenge_2) = OAuthFlowDriver::generate_pkce();
        let (code_2, _) = match OAuthFlowDriver::obtain_auth_code_and_state(client, oauth_config, &challenge_2) {
            Ok(res) => res,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to obtain baseline code for Sub-check B",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let mut form_b = HashMap::new();
        form_b.insert("grant_type", "authorization_code");
        form_b.insert("code", &code_2);
        form_b.insert("redirect_uri", &oauth_config.redirect_uri);
        form_b.insert("client_id", &oauth_config.client_id);
        let mismatched_verifier = "corrupted_verifier_unmatched_12345";
        form_b.insert("code_verifier", mismatched_verifier);

        let mut req_b = client.post(&oauth_config.token_url).form(&form_b);
        if let Some(secret) = &oauth_config.client_secret {
            req_b = req_b.basic_auth(&oauth_config.client_id, Some(secret));
        }

        let res_b = match req_b.send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Token endpoint unreachable for Sub-check B",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let status_b = res_b.status().as_u16();
        let body_b = res_b.text().unwrap_or_default();

        let request_sent = RequestSent {
            method: "POST".to_string(),
            url: oauth_config.token_url.clone(),
            headers: HashMap::new(),
            body: Some(format!("grant_type=authorization_code&client_id={}&code_verifier=[OMITTED/MISMATCHED]", oauth_config.client_id)),
        };

        let result = eval_pkce_stripping(status_a, status_b);
        let actual = match result {
            ResultStatus::Pass => format!("Token endpoint rejected omitted verifier (HTTP {}) and mismatched verifier (HTTP {})", status_a, status_b),
            ResultStatus::Fail => format!("Token endpoint permitted PKCE bypass: Sub-check A (HTTP {}), Sub-check B (HTTP {})", status_a, status_b),
            ResultStatus::Error => "Could not verify PKCE stripping".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Sub-check A (omitted verifier) status: HTTP {}\nResponse A: {}\nSub-check B (mismatched verifier) status: HTTP {}\nResponse B: {}", status_a, body_a, status_b, body_b),
        )
    }
}

// --- Probe 3: oauth_redirect_uri_manipulation ---

pub struct OAuthRedirectUriManipulationProbe;

impl Probe for OAuthRedirectUriManipulationProbe {
    fn id(&self) -> &'static str { "oauth_redirect_uri_manipulation" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if authorization endpoint rejects unregistered redirect URIs" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Authorization server must reject authorization requests containing unregistered redirect URIs" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        let state = uuid::Uuid::new_v4().to_string();
        let unreg_url = format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&state={}",
            oauth_config.authorize_url,
            oauth_config.client_id,
            oauth_config.unregistered_redirect_uri,
            state
        );

        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: unreg_url.clone(),
            headers: HashMap::new(),
            body: None,
        };

        // Send with manual redirect inspection (client built with Policy::none)
        let res = match client.get(&unreg_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Authorize endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let status = res.status().as_u16();
        let loc = res.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        let body = res.text().unwrap_or_default();

        let result = eval_redirect_uri(status, loc.as_deref(), &oauth_config.unregistered_redirect_uri);
        let loc_str = loc.as_deref().unwrap_or("none");
        let actual = match result {
            ResultStatus::Pass => format!("Server refused redirect to unregistered URI with HTTP {}", status),
            ResultStatus::Fail => format!("Server accepted unregistered redirect URI with HTTP {} (Location: {})", status, loc_str),
            ResultStatus::Error => "Could not verify redirect URI validation".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Status: HTTP {}\nLocation header: {}\nBody:\n{}", status, loc_str, body),
        )
    }
}

// --- Probe 4: oauth_token_leakage_referrer ---

pub struct OAuthTokenLeakageReferrerProbe;

impl Probe for OAuthTokenLeakageReferrerProbe {
    fn id(&self) -> &'static str { "oauth_token_leakage_referrer" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if sensitive OAuth tokens in URL leak via Referer header on navigation" }
    fn severity(&self) -> Severity { Severity::Medium }
    fn expected_behavior(&self) -> &'static str { "Tokens must not be placed in URLs, or strict Referrer-Policy must prevent leakage to external resources" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        // Step 1: Perform authorize request to inspect actual redirect URL
        let (_code_verifier, code_challenge) = OAuthFlowDriver::generate_pkce();
        let state = uuid::Uuid::new_v4().to_string();
        let auth_url = format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
            oauth_config.authorize_url,
            oauth_config.client_id,
            oauth_config.redirect_uri,
            state,
            code_challenge
        );

        let auth_res = match client.get(&auth_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Authorize URL unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let redirect_loc = auth_res.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        let token_in_url = redirect_loc.contains("code=") || redirect_loc.contains("token=") || redirect_loc.contains("access_token=");
        let actual_token_url = if token_in_url { redirect_loc.to_string() } else { oauth_config.callback_url.clone() };

        // Step 2: Fetch landing URL and inspect Referrer-Policy header
        let landing_res = match client.get(&actual_token_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Callback landing URL unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let referrer_policy = landing_res
            .headers()
            .get(reqwest::header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok());

        // Step 3: Determine if Referer will leak and actually execute navigation request to third_party_resource_url
        let will_leak = token_in_url && match referrer_policy {
            Some(policy) => {
                let p = policy.to_lowercase();
                !p.contains("no-referrer") && !p.contains("same-origin") && !p.contains("strict-origin")
            }
            None => true,
        };

        let mut nav_req = client.get(&oauth_config.third_party_resource_url);
        if will_leak {
            nav_req = nav_req.header(reqwest::header::REFERER, &actual_token_url);
        }

        let nav_res = match nav_req.send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Third-party resource URL unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let nav_status = nav_res.status().as_u16();

        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: oauth_config.third_party_resource_url.clone(),
            headers: if will_leak {
                HashMap::from([("Referer".to_string(), actual_token_url.clone())])
            } else {
                HashMap::new()
            },
            body: None,
        };

        let policy_str = referrer_policy.unwrap_or("none");
        let result = eval_referrer_leak(token_in_url, referrer_policy);
        let actual = match result {
            ResultStatus::Pass => format!("Landing page protects against Referer leakage (Token in URL: {}, Policy: {})", token_in_url, policy_str),
            ResultStatus::Fail => format!("Token material leaks to third-party resource via Referer header (Target received HTTP {}, Referer: {})", nav_status, actual_token_url),
            ResultStatus::Error => "Could not verify token referrer leakage".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Token in URL: {}\nLanding Referrer-Policy header: {}\nThird-party resource status: HTTP {}", token_in_url, policy_str, nav_status),
        )
    }
}

// --- Probe 5: oauth_refresh_token_reuse ---

pub struct OAuthRefreshTokenReuseProbe;

impl Probe for OAuthRefreshTokenReuseProbe {
    fn id(&self) -> &'static str { "oauth_refresh_token_reuse" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if rotated refresh token is invalidated upon reuse" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server must reject reuse of stale rotated refresh tokens" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        let baseline = match OAuthFlowDriver::mint_baseline_artifacts(client, oauth_config) {
            Ok(b) => b,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to obtain initial refresh token via baseline flow",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let refresh_token_1 = match baseline.refresh_token {
            Some(rt) => rt,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Target token endpoint did not issue a refresh_token in baseline exchange",
                    ResultStatus::Error, self.severity(), "No refresh_token returned in initial exchange",
                );
            }
        };

        // Step 1: Exchange refresh_token_1 to trigger rotation
        let mut form_1 = HashMap::new();
        form_1.insert("grant_type", "refresh_token");
        form_1.insert("refresh_token", &refresh_token_1);
        form_1.insert("client_id", &oauth_config.client_id);

        let mut req_1 = client.post(&oauth_config.token_url).form(&form_1);
        if let Some(secret) = &oauth_config.client_secret {
            req_1 = req_1.basic_auth(&oauth_config.client_id, Some(secret));
        }

        let res_1 = match req_1.send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to execute first refresh token exchange",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let status_1 = res_1.status().as_u16();

        // Step 2: Replay the original (now rotated/stale) refresh_token_1
        let mut form_2 = HashMap::new();
        form_2.insert("grant_type", "refresh_token");
        form_2.insert("refresh_token", &refresh_token_1);
        form_2.insert("client_id", &oauth_config.client_id);

        let mut req_2 = client.post(&oauth_config.token_url).form(&form_2);
        if let Some(secret) = &oauth_config.client_secret {
            req_2 = req_2.basic_auth(&oauth_config.client_id, Some(secret));
        }

        let request_sent = RequestSent {
            method: "POST".to_string(),
            url: oauth_config.token_url.clone(),
            headers: HashMap::new(),
            body: Some(format!("grant_type=refresh_token&client_id={}&refresh_token={}", oauth_config.client_id, refresh_token_1)),
        };

        let res_2 = match req_2.send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Failed to execute replayed refresh token exchange",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let status_2 = res_2.status().as_u16();
        let body_2 = res_2.text().unwrap_or_default();

        let result = eval_refresh_reuse(status_1, status_2);
        let actual = match result {
            ResultStatus::Pass => format!("Server accepted rotation (HTTP {}) and rejected stale refresh token reuse (HTTP {})", status_1, status_2),
            ResultStatus::Fail => format!("Server accepted stale refresh token reuse (HTTP {})", status_2),
            ResultStatus::Error => format!("Initial refresh token rotation exchange failed (HTTP {}), cannot evaluate reuse", status_1),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("First rotation status: HTTP {}\nReplay exchange status: HTTP {}\nReplay response body:\n{}", status_1, status_2, body_2),
        )
    }
}

// --- Probe 6: oauth_id_token_validation ---

pub struct OAuthIdTokenValidationProbe;

impl Probe for OAuthIdTokenValidationProbe {
    fn id(&self) -> &'static str { "oauth_id_token_validation" }
    fn category(&self) -> &'static str { "oauth" }
    fn description(&self) -> &'static str { "Check if server validates ID token signature and claims" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Target validation endpoint must accept genuine ID token and reject tampered tokens" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let oauth_config = match &config.oauth {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [oauth] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [oauth] section",
                );
            }
        };

        let validation_endpoint = match &oauth_config.id_token_validation_endpoint {
            Some(ep) => ep,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing required id_token_validation_endpoint in [oauth] configuration",
                    ResultStatus::Error, self.severity(), "target.toml missing [oauth] id_token_validation_endpoint",
                );
            }
        };

        let baseline = match OAuthFlowDriver::mint_baseline_artifacts(client, oauth_config) {
            Ok(b) => b,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Failed to obtain baseline ID token via flow driver",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let id_token = match baseline.id_token {
            Some(t) => t,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Target token endpoint did not issue an id_token",
                    ResultStatus::Error, self.severity(), "No id_token in token exchange response",
                );
            }
        };

        // Positive Baseline Control: Submit untampered ID token to validation endpoint
        let baseline_res = match client
            .get(validation_endpoint)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", id_token))
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "ID token validation endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let baseline_status = baseline_res.status().as_u16();
        if !(200..=299).contains(&baseline_status) {
            return ProbeResult::new(
                self.id(), self.category(), self.description(), None,
                self.expected_behavior(),
                format!("Validation endpoint rejected untampered ID token (HTTP {}). Endpoint is not an ID token verification target.", baseline_status),
                ResultStatus::Error, self.severity(),
                format!("Baseline ID token submission returned HTTP {}. Expected 2xx.", baseline_status),
            );
        }

        // Tamper A: Modify claims (modify payload claim e.g. aud/sub)
        let parts: Vec<&str> = id_token.split('.').collect();
        let (tampered_token_a, tampered_token_b) = if parts.len() == 3 {
            let header = parts[0];
            let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap_or_else(|_| b"{}".to_vec());
            let mut payload_str = String::from_utf8_lossy(&payload_bytes).to_string();
            payload_str = payload_str.replace("\"", "\"tampered_");
            let tampered_payload = URL_SAFE_NO_PAD.encode(payload_str.as_bytes());
            let tamper_a = format!("{}.{}.{}", header, tampered_payload, parts[2]);

            // Tamper B: Corrupt signature bytes
            let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap_or_else(|_| b"sig".to_vec());
            if !sig_bytes.is_empty() {
                sig_bytes[0] ^= 0xFF;
            }
            let tamper_b = format!("{}.{}.{}", header, parts[1], URL_SAFE_NO_PAD.encode(&sig_bytes));
            (tamper_a, tamper_b)
        } else {
            (format!("{}_tampered_claims", id_token), format!("{}_corrupted_sig", id_token))
        };

        let res_a = client.get(validation_endpoint).header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tampered_token_a)).send();
        let status_a = res_a.map(|r| r.status().as_u16()).unwrap_or(500);

        let res_b = client.get(validation_endpoint).header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tampered_token_b)).send();
        let status_b = res_b.map(|r| r.status().as_u16()).unwrap_or(500);

        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: validation_endpoint.clone(),
            headers: HashMap::from([("Authorization".to_string(), "Bearer <tampered_token>".to_string())]),
            body: None,
        };

        let result = eval_id_token_validation(baseline_status, status_a, status_b);
        let actual = match result {
            ResultStatus::Pass => format!("Server verified valid token (HTTP {}) and rejected tampered tokens (HTTP {}, HTTP {})", baseline_status, status_a, status_b),
            ResultStatus::Fail => format!("Server accepted tampered ID token (Tamper A: HTTP {}, Tamper B: HTTP {})", status_a, status_b),
            ResultStatus::Error => "Baseline ID token verification failed".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Baseline status: HTTP {}\nTamper A status: HTTP {}\nTamper B status: HTTP {}", baseline_status, status_a, status_b),
        )
    }
}
