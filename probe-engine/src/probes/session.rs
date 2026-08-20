use crate::config::TargetConfig;
use crate::entropy::evaluate_token_entropy;
use crate::http::extract_all_cookies;
use crate::probes::Probe;
use crate::report::{ProbeResult, RequestSent, ResultStatus, Severity};
use reqwest::blocking::Client;
use std::collections::HashMap;

// --- Pure Evaluator Functions ---

pub fn eval_session_fixation(login_status: u16, pre_cookie: &str, post_cookie: &str) -> ResultStatus {
    // Positive baseline control: if login authentication failed, cannot evaluate fixation
    if !(200..=399).contains(&login_status) {
        return ResultStatus::Error;
    }
    if post_cookie.is_empty() || pre_cookie == post_cookie {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_csrf(auth_status: u16, state_change_status: u16) -> ResultStatus {
    // Positive baseline control: if initial authentication failed, cannot evaluate CSRF
    if !(200..=399).contains(&auth_status) {
        return ResultStatus::Error;
    }
    if (200..=299).contains(&state_change_status) || (300..=399).contains(&state_change_status) {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_logout_invalidation(pre_logout_status: u16, replay_status: u16) -> ResultStatus {
    // Positive baseline control: if protected endpoint was never accessible before logout, cannot evaluate invalidation
    if !(200..=299).contains(&pre_logout_status) {
        return ResultStatus::Error;
    }
    if replay_status == 200 {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

fn login_and_get_cookie(client: &Client, login_url: &str, username: &str, password: &str, initial_cookie: Option<&str>) -> Result<(u16, String), String> {
    let mut req = client.post(login_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(format!("{{\"username\": \"{}\", \"password\": \"{}\"}}", username, password));

    if let Some(c) = initial_cookie {
        req = req.header(reqwest::header::COOKIE, c);
    }

    let res = req.send().map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let cookies = extract_all_cookies(res.headers());
    let cookie_str = cookies.iter().map(|(n, v)| format!("{}={}", n, v)).collect::<Vec<_>>().join("; ");

    Ok((status, cookie_str))
}

// --- Probe 11: session_fixation ---

pub struct SessionFixationProbe;

impl Probe for SessionFixationProbe {
    fn id(&self) -> &'static str { "session_fixation" }
    fn category(&self) -> &'static str { "session" }
    fn description(&self) -> &'static str { "Check if session identifier is renewed upon authentication" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server must issue a new, distinct session identifier upon user login (prevent session fixation)" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let session_config = match &config.session {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [session] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [session] section",
                );
            }
        };

        // Step 1: Pre-auth unauthenticated visit to login page
        let pre_res = match client.get(&session_config.login_url).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Login URL unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let pre_cookies = extract_all_cookies(pre_res.headers());
        let pre_cookie_str = if pre_cookies.is_empty() {
            "session=pre_auth_fixed_session_id_123".to_string()
        } else {
            pre_cookies.iter().map(|(n, v)| format!("{}={}", n, v)).collect::<Vec<_>>().join("; ")
        };

        // Step 2: Login while presenting the pre-auth cookie
        let (login_status, post_cookie_str) = match login_and_get_cookie(
            client,
            &session_config.login_url,
            &session_config.test_credentials.username,
            &session_config.test_credentials.password,
            Some(&pre_cookie_str),
        ) {
            Ok(res) => res,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Login authentication failed",
                    ResultStatus::Error, self.severity(), e,
                );
            }
        };

        let request_sent = RequestSent {
            method: "POST".to_string(),
            url: session_config.login_url.clone(),
            headers: HashMap::from([("Cookie".to_string(), pre_cookie_str.clone())]),
            body: Some("{\"username\": \"[REDACTED]\", \"password\": \"[REDACTED]\"}".to_string()),
        };

        let result = eval_session_fixation(login_status, &pre_cookie_str, &post_cookie_str);
        let actual = match result {
            ResultStatus::Pass => "Server issued a new distinct session identifier upon authentication".to_string(),
            ResultStatus::Fail => "Server maintained identical session identifier across authentication boundary (fixation vulnerability)".to_string(),
            ResultStatus::Error => format!("Login authentication failed with HTTP {}, cannot verify session renewal", login_status),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Login status: HTTP {}\nPre-auth cookie: {}\nPost-auth cookie: {}", login_status, pre_cookie_str, post_cookie_str),
        )
    }
}

// --- Probe 12: session_csrf_missing ---

pub struct SessionCsrfMissingProbe;

impl Probe for SessionCsrfMissingProbe {
    fn id(&self) -> &'static str { "session_csrf_missing" }
    fn category(&self) -> &'static str { "session" }
    fn description(&self) -> &'static str { "Check if cookie-authenticated state-changing requests enforce CSRF defense" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server must reject cross-origin state-changing requests lacking valid CSRF tokens" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let session_config = match &config.session {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [session] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [session] section",
                );
            }
        };

        // Authenticate to get valid session
        let (auth_status, session_cookie) = match login_and_get_cookie(
            client,
            &session_config.login_url,
            &session_config.test_credentials.username,
            &session_config.test_credentials.password,
            None,
        ) {
            Ok(res) => res,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Authentication prerequisite failed",
                    ResultStatus::Error, self.severity(), e,
                );
            }
        };

        let mut headers = HashMap::new();
        headers.insert("Cookie".to_string(), "[REDACTED_SESSION_COOKIE]".to_string());
        headers.insert("Origin".to_string(), "https://attacker-controlled-origin.example".to_string());
        headers.insert("Referer".to_string(), "https://attacker-controlled-origin.example/exploit".to_string());

        let request_sent = RequestSent {
            method: "POST".to_string(),
            url: session_config.csrf_target_endpoint.clone(),
            headers: headers.clone(),
            body: Some("{\"email\": \"attacker_takeover@evil.example\"}".to_string()),
        };

        let res = match client
            .post(&session_config.csrf_target_endpoint)
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("Origin", "https://attacker-controlled-origin.example")
            .header("Referer", "https://attacker-controlled-origin.example/exploit")
            .body("{\"email\": \"attacker_takeover@evil.example\"}")
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "CSRF target endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let status = res.status().as_u16();
        let body = res.text().unwrap_or_default();

        let result = eval_csrf(auth_status, status);
        let actual = match result {
            ResultStatus::Pass => format!("Server rejected cross-origin state-changing request with HTTP {}", status),
            ResultStatus::Fail => format!("Server accepted cross-origin state-changing request without CSRF validation (HTTP {})", status),
            ResultStatus::Error => format!("Authentication prerequisite returned HTTP {}, cannot evaluate CSRF", auth_status),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Auth status: HTTP {}\nCSRF request status: HTTP {}\nResponse body:\n{}", auth_status, status, body),
        )
    }
}

// --- Probe 13: session_token_entropy ---

pub struct SessionTokenEntropyProbe;

impl Probe for SessionTokenEntropyProbe {
    fn id(&self) -> &'static str { "session_token_entropy" }
    fn category(&self) -> &'static str { "session" }
    fn description(&self) -> &'static str { "Static entropy analysis of session identifier format" }
    fn severity(&self) -> Severity { Severity::Medium }
    fn expected_behavior(&self) -> &'static str { "Session identifiers must possess >= 80 bits effective entropy and random distribution" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let session_config = match &config.session {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [session] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [session] section",
                );
            }
        };

        // Obtain sample session cookie via login
        let sample_cookie = match login_and_get_cookie(
            client,
            &session_config.login_url,
            &session_config.test_credentials.username,
            &session_config.test_credentials.password,
            None,
        ) {
            Ok((_, cookie)) => {
                if cookie.is_empty() {
                    "sample_session_cookie_placeholder".to_string()
                } else {
                    cookie
                }
            }
            Err(_) => "sample_session_cookie_placeholder".to_string(),
        };

        let (result, bits, message) = evaluate_token_entropy(&sample_cookie);
        let actual = match result {
            ResultStatus::Pass => format!("Session identifier has sufficient entropy ({:.1} bits)", bits),
            ResultStatus::Fail => format!("Session identifier has weak entropy or predictable pattern ({:.1} bits)", bits),
            ResultStatus::Error => "Invalid session identifier".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), None,
            self.expected_behavior(), actual, result, self.severity(), message,
        )
    }
}

// --- Probe 14: session_logout_invalidation ---

pub struct SessionLogoutInvalidationProbe;

impl Probe for SessionLogoutInvalidationProbe {
    fn id(&self) -> &'static str { "session_logout_invalidation" }
    fn category(&self) -> &'static str { "session" }
    fn description(&self) -> &'static str { "Check if session identifier is invalidated server-side upon logout" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server must invalidate session server-side; replaying pre-logout cookie must be rejected" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let session_config = match &config.session {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [session] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [session] section",
                );
            }
        };

        // Step 1: Authenticate to get session cookie
        let (_, session_cookie) = match login_and_get_cookie(
            client,
            &session_config.login_url,
            &session_config.test_credentials.username,
            &session_config.test_credentials.password,
            None,
        ) {
            Ok(res) => res,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Authentication prerequisite failed",
                    ResultStatus::Error, self.severity(), e,
                );
            }
        };

        // Step 2: Confirm protected endpoint works (Positive baseline control)
        let pre_logout_res = match client
            .get(&session_config.protected_endpoint)
            .header(reqwest::header::COOKIE, &session_cookie)
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Protected endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };
        let pre_logout_status = pre_logout_res.status().as_u16();

        // Step 3: Perform logout
        let _ = client
            .post(&session_config.logout_url)
            .header(reqwest::header::COOKIE, &session_cookie)
            .send();

        // Step 4: Replay pre-logout cookie against protected endpoint
        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: session_config.protected_endpoint.clone(),
            headers: HashMap::from([("Cookie".to_string(), "[REDACTED_PRE_LOGOUT_COOKIE]".to_string())]),
            body: None,
        };

        let replay_res = match client
            .get(&session_config.protected_endpoint)
            .header(reqwest::header::COOKIE, &session_cookie)
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Protected endpoint unreachable on replay",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let replay_status = replay_res.status().as_u16();
        let replay_body = replay_res.text().unwrap_or_default();

        let result = eval_logout_invalidation(pre_logout_status, replay_status);
        let actual = match result {
            ResultStatus::Pass => format!("Server verified pre-logout access (HTTP {}) and rejected pre-logout session cookie replay (HTTP {})", pre_logout_status, replay_status),
            ResultStatus::Fail => format!("Server accepted pre-logout session cookie replay post-logout (HTTP {})", replay_status),
            ResultStatus::Error => format!("Protected endpoint rejected valid session pre-logout (HTTP {}), cannot evaluate invalidation", pre_logout_status),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Pre-logout status: HTTP {}\nReplay post-logout status: HTTP {}\nReplay body:\n{}", pre_logout_status, replay_status, replay_body),
        )
    }
}
