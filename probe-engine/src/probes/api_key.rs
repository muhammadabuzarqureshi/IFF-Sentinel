use crate::config::TargetConfig;
use crate::entropy::evaluate_token_entropy;
use crate::probes::Probe;
use crate::report::{ProbeResult, RequestSent, ResultStatus, Severity};
use reqwest::blocking::Client;
use std::collections::HashMap;
use std::sync::Arc;
use std::thread;

// --- Pure Evaluator Functions ---

pub fn eval_scope_escalation(write_status: u16) -> ResultStatus {
    if (200..=299).contains(&write_status) {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

pub fn eval_rate_limiting(statuses: &[u16]) -> ResultStatus {
    if statuses.is_empty() {
        return ResultStatus::Error;
    }
    if statuses.iter().any(|&s| s == 429 || s == 403) {
        ResultStatus::Pass
    } else if statuses.iter().all(|&s| (200..=299).contains(&s)) {
        ResultStatus::Fail
    } else if statuses.iter().all(|&s| s >= 500) {
        // Server crash / 5xx under load is instability, not rate limiting defense
        ResultStatus::Error
    } else {
        ResultStatus::Fail
    }
}

pub fn eval_error_leakage(_status: u16, body: &str, headers: &reqwest::header::HeaderMap, malformed_key: &str) -> ResultStatus {
    let lower_body = body.to_lowercase();

    // Check for stack trace or internal framework diagnostics in body
    let has_stack_trace = lower_body.contains("traceback (most recent call last)")
        || lower_body.contains("nullpointerexception")
        || lower_body.contains("internal server error: line")
        || lower_body.contains("syntaxerror:")
        || lower_body.contains("at org.apache.")
        || lower_body.contains("fatal error:");

    // Check if unredacted malformed key is echoed back in response body
    let echoes_key = !malformed_key.is_empty() && body.contains(malformed_key) && malformed_key.len() >= 8;

    // Check headers for debug leaks, stack trace references, or echoed key material
    let mut header_leak = false;
    for (name, val) in headers.iter() {
        let n = name.as_str().to_lowercase();
        let v = val.to_str().unwrap_or("").to_lowercase();
        if n.contains("x-debug") || n.contains("x-trace") || v.contains("traceback") || (!malformed_key.is_empty() && v.contains(&malformed_key.to_lowercase())) {
            header_leak = true;
            break;
        }
    }

    if has_stack_trace || echoes_key || header_leak {
        ResultStatus::Fail
    } else {
        ResultStatus::Pass
    }
}

// --- Probe 7: api_key_scope_escalation ---

pub struct ApiKeyScopeEscalationProbe;

impl Probe for ApiKeyScopeEscalationProbe {
    fn id(&self) -> &'static str { "api_key_scope_escalation" }
    fn category(&self) -> &'static str { "api_key" }
    fn description(&self) -> &'static str { "Check if read-only API key is rejected on write endpoints" }
    fn severity(&self) -> Severity { Severity::High }
    fn expected_behavior(&self) -> &'static str { "Server must reject write operations performed using read-only API keys" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let api_key_config = match &config.api_key {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [api_key] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [api_key] section",
                );
            }
        };

        let header_name = api_key_config.header_name.as_deref().unwrap_or("Authorization");
        let header_value = if header_name.eq_ignore_ascii_case("authorization") {
            format!("Bearer {}", api_key_config.valid_readonly_key)
        } else {
            api_key_config.valid_readonly_key.clone()
        };

        let request_sent = RequestSent {
            method: "POST".to_string(),
            url: api_key_config.write_endpoint.clone(),
            headers: HashMap::from([(header_name.to_string(), "[REDACTED_READONLY_KEY]".to_string())]),
            body: Some("{\"action\": \"test_write_probe\"}".to_string()),
        };

        let res = match client
            .post(&api_key_config.write_endpoint)
            .header(header_name, &header_value)
            .body("{\"action\": \"test_write_probe\"}")
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Write endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let status = res.status().as_u16();
        let body = res.text().unwrap_or_default();

        let result = eval_scope_escalation(status);
        let actual = match result {
            ResultStatus::Pass => format!("Server rejected read-only key on write endpoint with HTTP {}", status),
            ResultStatus::Fail => format!("Server permitted write operation with read-only key (HTTP {})", status),
            ResultStatus::Error => "Could not verify scope escalation".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Status: HTTP {}\nResponse body:\n{}", status, body),
        )
    }
}

// --- Probe 8: api_key_entropy_check ---

pub struct ApiKeyEntropyCheckProbe;

impl Probe for ApiKeyEntropyCheckProbe {
    fn id(&self) -> &'static str { "api_key_entropy_check" }
    fn category(&self) -> &'static str { "api_key" }
    fn description(&self) -> &'static str { "Static entropy analysis of configured API keys" }
    fn severity(&self) -> Severity { Severity::Medium }
    fn expected_behavior(&self) -> &'static str { "API key format must have sufficient character-set entropy (>= 80 bits) and no predictable patterns" }

    fn run(&self, _client: &Client, config: &TargetConfig) -> ProbeResult {
        let api_key_config = match &config.api_key {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [api_key] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [api_key] section",
                );
            }
        };

        let (result, bits, message) = evaluate_token_entropy(&api_key_config.valid_readonly_key);
        let actual = match result {
            ResultStatus::Pass => format!("API key has sufficient entropy ({:.1} bits)", bits),
            ResultStatus::Fail => format!("API key has insufficient entropy or weak pattern ({:.1} bits)", bits),
            ResultStatus::Error => "Invalid API key string".to_string(),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), None, // Static check: request_sent is null per Contract 1
            self.expected_behavior(), actual, result, self.severity(), message,
        )
    }
}

// --- Probe 9: api_key_rate_limiting ---

pub struct ApiKeyRateLimitingProbe;

impl Probe for ApiKeyRateLimitingProbe {
    fn id(&self) -> &'static str { "api_key_rate_limiting" }
    fn category(&self) -> &'static str { "api_key" }
    fn description(&self) -> &'static str { "Check if rapid request bursts trigger rate limiting / throttling" }
    fn severity(&self) -> Severity { Severity::Medium }
    fn expected_behavior(&self) -> &'static str { "Server must rate limit rapid request bursts (HTTP 429)" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let api_key_config = match &config.api_key {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [api_key] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [api_key] section",
                );
            }
        };

        let count = api_key_config.rate_limit_request_count;
        let endpoint = api_key_config.rate_limit_test_endpoint.clone();
        let header_name = api_key_config.header_name.as_deref().unwrap_or("Authorization").to_string();
        let header_value = if header_name.eq_ignore_ascii_case("authorization") {
            format!("Bearer {}", api_key_config.valid_readonly_key)
        } else {
            api_key_config.valid_readonly_key.clone()
        };

        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: endpoint.clone(),
            headers: HashMap::from([(header_name.clone(), "[REDACTED_API_KEY]".to_string())]),
            body: None,
        };

        // Dispatch burst requests in parallel across a threadpool
        let num_threads = 8;
        let requests_per_thread = (count + num_threads - 1) / num_threads;
        let shared_client = Arc::new(client.clone());
        let shared_endpoint = Arc::new(endpoint);
        let shared_h_name = Arc::new(header_name);
        let shared_h_val = Arc::new(header_value);

        let mut handles = Vec::new();
        for _ in 0..num_threads {
            let cl = Arc::clone(&shared_client);
            let ep = Arc::clone(&shared_endpoint);
            let hn = Arc::clone(&shared_h_name);
            let hv = Arc::clone(&shared_h_val);

            let handle = thread::spawn(move || {
                let mut thread_statuses = Vec::new();
                for _ in 0..requests_per_thread {
                    if let Ok(res) = cl.get(&*ep).header(&*hn, &*hv).send() {
                        thread_statuses.push(res.status().as_u16());
                    }
                }
                thread_statuses
            });
            handles.push(handle);
        }

        let mut all_statuses = Vec::new();
        for h in handles {
            if let Ok(st) = h.join() {
                all_statuses.extend(st);
            }
        }

        if all_statuses.is_empty() {
            return ProbeResult::new(
                self.id(), self.category(), self.description(), Some(request_sent),
                self.expected_behavior(), "Rate limit test endpoint unreachable",
                ResultStatus::Error, self.severity(), "Zero requests succeeded in connecting to target",
            );
        }

        let throttled_count = all_statuses.iter().filter(|&&s| s == 429 || s == 403).count();
        let status_summary = all_statuses.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(", ");
        let result = eval_rate_limiting(&all_statuses);
        let actual = match result {
            ResultStatus::Pass => format!("Server throttled request burst ({}/{} requests received HTTP 429/403)", throttled_count, all_statuses.len()),
            ResultStatus::Fail => format!("Server permitted all {} burst requests without throttling (zero 429s)", all_statuses.len()),
            ResultStatus::Error => format!("Server returned instability errors without rate limiting (statuses: {})", status_summary),
        };

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Total burst requests fired: {}\nThrottled count: {}\nStatus code distribution: [{}]", all_statuses.len(), throttled_count, status_summary),
        )
    }
}

// --- Probe 10: api_key_error_leakage ---

pub struct ApiKeyErrorLeakageProbe;

impl Probe for ApiKeyErrorLeakageProbe {
    fn id(&self) -> &'static str { "api_key_error_leakage" }
    fn category(&self) -> &'static str { "api_key" }
    fn description(&self) -> &'static str { "Check if malformed API keys trigger sensitive error / stack trace leakage" }
    fn severity(&self) -> Severity { Severity::Low }
    fn expected_behavior(&self) -> &'static str { "Error responses must be generic and never leak internal stack traces or raw key bytes" }

    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult {
        let api_key_config = match &config.api_key {
            Some(c) => c,
            None => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), None,
                    self.expected_behavior(), "Missing [api_key] section",
                    ResultStatus::Error, self.severity(), "Configuration missing [api_key] section",
                );
            }
        };

        let trigger = &api_key_config.error_triggering_request;
        let header_name = api_key_config.header_name.as_deref().unwrap_or("Authorization");
        let header_value = if header_name.eq_ignore_ascii_case("authorization") {
            format!("Bearer {}", trigger.malformed_key)
        } else {
            trigger.malformed_key.clone()
        };

        let request_sent = RequestSent {
            method: "GET".to_string(),
            url: trigger.endpoint.clone(),
            headers: HashMap::from([(header_name.to_string(), trigger.malformed_key.clone())]),
            body: None,
        };

        let res = match client.get(&trigger.endpoint).header(header_name, &header_value).send() {
            Ok(r) => r,
            Err(e) => {
                return ProbeResult::new(
                    self.id(), self.category(), self.description(), Some(request_sent),
                    self.expected_behavior(), "Error test endpoint unreachable",
                    ResultStatus::Error, self.severity(), e.to_string(),
                );
            }
        };

        let status = res.status().as_u16();
        let headers = res.headers().clone();
        let body = res.text().unwrap_or_default();

        let result = eval_error_leakage(status, &body, &headers, &trigger.malformed_key);
        let actual = match result {
            ResultStatus::Pass => format!("Server returned generic error response without sensitive leakage (HTTP {})", status),
            ResultStatus::Fail => format!("Server error response leaked stack trace or unredacted key material (HTTP {})", status),
            ResultStatus::Error => "Could not verify error leakage".to_string(),
        };

        let header_lines = headers.iter().map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("[binary]"))).collect::<Vec<_>>().join("\n");

        ProbeResult::new(
            self.id(), self.category(), self.description(), Some(request_sent),
            self.expected_behavior(), actual, result, self.severity(),
            format!("Status: HTTP {}\nResponse headers:\n{}\nResponse body:\n{}", status, header_lines, body),
        )
    }
}
