use super::{classify, missing, send, verdict, CheckResult, Outcome, Probe, Reply, Stop};
use crate::config::{ApiKeyConfig, TargetConfig};
use crate::entropy::evaluate_token_entropy;
use crate::redact;
use crate::report::{RequestSent, ResultStatus, Severity};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::HeaderMap;
use std::thread;

pub fn probes() -> Vec<Probe> {
    vec![
        Probe {
            id: "api_key_scope_escalation",
            category: "api_key",
            description: "Can a read-only API key write?",
            severity: Severity::High,
            expected: "The server refuses a write made with a read-only key",
            check: scope_escalation,
        },
        Probe {
            id: "api_key_entropy_check",
            category: "api_key",
            description: "Is the API key hard to guess?",
            severity: Severity::Medium,
            expected: "The key has at least 80 bits of estimated randomness and no simple pattern",
            check: entropy,
        },
        Probe {
            id: "api_key_error_leakage",
            category: "api_key",
            description: "Do errors about a bad API key reveal internal details?",
            severity: Severity::Low,
            expected: "The error is general, without a stack trace or the key itself",
            check: error_leakage,
        },
        Probe {
            id: "api_key_rate_limiting",
            category: "api_key",
            description: "Are fast bursts of requests slowed down?",
            severity: Severity::Medium,
            expected: "The server answers a burst with HTTP 429",
            check: rate_limiting,
        },
    ]
}

// --- Rules, kept apart from the requests so they can be tested on their own ---

/// `baseline` is the status of one normal request sent just before the burst.
pub fn eval_rate_limiting(baseline: u16, burst: &[u16]) -> ResultStatus {
    if classify(baseline) != Reply::Accepted || burst.is_empty() {
        return ResultStatus::Error;
    }
    // Some gateways answer 403 instead of 429. The baseline proves the key itself is allowed.
    if burst.iter().any(|s| matches!(s, 429 | 403)) {
        ResultStatus::Pass
    } else if burst.iter().all(|s| classify(*s) == Reply::Accepted) {
        ResultStatus::Fail
    } else {
        ResultStatus::Error
    }
}

/// Returns what leaked, if anything did.
pub fn find_leak(body: &str, headers: &HeaderMap, bad_key: &str) -> Option<&'static str> {
    const TRACES: [&str; 8] = [
        "traceback (most recent call last)",
        "nullpointerexception",
        "internal server error: line",
        "syntaxerror:",
        "at org.apache.",
        "fatal error:",
        "goroutine 1 [running]",
        "thread 'main' panicked",
    ];
    let key_is_long_enough = bad_key.len() >= 8;
    let lower = body.to_lowercase();

    if TRACES.iter().any(|t| lower.contains(t)) {
        return Some("a stack trace in the body");
    }
    if key_is_long_enough && body.contains(bad_key) {
        return Some("the key in the body");
    }
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        if name.as_str().contains("x-debug") || value.to_lowercase().contains("traceback") {
            return Some("debug details in a header");
        }
        if key_is_long_enough && value.contains(bad_key) {
            return Some("the key in a header");
        }
    }
    None
}

pub fn eval_error_leakage(status: u16, leaked: bool) -> ResultStatus {
    if leaked {
        ResultStatus::Fail
    } else if classify(status) == Reply::Rejected {
        ResultStatus::Pass
    } else {
        // Not found, accepted or crashed: there is no error message about the key to judge.
        ResultStatus::Error
    }
}

// --- Checks ---

fn section(config: &TargetConfig) -> Result<&ApiKeyConfig, Stop> {
    config.api_key.as_ref().ok_or_else(|| missing("api_key"))
}

fn header_name(c: &ApiKeyConfig) -> &str {
    c.header_name.as_deref().unwrap_or("Authorization")
}

fn with_key(request: RequestBuilder, c: &ApiKeyConfig, key: &str) -> RequestBuilder {
    let name = header_name(c);
    if name.eq_ignore_ascii_case("authorization") {
        request.header(name, format!("Bearer {key}"))
    } else {
        request.header(name, key)
    }
}

fn describe(method: &str, url: &str, c: &ApiKeyConfig, key: &str) -> RequestSent {
    RequestSent {
        method: method.to_string(),
        url: url.to_string(),
        headers: [(header_name(c).to_string(), key.to_string())].into(),
        body: None,
    }
}

/// The normal request: the key must work for reading, or nothing below means anything.
fn prove_key_works(client: &Client, c: &ApiKeyConfig) -> Result<u16, Stop> {
    let reply = send(with_key(client.get(&c.read_endpoint), c, &c.valid_readonly_key), "The read endpoint")?;
    let status = reply.status().as_u16();
    match classify(status) {
        Reply::Accepted => Ok(status),
        _ => Err(Stop::new(
            format!("the read-only key does not work for a normal read (HTTP {status})"),
            format!("GET {} returned HTTP {status}, expected 2xx", c.read_endpoint),
        )),
    }
}

fn scope_escalation(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    prove_key_works(client, c)?;

    const BODY: &str = r#"{"action": "test_write_probe"}"#;
    let request = client.post(&c.write_endpoint).header("Content-Type", "application/json").body(BODY);
    let reply = send(with_key(request, c, &c.valid_readonly_key), "The write endpoint")?;
    let status = reply.status().as_u16();
    let body = reply.text().unwrap_or_default();

    // 401 and 403 speak about permission. 400 or 422 only complain about the test data.
    let answer = match status {
        400 | 409 | 410 | 419 | 422 => Reply::Unclear,
        _ => classify(status),
    };
    let result = verdict(&[answer]);
    let actual = match result {
        ResultStatus::Pass => format!("The key can read, and its write was refused (HTTP {status})"),
        ResultStatus::Fail => format!("The read-only key was allowed to write (HTTP {status})"),
        ResultStatus::Error => format!("Could not check: the write endpoint answered HTTP {status}, which does not show if the key was refused"),
    };
    let mut request = describe("POST", &c.write_endpoint, c, "[read-only key]");
    request.body = Some(BODY.to_string());
    Ok(Outcome {
        result,
        actual,
        evidence: format!("HTTP {status}\n{}", redact::body(&body, &[&c.valid_readonly_key])),
        request: Some(request),
    })
}

fn entropy(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    // Judging a made-up key from the target file would say nothing about the target.
    prove_key_works(client, c)?;

    let (result, bits, message) = evaluate_token_entropy(&c.valid_readonly_key);
    let actual = match result {
        ResultStatus::Pass => format!("The key has about {bits:.0} bits of randomness"),
        ResultStatus::Fail => format!("The key is weak, about {bits:.0} bits"),
        ResultStatus::Error => "Could not check: the key is empty".to_string(),
    };
    Ok(Outcome { result, actual, evidence: message, request: None })
}

fn error_leakage(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    prove_key_works(client, c)?;

    let trigger = &c.error_triggering_request;
    let reply =
        send(with_key(client.get(&trigger.endpoint), c, &trigger.malformed_key), "The error endpoint")?;
    let status = reply.status().as_u16();
    let headers = reply.headers().clone();
    let body = reply.text().unwrap_or_default();

    let leak = find_leak(&body, &headers, &trigger.malformed_key);
    let result = eval_error_leakage(status, leak.is_some());
    let actual = match (result.clone(), leak) {
        (_, Some(leak)) => format!("The error response contains {leak} (HTTP {status})"),
        (ResultStatus::Pass, _) => format!("The bad key was refused with a general error (HTTP {status})"),
        _ => format!("Could not check: the bad key was not refused as expected (HTTP {status})"),
    };
    let header_lines: String =
        headers.iter().map(|(k, v)| format!("{k}: {}\n", v.to_str().unwrap_or("[binary]"))).collect();
    Ok(Outcome {
        result,
        actual,
        evidence: format!("HTTP {status}\n{header_lines}\n{body}"),
        request: Some(describe("GET", &trigger.endpoint, c, &trigger.malformed_key)),
    })
}

fn rate_limiting(client: &Client, config: &TargetConfig) -> CheckResult {
    let c = section(config)?;
    let url = &c.rate_limit_test_endpoint;
    let request = || with_key(client.get(url), c, &c.valid_readonly_key);

    let baseline = send(request(), "The rate limit endpoint")?.status().as_u16();
    if classify(baseline) != Reply::Accepted {
        return Err(Stop::new(
            format!("one normal request already failed (HTTP {baseline}). If it is 429, wait and run again"),
            format!("GET {url} returned HTTP {baseline}, expected 2xx"),
        ));
    }

    const THREADS: u32 = 8;
    let count = c.rate_limit_request_count.max(1);
    let (statuses, failed) = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|worker| {
                let share = count / THREADS + u32::from(worker < count % THREADS);
                scope.spawn(move || {
                    (0..share).map(|_| request().send().map(|r| r.status().as_u16()).ok()).collect::<Vec<_>>()
                })
            })
            .collect();
        let answers: Vec<_> = workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect();
        let statuses: Vec<u16> = answers.iter().flatten().copied().collect();
        let failed = answers.len() - statuses.len();
        (statuses, failed)
    });

    let limited = statuses.iter().filter(|s| matches!(s, 429 | 403)).count();
    let result = eval_rate_limiting(baseline, &statuses);
    let actual = match result {
        ResultStatus::Pass => format!("{limited} of {count} requests were slowed down or refused"),
        ResultStatus::Fail => format!("All {} requests were accepted at full speed", statuses.len()),
        ResultStatus::Error => "Could not check: the server had errors during the burst".to_string(),
    };
    let list = statuses.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    Ok(Outcome {
        result,
        actual,
        evidence: format!("{count} requests, {failed} without an answer\nStatus codes: {list}"),
        request: Some(describe("GET", url, c, "[read-only key]")),
    })
}
