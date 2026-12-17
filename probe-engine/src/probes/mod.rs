//! The 14 checks and the rules they share.
//!
//! A check may only say PASS after it has seen the target work normally. If the normal request
//! fails, or the answer to the attack is unclear, the result is ERROR. See [`Stop`].

pub mod api_key;
pub mod oauth;
pub mod session;

use crate::config::TargetConfig;
use crate::report::{ProbeResult, RequestSent, ResultStatus, Severity};
use reqwest::blocking::{Client, RequestBuilder, Response};
use std::panic::AssertUnwindSafe;

/// What a check found out.
pub struct Outcome {
    pub result: ResultStatus,
    pub actual: String,
    pub evidence: String,
    pub request: Option<RequestSent>,
}

/// Why a check could not be completed. It becomes an ERROR in the report.
pub struct Stop {
    pub reason: String,
    pub evidence: String,
}

impl Stop {
    pub fn new(reason: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self { reason: reason.into(), evidence: evidence.into() }
    }
}

pub type CheckResult = Result<Outcome, Stop>;

pub struct Probe {
    pub id: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub severity: Severity,
    pub expected: &'static str,
    pub check: fn(&Client, &TargetConfig) -> CheckResult,
}

/// All checks, in the order they run. The rate limit check is last in its category, because it
/// can make the target refuse further requests for a while.
pub fn all_probes() -> Vec<Probe> {
    [oauth::probes(), api_key::probes(), session::probes()].into_iter().flatten().collect()
}

pub fn run_probe(probe: &Probe, client: &Client, config: &TargetConfig) -> ProbeResult {
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| (probe.check)(client, config)))
        .unwrap_or_else(|panic| {
            let text = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            Err(Stop::new("The check itself crashed", text))
        })
        .unwrap_or_else(|stop| Outcome {
            result: ResultStatus::Error,
            actual: format!("Could not check: {}", stop.reason),
            evidence: stop.evidence,
            request: None,
        });

    ProbeResult::new(probe, outcome)
}

/// What an HTTP status says about whether the server accepted a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Accepted,
    Rejected,
    /// Not found, wrong method, server error, redirect and so on. It proves nothing.
    Unclear,
}

pub fn classify(status: u16) -> Reply {
    match status {
        200..=299 => Reply::Accepted,
        400 | 401 | 403 | 409 | 410 | 419 | 422 => Reply::Rejected,
        _ => Reply::Unclear,
    }
}

/// The verdict on one or more attack requests, once the normal request is known to work.
pub fn verdict(attacks: &[Reply]) -> ResultStatus {
    if attacks.contains(&Reply::Accepted) {
        ResultStatus::Fail
    } else if !attacks.is_empty() && attacks.iter().all(|r| *r == Reply::Rejected) {
        ResultStatus::Pass
    } else {
        ResultStatus::Error
    }
}

/// Sends a request. A connection problem ends the check.
pub(crate) fn send(request: RequestBuilder, what: &str) -> Result<Response, Stop> {
    request.send().map_err(|e| Stop::new(format!("{what} could not be reached"), e.to_string()))
}

pub(crate) fn missing(section: &str) -> Stop {
    Stop::new(format!("[{section}] is missing from the target file"), "")
}
