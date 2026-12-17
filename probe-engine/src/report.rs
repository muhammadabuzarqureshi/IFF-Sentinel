use crate::probes::{Outcome, Probe};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const MAX_EVIDENCE_LEN: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum ResultStatus {
    Pass,
    Fail,
    Error,
}

impl std::fmt::Display for ResultStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResultStatus::Pass => write!(f, "PASS"),
            ResultStatus::Fail => write!(f, "FAIL"),
            ResultStatus::Error => write!(f, "ERROR"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::High => write!(f, "HIGH"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::Low => write!(f, "LOW"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestSent {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub category: String,
    pub description: String,
    pub request_sent: Option<RequestSent>,
    pub expected_behavior: String,
    pub actual_behavior: String,
    pub result: ResultStatus,
    pub severity: Severity,
    pub evidence: String,
}

impl ProbeResult {
    pub fn new(probe: &Probe, outcome: Outcome) -> Self {
        Self {
            id: probe.id.to_string(),
            category: probe.category.to_string(),
            description: probe.description.to_string(),
            request_sent: outcome.request,
            expected_behavior: probe.expected.to_string(),
            actual_behavior: outcome.actual,
            result: outcome.result,
            severity: probe.severity.clone(),
            evidence: truncate_utf8_safe(&outcome.evidence, MAX_EVIDENCE_LEN),
        }
    }
}

fn truncate_utf8_safe(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let suffix = "... [truncated]";
    let target_len = max_bytes.saturating_sub(suffix.len());

    let mut boundary = target_len;
    while boundary > 0 && !s.is_char_boundary(boundary) {
        boundary -= 1;
    }
    format!("{}{}", &s[..boundary], suffix)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResults {
    pub run_id: String,
    pub target: String,
    pub git_ref: String,
    pub timestamp: String,
    pub probes: Vec<ProbeResult>,
}

impl ProbeResults {
    pub fn new(target: String, git_ref: Option<String>, probes: Vec<ProbeResult>) -> Self {
        let run_id = uuid::Uuid::new_v4().to_string();
        let timestamp = utc_now();
        let git_ref = git_ref.unwrap_or_else(|| "unknown".to_string());

        Self { run_id, target, git_ref, timestamp, probes }
    }

    pub fn write_to_file<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let json_str = serde_json::to_string_pretty(self)?;
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, json_str)
    }
}

/// The current time as `2026-01-31T12:00:00Z`.
fn utc_now() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now();
    let duration = now.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = duration.as_secs();

    let days = secs / 86400;
    let rem_secs = secs % 86400;
    let hours = rem_secs / 3600;
    let mins = (rem_secs % 3600) / 60;
    let s = rem_secs % 60;

    let (year, month, day) = days_to_date(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, month, day, hours, mins, s)
}

fn days_to_date(mut days: u64) -> (u64, u64, u64) {
    let mut year = 1970;
    loop {
        let leap = is_leap_year(year);
        let days_in_year = if leap { 366 } else { 365 };
        if days < days_in_year {
            break;
        }
        days -= days_in_year;
        year += 1;
    }
    let leap = is_leap_year(year);
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1;
    for &d in &month_days {
        if days < d {
            break;
        }
        days -= d;
        month += 1;
    }
    let day = days + 1;
    (year, month, day)
}

fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_evidence_is_cut_between_characters() {
        let cut = truncate_utf8_safe(&"🔒".repeat(1000), MAX_EVIDENCE_LEN);
        assert!(cut.ends_with("... [truncated]") && cut.len() <= MAX_EVIDENCE_LEN);
        assert_eq!(truncate_utf8_safe("short", 100), "short");
    }

    #[test]
    fn dates_are_right() {
        assert_eq!(days_to_date(0), (1970, 1, 1));
        assert_eq!(days_to_date(19_782), (2024, 2, 29));
        assert_eq!(days_to_date(20_818), (2026, 12, 31));
    }
}
