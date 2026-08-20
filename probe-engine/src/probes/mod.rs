pub mod api_key;
pub mod oauth;
pub mod session;

use crate::config::TargetConfig;
use crate::report::{ProbeResult, ResultStatus, Severity};
use reqwest::blocking::Client;
use std::panic::AssertUnwindSafe;

pub trait Probe: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn severity(&self) -> Severity;
    fn expected_behavior(&self) -> &'static str;
    fn run(&self, client: &Client, config: &TargetConfig) -> ProbeResult;
}

pub fn run_probe_safely(probe: &dyn Probe, client: &Client, config: &TargetConfig) -> ProbeResult {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| probe.run(client, config)));

    match result {
        Ok(probe_result) => probe_result,
        Err(panic_err) => {
            let panic_msg = if let Some(s) = panic_err.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = panic_err.downcast_ref::<String>() {
                s.clone()
            } else {
                "Unknown panic during probe execution".to_string()
            };

            ProbeResult::new(
                probe.id(),
                probe.category(),
                probe.description(),
                None,
                probe.expected_behavior(),
                "Probe execution encountered an internal error / panic",
                ResultStatus::Error,
                probe.severity(),
                format!("Internal probe panic captured: {}", panic_msg),
            )
        }
    }
}
