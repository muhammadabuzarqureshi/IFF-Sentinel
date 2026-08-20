mod config;
mod entropy;
mod http;
mod oauth_driver;
mod probes;
mod report;

use clap::Parser;
use config::TargetConfig;
use probes::api_key::{ApiKeyEntropyCheckProbe, ApiKeyErrorLeakageProbe, ApiKeyRateLimitingProbe, ApiKeyScopeEscalationProbe};
use probes::oauth::{
    OAuthIdTokenValidationProbe, OAuthPkceStrippingProbe, OAuthRedirectUriManipulationProbe,
    OAuthRefreshTokenReuseProbe, OAuthStateReplayProbe, OAuthTokenLeakageReferrerProbe,
};
use probes::session::{SessionCsrfMissingProbe, SessionFixationProbe, SessionLogoutInvalidationProbe, SessionTokenEntropyProbe};
use probes::{run_probe_safely, Probe};
use report::{ProbeResults, ResultStatus};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(name = "probe-engine")]
#[command(about = "IFF Sentinel — Deterministic Adversarial Auth Probe Engine", version = "0.1.0")]
struct Args {
    #[arg(long, default_value = "http://localhost", help = "Target base URL or primary endpoint")]
    target: String,

    #[arg(long, help = "Path to target.toml configuration file")]
    config: PathBuf,

    #[arg(long, default_value = "probe_results.json", help = "Output path for probe results JSON contract")]
    out: PathBuf,

    #[arg(long, help = "Optional category filter (oauth, api_key, session)")]
    category: Option<String>,

    #[arg(long, help = "Optional target git commit ref / SHA")]
    git_ref: Option<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();

    let config = match TargetConfig::load_from_file(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ERROR] Failed to load configuration: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let target_str = if args.target != "http://localhost" {
        args.target.clone()
    } else {
        // Derive target base URL from configuration endpoints
        if let Some(oauth) = &config.oauth {
            oauth.authorize_url.split("/oauth").next().unwrap_or("http://localhost").to_string()
        } else if let Some(session) = &config.session {
            session.login_url.split("/login").next().unwrap_or("http://localhost").to_string()
        } else if let Some(api) = &config.api_key {
            api.read_endpoint.split("/api").next().unwrap_or("http://localhost").to_string()
        } else {
            "http://localhost".to_string()
        }
    };

    println!("=== IFF Sentinel Probe Engine ===");
    println!("Target: {}", target_str);
    println!("Config: {}", args.config.display());
    println!("Output: {}", args.out.display());

    if let Err(e) = config.validate_for_category(args.category.as_deref()) {
        eprintln!("[ERROR] Configuration validation failed: {}", e);
        return ExitCode::FAILURE;
    }

    let client = match http::build_http_client(false) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ERROR] Failed to initialize HTTP engine: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let all_probes: Vec<Box<dyn Probe>> = vec![
        // OAuth (6 probes)
        Box::new(OAuthStateReplayProbe),
        Box::new(OAuthPkceStrippingProbe),
        Box::new(OAuthRedirectUriManipulationProbe),
        Box::new(OAuthTokenLeakageReferrerProbe),
        Box::new(OAuthRefreshTokenReuseProbe),
        Box::new(OAuthIdTokenValidationProbe),
        // API Key (4 probes)
        Box::new(ApiKeyScopeEscalationProbe),
        Box::new(ApiKeyEntropyCheckProbe),
        Box::new(ApiKeyRateLimitingProbe),
        Box::new(ApiKeyErrorLeakageProbe),
        // Session (4 probes)
        Box::new(SessionFixationProbe),
        Box::new(SessionCsrfMissingProbe),
        Box::new(SessionTokenEntropyProbe),
        Box::new(SessionLogoutInvalidationProbe),
    ];

    let category_filter = args.category.as_deref();
    let filtered_probes: Vec<&Box<dyn Probe>> = all_probes
        .iter()
        .filter(|p| match category_filter {
            Some(cat) => p.category().eq_ignore_ascii_case(cat),
            None => true,
        })
        .collect();

    println!("\nExecuting {} probes...\n", filtered_probes.len());

    let mut results = Vec::new();
    let mut pass_count = 0;
    let mut fail_count = 0;
    let mut error_count = 0;

    for probe in filtered_probes {
        print!("  -> Running [{} / {}]... ", probe.category(), probe.id());
        let result = run_probe_safely(&**probe, &client, &config);

        match result.result {
            ResultStatus::Pass => {
                println!("[PASS]");
                pass_count += 1;
            }
            ResultStatus::Fail => {
                println!("[FAIL]");
                fail_count += 1;
            }
            ResultStatus::Error => {
                println!("[ERROR]");
                error_count += 1;
            }
        }
        results.push(result);
    }

    let probe_results = ProbeResults::new(target_str, args.git_ref, results);

    if let Err(e) = probe_results.write_to_file(&args.out) {
        eprintln!("[ERROR] Failed to write output file '{}': {}", args.out.display(), e);
        return ExitCode::FAILURE;
    }

    println!("\n=== Execution Summary ===");
    println!("Total Probes : {}", pass_count + fail_count + error_count);
    println!("Passed       : {}", pass_count);
    println!("Failed       : {}", fail_count);
    println!("Errors       : {}", error_count);
    println!("Contract JSON saved to: {}", args.out.display());

    ExitCode::SUCCESS
}
