use clap::Parser;
use probe_engine::config::TargetConfig;
use probe_engine::http::build_http_client;
use probe_engine::probes::{all_probes, run_probe};
use probe_engine::report::{ProbeResults, ResultStatus};
use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Sends 14 login and API key attacks to your own server and reports what it accepts.
///
/// Exit code: 0 all checks passed, 1 at least one failed, 2 something could not be checked.
#[derive(Parser, Debug)]
#[command(name = "probe-engine", version)]
struct Args {
    /// The target file, for example demo/demo_target.toml
    #[arg(long)]
    config: PathBuf,

    /// Where to write the results
    #[arg(long, default_value = "probe_results.json")]
    out: PathBuf,

    /// Run only one group: oauth, api_key or session
    #[arg(long)]
    category: Option<String>,

    /// Name of the target in the report (default: its address)
    #[arg(long)]
    target: Option<String>,

    /// Git commit of the target, saved in the report
    #[arg(long)]
    git_ref: Option<String>,

    /// Allow a target that is not on this computer. Only test systems you are allowed to test.
    #[arg(long)]
    allow_remote: bool,
}

const ALL_PASSED: u8 = 0;
const SOME_FAILED: u8 = 1;
const NOT_CHECKED: u8 = 2;

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("[ERROR] {e}");
            ExitCode::from(NOT_CHECKED)
        }
    }
}

fn run(args: &Args) -> Result<u8, Box<dyn Error>> {
    let config = TargetConfig::load_from_file(&args.config)?;
    config.validate_for_category(args.category.as_deref())?;
    if let (Some(url), false) = (config.first_remote_url(), args.allow_remote) {
        return Err(format!(
            "{url} is not on this computer. These checks attack the target. If you are allowed to test it, add --allow-remote"
        )
        .into());
    }

    let target = args.target.clone().unwrap_or_else(|| origin(&config));
    println!("IFF Sentinel {}\nTarget: {target}\n", env!("CARGO_PKG_VERSION"));

    let client = build_http_client()?;
    let mut results = Vec::new();
    for probe in all_probes() {
        if args.category.as_deref().is_some_and(|c| c != probe.category)
            || !config.has_section(probe.category)
        {
            continue;
        }
        print!("  {:<34}", probe.id);
        std::io::stdout().flush()?;
        let result = run_probe(&probe, &client, &config);
        println!("{:<6} {}", result.result.to_string(), result.actual_behavior);
        results.push(result);
    }
    for section in ["oauth", "api_key", "session"] {
        if args.category.is_none() && !config.has_section(section) {
            println!("  [{section}] is not in the target file, so it was skipped");
        }
    }

    let count = |status| results.iter().filter(|r| r.result == status).count();
    let (passed, failed, errors) =
        (count(ResultStatus::Pass), count(ResultStatus::Fail), count(ResultStatus::Error));
    ProbeResults::new(target, args.git_ref.clone(), results).write_to_file(&args.out)?;

    println!("\n{passed} passed, {failed} failed, {errors} could not be checked");
    println!("Results: {}", args.out.display());
    Ok(match (failed, errors) {
        (0, 0) => ALL_PASSED,
        (0, _) => NOT_CHECKED,
        _ => SOME_FAILED,
    })
}

fn origin(config: &TargetConfig) -> String {
    let url = config.urls().first().and_then(|u| reqwest::Url::parse(u).ok());
    url.map(|u| u.origin().ascii_serialization()).unwrap_or_else(|| "unknown".to_string())
}
