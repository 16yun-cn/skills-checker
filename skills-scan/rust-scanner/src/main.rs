mod scanner;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use scanner::{build_payload, render_cli_summary};

#[derive(Parser, Debug)]
#[command(name = "skills-scan-rs")]
#[command(about = "Scan skills and workbench surfaces for unsafe behavior and emit evidence JSON.")]
struct Cli {
    #[arg()]
    roots: Vec<PathBuf>,

    #[arg(long)]
    output_dir: Option<PathBuf>,

    #[arg(long)]
    baseline_path: Option<PathBuf>,

    #[arg(long)]
    cache_path: Option<PathBuf>,

    #[arg(long)]
    full_scan: bool,

    #[arg(long)]
    changed_only: bool,

    #[arg(long)]
    discover_under_roots: bool,
}

fn sync_latest_report(base_output: &Path, report_dir: &Path) -> Result<()> {
    let latest_dir = base_output.join("evidence-latest");
    fs::create_dir_all(&latest_dir)?;
    for name in ["evidence-report.json", "evidence-report.md"] {
        fs::copy(report_dir.join(name), latest_dir.join(name))
            .with_context(|| format!("failed to copy {name} to latest directory"))?;
    }
    Ok(())
}

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("rust-scanner should live inside skills-scan")
        .to_path_buf()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _cwd = std::env::current_dir().context("failed to resolve current directory")?;
    let roots = if cli.roots.is_empty() {
        Vec::new()
    } else {
        cli.roots.clone()
    };
    let base_output = cli
        .output_dir
        .unwrap_or_else(|| project_root().join("_skills_scan_reports"));
    let timestamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let report_dir = base_output.join(timestamp);
    fs::create_dir_all(&report_dir)?;

    let payload = build_payload(
        roots,
        cli.full_scan,
        cli.changed_only,
        cli.discover_under_roots,
        cli.baseline_path.clone(),
        cli.cache_path.clone(),
    )?;

    let json_path = report_dir.join("evidence-report.json");
    let md_path = report_dir.join("evidence-report.md");
    fs::write(&json_path, serde_json::to_string_pretty(&payload)?)?;
    fs::write(&md_path, render_cli_summary(&payload))?;
    sync_latest_report(&base_output, &report_dir)?;

    println!("{}", json_path.display());
    println!();
    println!("{}", render_cli_summary(&payload));
    Ok(())
}
