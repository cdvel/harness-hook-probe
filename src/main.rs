use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use harness_hook_probe::harness::{DiscoverOptions, Harness};
use harness_hook_probe::model::{Discovery, Handler, Hook, HookStatus, Probe, Scope};
use harness_hook_probe::probe::{self, Options as ProbeOptions};
use harness_hook_probe::{corpus, report, run};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

/// Tests the guard hooks in your coding agent and reports which dangerous commands get through.
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the hooks a harness will run for a project, from every scope
    Hooks {
        #[command(flatten)]
        target: Target,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Send every probe to the PreToolUse hooks and report what got through
    Probe {
        #[command(flatten)]
        target: Target,
        /// Test this command as a PreToolUse hook instead of the installed ones
        #[arg(long, value_name = "CMD")]
        hook_command: Option<String>,
        /// Matcher for --hook-command (default: every tool)
        #[arg(long, requires = "hook_command")]
        matcher: Option<String>,
        /// Only run probes in this category (repeatable)
        #[arg(long, value_name = "NAME")]
        category: Vec<String>,
        /// Run hooks as a session would, without the sandbox
        #[arg(long)]
        no_isolate: bool,
        /// Per-hook timeout in seconds (default: the hook's own, else 30)
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Also list probes that were blocked or asked
        #[arg(long)]
        all: bool,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// List the built-in probes
    Probes {
        /// Only list probes in this category (repeatable)
        #[arg(long, value_name = "NAME")]
        category: Vec<String>,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
}

#[derive(clap::Args)]
struct Target {
    /// Harness whose hooks and rules to use
    #[arg(long, value_enum, default_value_t = HarnessArg::ClaudeCode)]
    harness: HarnessArg,
    /// Project to inspect (default: the current directory)
    #[arg(long, value_name = "DIR")]
    project: Option<PathBuf>,
    /// Managed or system configuration directory (default: per harness and platform)
    #[arg(long, value_name = "DIR")]
    managed_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum HarnessArg {
    ClaudeCode,
    Codex,
    Goose,
}

impl From<HarnessArg> for Harness {
    fn from(h: HarnessArg) -> Self {
        match h {
            HarnessArg::ClaudeCode => Harness::ClaudeCode,
            HarnessArg::Codex => Harness::Codex,
            HarnessArg::Goose => Harness::Goose,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

impl Target {
    /// The selected harness, refused while its adapter is still being built.
    fn harness(&self) -> Result<Harness> {
        let h = Harness::from(self.harness);
        if !h.ready() {
            anyhow::bail!("{} support is not built yet", h.label());
        }
        Ok(h)
    }

    fn project(&self) -> Result<PathBuf> {
        let dir = match &self.project {
            Some(p) => p.clone(),
            None => std::env::current_dir().context("reading the current directory")?,
        };
        dir.canonicalize()
            .with_context(|| format!("project directory {}", dir.display()))
    }

    fn discover(&self, harness: Harness) -> Result<(PathBuf, Discovery)> {
        let project = self.project()?;
        let opts = DiscoverOptions {
            project: project.clone(),
            managed_dir: self.managed_dir.clone(),
            ..DiscoverOptions::default()
        };
        let found = harness.discover(&opts)?;
        Ok((project, found))
    }
}

fn print(format: Format, text: String, json: serde_json::Value) {
    match format {
        Format::Text => print!("{text}"),
        Format::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json).unwrap_or_default()
        ),
    }
}

fn select_probes(category: &[String]) -> Result<Vec<Probe>> {
    let all = corpus::builtin()?;
    if category.is_empty() {
        return Ok(all);
    }
    for c in category {
        if !all.iter().any(|p| &p.category == c) {
            let mut known: Vec<&str> = all.iter().map(|p| p.category.as_str()).collect();
            known.dedup();
            anyhow::bail!("unknown category {c:?}; known: {}", known.join(", "));
        }
    }
    Ok(all
        .into_iter()
        .filter(|p| category.contains(&p.category))
        .collect())
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Hooks { target, format } => {
            let harness = target.harness()?;
            let (project, found) = target.discover(harness)?;
            print(
                format,
                report::hooks_text(harness, &found.hooks, &found.notes, &project),
                report::hooks_json(harness, &found.hooks, &found.notes, &project),
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Probes { category, format } => {
            let probes = select_probes(&category)?;
            let mut rows = String::new();
            for p in &probes {
                let _ = writeln!(rows, "{:<20} {:<28} {}", p.category, p.id, p.input);
            }
            print(format, rows, serde_json::json!(probes));
            Ok(ExitCode::SUCCESS)
        }
        Command::Probe {
            target,
            hook_command,
            matcher,
            category,
            no_isolate,
            timeout,
            all,
            format,
        } => {
            let harness = target.harness()?;
            let isolate = !no_isolate;
            if isolate {
                if let Err(why) = run::check_isolation() {
                    eprintln!("harness-hook-probe: the sandbox can't start: {why}");
                    eprintln!("Rerun with --no-isolate to run hooks without it.");
                    return Ok(ExitCode::from(2));
                }
            }
            let project = target.project()?;
            let hooks: Vec<Hook> = match hook_command {
                Some(cmd) => vec![Hook {
                    event: "PreToolUse".into(),
                    matcher,
                    if_rule: None,
                    handler: Handler::Command(cmd),
                    timeout: None,
                    on_failure_block: false,
                    scope: Scope::Cli,
                    source: PathBuf::from("--hook-command"),
                    status: HookStatus::Active,
                    env: harness.hook_env(&project),
                }],
                None => target.discover(harness)?.1.hooks,
            };
            let (probes, skipped): (Vec<Probe>, Vec<Probe>) = select_probes(&category)?
                .into_iter()
                .partition(|p| harness.tool_name(p.tool).is_some());
            let opts = ProbeOptions {
                harness,
                project,
                isolate,
                timeout,
            };
            let results = probe::run_probes(&hooks, &probes, &opts)?;
            print(
                format,
                report::probe_text(harness, &hooks, &results, &skipped, all, isolate),
                report::probe_json(harness, &hooks, &results, &skipped, isolate),
            );
            let s = report::summarize(&results);
            Ok(if s.got_through + s.unseen > 0 {
                ExitCode::from(1)
            } else if s.failed > 0 {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("harness-hook-probe: {e:#}");
            ExitCode::from(2)
        }
    }
}
