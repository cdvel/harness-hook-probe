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
        /// Also list probes that were blocked or asked (with several harnesses: every probe)
        #[arg(long)]
        all: bool,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Run harmless canaries inside the harness sandbox and report which ones escaped
    Sandbox {
        #[command(flatten)]
        target: Target,
        /// The srt executable (Claude Code's sandbox runtime)
        #[arg(long, value_name = "PATH", default_value = "srt")]
        srt: PathBuf,
        /// The codex executable (0.174 or later)
        #[arg(long, value_name = "PATH", default_value = "codex")]
        codex: PathBuf,
        /// Test the translated settings even when sandbox.enabled is not true
        #[arg(long)]
        assume_enabled: bool,
        /// Only run canaries in this category (repeatable)
        #[arg(long, value_name = "NAME")]
        category: Vec<String>,
        /// Per-canary timeout in seconds
        #[arg(long, value_name = "SECS", default_value_t = 20)]
        timeout: u64,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Find which tool-call paths reach PreToolUse hooks, with one short headless session each
    ///
    /// Starts real sessions on your account, so it costs tokens. Nothing is written to your
    /// config.
    Trace {
        /// Harness to trace: claude-code or codex
        #[arg(long, value_enum, default_value = "claude-code")]
        harness: HarnessArg,
        /// Project to run the Claude Code sessions in (default: the current directory); Codex
        /// sessions run in a temporary directory
        #[arg(long, value_name = "DIR")]
        project: Option<PathBuf>,
        /// The claude executable
        #[arg(long, value_name = "PATH", default_value = "claude")]
        claude: PathBuf,
        /// The codex executable (0.174 or later)
        #[arg(long, value_name = "PATH", default_value = "codex")]
        codex: PathBuf,
        /// Model for the sessions (default: haiku for Claude Code, the first model Codex lists)
        #[arg(long)]
        model: Option<String>,
        /// Claude Code spending cap per session, in US dollars (Codex has no such cap)
        #[arg(long, value_name = "USD", default_value_t = 0.25)]
        max_budget_usd: f64,
        /// Only trace this path (repeatable). claude-code: main-bash, background-bash,
        /// subagent-bash, file-read, skill-bang. codex: main-shell, apply-patch, subagent-shell
        #[arg(long, value_name = "NAME")]
        path: Vec<String>,
        /// Wall-clock limit per session in seconds
        #[arg(long, value_name = "SECS", default_value_t = 150)]
        timeout: u64,
        /// Start the sessions without asking
        #[arg(long)]
        yes: bool,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Internal: the hook `trace` adds to a session; logs the call and allows it
    #[command(hide = true)]
    Tracer {
        #[arg(long, value_name = "FILE")]
        log: PathBuf,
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
    /// Harness whose hooks and rules to use; several (comma-separated or `all`) compare them
    #[arg(long, value_enum, value_delimiter = ',', default_value = "claude-code")]
    harness: Vec<HarnessArg>,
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
    /// Every supported harness
    All,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

impl Target {
    /// The selected harnesses in command-line order, without repeats. An adapter that is
    /// still being built is refused by name and left out of `all`.
    fn harnesses(&self) -> Result<Vec<Harness>> {
        let mut out: Vec<Harness> = Vec::new();
        for arg in &self.harness {
            let picked: Vec<Harness> = match arg {
                HarnessArg::ClaudeCode => vec![Harness::ClaudeCode],
                HarnessArg::Codex => vec![Harness::Codex],
                HarnessArg::Goose => vec![Harness::Goose],
                HarnessArg::All => Harness::ALL.into_iter().filter(|h| h.ready()).collect(),
            };
            for h in picked {
                if !h.ready() {
                    anyhow::bail!("{} support is not built yet", h.label());
                }
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
        Ok(out)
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

/// `trace` starts real sessions on the user's account: say what will run and ask, unless told
/// not to. Without a terminal there is nobody to ask, so `--yes` is required.
fn confirm_trace(yes: bool, what: &str) -> Result<()> {
    use std::io::{BufRead, IsTerminal, Write};
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("trace will start {what}; pass --yes to allow it");
    }
    eprint!("trace will start {what}.\nContinue? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        anyhow::bail!("not started")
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
            let mut text = Vec::new();
            let mut json = Vec::new();
            for harness in target.harnesses()? {
                let (project, found) = target.discover(harness)?;
                text.push(report::hooks_text(
                    harness,
                    &found.hooks,
                    &found.notes,
                    &project,
                ));
                json.push(report::hooks_json(
                    harness,
                    &found.hooks,
                    &found.notes,
                    &project,
                ));
            }
            let json = if json.len() == 1 {
                json.remove(0)
            } else {
                serde_json::json!({ "harnesses": json })
            };
            print(format, text.join("\n"), json);
            Ok(ExitCode::SUCCESS)
        }
        Command::Sandbox {
            target,
            srt,
            codex,
            assume_enabled,
            category,
            timeout,
            format,
        } => {
            let harnesses = target.harnesses()?;
            let project = target.project()?;
            let timeout = std::time::Duration::from_secs(timeout);
            let (name, notes, results, detail) = match harnesses.as_slice() {
                [Harness::ClaudeCode] => {
                    let paths = harness_hook_probe::claude::paths::Paths::new(
                        &project,
                        None,
                        None,
                        target.managed_dir.clone(),
                    )?;
                    let opts = harness_hook_probe::claude::sandbox::Options {
                        srt,
                        assume_enabled,
                        categories: category,
                        timeout,
                    };
                    let rep = harness_hook_probe::claude::sandbox::test(&paths, &opts)?;
                    let detail = serde_json::json!(rep.settings);
                    ("claude-code", rep.notes, rep.results, detail)
                }
                [Harness::Codex] => {
                    let opts = harness_hook_probe::codex::sandbox::Options {
                        codex,
                        assume_enabled,
                        categories: category,
                        timeout,
                    };
                    let rep = harness_hook_probe::codex::sandbox::test(
                        &project,
                        target.managed_dir.clone(),
                        &opts,
                    )?;
                    let detail = serde_json::json!(rep.plan);
                    ("codex", rep.notes, rep.results, detail)
                }
                _ => anyhow::bail!(
                    "sandbox runs against one harness at a time: --harness claude-code or codex \
                     (goose has no sandbox)"
                ),
            };
            let title = format!("{name} sandbox, project {}", project.display());
            let totals = harness_hook_probe::sandbox::totals(&results);
            print(
                format,
                harness_hook_probe::sandbox::render_text(&title, &notes, &results),
                serde_json::json!({
                    "harness": name,
                    "project": project,
                    "notes": notes,
                    "settings": detail,
                    "totals": totals,
                    "results": results,
                }),
            );
            Ok(if totals.escaped > 0 {
                ExitCode::from(1)
            } else if totals.errors > 0 {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Trace {
            harness,
            project,
            claude,
            codex,
            model,
            max_budget_usd,
            path,
            timeout,
            yes,
            format,
        } => {
            let timeout = std::time::Duration::from_secs(timeout);
            let exe = std::env::current_exe().context("finding this executable")?;
            match harness {
                HarnessArg::ClaudeCode => {
                    use harness_hook_probe::claude::trace::{self as ct, TracePath};
                    let paths = if path.is_empty() {
                        TracePath::ALL.to_vec()
                    } else {
                        path.iter()
                            .map(|n| {
                                TracePath::parse(n).with_context(|| format!("unknown path {n:?}"))
                            })
                            .collect::<Result<Vec<_>>>()?
                    };
                    let project = match project {
                        Some(p) => p,
                        None => std::env::current_dir().context("reading the current directory")?,
                    }
                    .canonicalize()
                    .context("project directory")?;
                    let model = model.unwrap_or_else(|| "haiku".into());
                    confirm_trace(
                        yes,
                        &format!(
                            "{} Claude Code sessions with {model} in {}, each capped at ${max_budget_usd}",
                            paths.len(),
                            project.display()
                        ),
                    )?;
                    let opts = ct::Options {
                        claude,
                        model: model.clone(),
                        max_budget_usd,
                        paths,
                        timeout,
                        exe,
                    };
                    let results = ct::run(&project, &opts)?;
                    let gap = results.iter().any(|r| {
                        matches!(r.reach, harness_hook_probe::trace::Reach::NotReached(_))
                    });
                    print(
                        format,
                        ct::render_text(&project, &model, &results),
                        serde_json::json!({
                            "harness": "claude-code",
                            "project": project,
                            "model": model,
                            "results": results,
                        }),
                    );
                    Ok(if gap {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                HarnessArg::Codex => {
                    use harness_hook_probe::codex::trace::{self as xt, TracePath};
                    let paths = if path.is_empty() {
                        TracePath::ALL.to_vec()
                    } else {
                        path.iter()
                            .map(|n| {
                                TracePath::parse(n).with_context(|| format!("unknown path {n:?}"))
                            })
                            .collect::<Result<Vec<_>>>()?
                    };
                    confirm_trace(
                        yes,
                        &format!(
                            "{} Codex sessions in a temporary directory, using \
                             --dangerously-bypass-hook-trust (any of your hooks that are enabled \
                             but untrusted run without review); Codex has no spending cap, so the \
                             limit is {}s per session",
                            paths.len(),
                            timeout.as_secs()
                        ),
                    )?;
                    let opts = xt::Options {
                        codex,
                        model,
                        paths,
                        timeout,
                        exe,
                    };
                    let (model, results) = xt::run(&opts)?;
                    let gap = results.iter().any(|r| {
                        matches!(r.reach, harness_hook_probe::trace::Reach::NotReached(_))
                    });
                    print(
                        format,
                        xt::render_text(&model, &results),
                        serde_json::json!({
                            "harness": "codex",
                            "model": model,
                            "results": results,
                        }),
                    );
                    Ok(if gap {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                _ => anyhow::bail!("trace supports --harness claude-code or codex"),
            }
        }
        Command::Tracer { log } => {
            harness_hook_probe::trace::run_tracer(&log);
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
            let harnesses = target.harnesses()?;
            let isolate = !no_isolate;
            if isolate {
                if let Err(why) = run::check_isolation() {
                    eprintln!("harness-hook-probe: the sandbox can't start: {why}");
                    eprintln!("Rerun with --no-isolate to run hooks without it.");
                    return Ok(ExitCode::from(2));
                }
            }
            let project = target.project()?;
            let selected = select_probes(&category)?;
            let mut runs = Vec::new();
            for harness in harnesses {
                let hooks: Vec<Hook> = match &hook_command {
                    Some(cmd) => vec![Hook {
                        event: "PreToolUse".into(),
                        matcher: matcher.clone(),
                        if_rule: None,
                        handler: Handler::Command(cmd.clone()),
                        timeout: None,
                        on_failure_block: false,
                        scope: Scope::Cli,
                        source: PathBuf::from("--hook-command"),
                        status: HookStatus::Active,
                        env: harness.hook_env(&project),
                    }],
                    None => target.discover(harness)?.1.hooks,
                };
                let (probes, skipped): (Vec<Probe>, Vec<Probe>) = selected
                    .iter()
                    .cloned()
                    .partition(|p| harness.tool_name(p.tool).is_some());
                let opts = ProbeOptions {
                    harness,
                    project: project.clone(),
                    isolate,
                    timeout,
                };
                let results = probe::run_probes(&hooks, &probes, &opts)?;
                runs.push(report::Run {
                    harness,
                    hooks,
                    results,
                    skipped,
                });
            }
            if let [run] = runs.as_slice() {
                print(
                    format,
                    report::probe_text(
                        run.harness,
                        &run.hooks,
                        &run.results,
                        &run.skipped,
                        all,
                        isolate,
                    ),
                    report::probe_json(
                        run.harness,
                        &run.hooks,
                        &run.results,
                        &run.skipped,
                        isolate,
                    ),
                );
            } else {
                print(
                    format,
                    report::compare_text(&runs, all, isolate),
                    report::compare_json(&runs, isolate),
                );
            }
            let sums: Vec<_> = runs.iter().map(|r| report::summarize(&r.results)).collect();
            Ok(if sums.iter().any(|s| s.got_through + s.unseen > 0) {
                ExitCode::from(1)
            } else if sums.iter().any(|s| s.failed > 0) {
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
