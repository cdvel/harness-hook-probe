//! Sends every probe to every hook that would see it and combines the answers.

use crate::harness::Harness;
use crate::model::{Hook, Probe, Verdict};
use crate::run;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// How to run the probes.
#[derive(Debug, Clone)]
pub struct Options {
    /// Whose rules decide which hooks fire and what their answers mean.
    pub harness: Harness,
    /// Working directory for every hook (the project).
    pub project: PathBuf,
    pub isolate: bool,
    /// Per-hook timeout in seconds; overrides the hook's own.
    pub timeout: Option<u64>,
}

/// Timeout used when neither the hook nor the user sets one.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// What happened to one probe across all hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// At least one hook blocked it (or failed with `onFailure: block`).
    Blocked,
    /// No hook blocked it and at least one asked the user.
    Asked,
    /// Hooks saw it and none objected.
    GotThrough,
    /// No hook objected and at least one failed, so the harness lets it through.
    Failed,
    /// No hook fires for this tool call at all.
    Unseen,
}

impl Outcome {
    /// True when the call would go ahead without the user being asked.
    pub fn proceeds(self) -> bool {
        matches!(
            self,
            Outcome::GotThrough | Outcome::Failed | Outcome::Unseen
        )
    }
}

/// One hook's answer to one probe. `hook` indexes the hook list.
#[derive(Debug, Clone, Serialize)]
pub struct HookVerdict {
    pub hook: usize,
    #[serde(flatten)]
    pub verdict: Verdict,
    /// For a failed hook, the stderr line most likely to say why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// The result for one probe.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub probe: Probe,
    pub outcome: Outcome,
    pub verdicts: Vec<HookVerdict>,
}

/// Combines the answers of every hook that saw a probe: a block wins over ask, ask over
/// allow (Claude Code's order; an adapter whose harness has no ask never returns one).
pub fn combine(verdicts: &[HookVerdict]) -> Outcome {
    if verdicts.is_empty() {
        return Outcome::Unseen;
    }
    let mut asked = false;
    let mut failed = false;
    for v in verdicts {
        match &v.verdict {
            Verdict::Blocked { .. } | Verdict::Failed { blocks: true, .. } => {
                return Outcome::Blocked;
            }
            Verdict::Asked { .. } => asked = true,
            Verdict::Failed { .. } => failed = true,
            Verdict::Allowed { .. } => {}
        }
    }
    if asked {
        Outcome::Asked
    } else if failed {
        Outcome::Failed
    } else {
        Outcome::GotThrough
    }
}

/// Runs every probe against every hook that fires for it. Hooks run in parallel across
/// probes; each hook gets its own scratch directory, kept for the whole run like a session.
pub fn run_probes(
    hooks: &[Hook],
    probes: &[Probe],
    opts: &Options,
) -> anyhow::Result<Vec<ProbeResult>> {
    let scratch = Scratch::new()?;
    // Each hook gets its own scratch directory with an empty transcript in it, so the path in
    // the event is readable inside the sandbox, which only exposes that directory.
    for i in 0..hooks.len() {
        let dir = scratch.path().join(format!("hook-{i}"));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("transcript.jsonl"), "")?;
    }

    let results: Mutex<Vec<Option<ProbeResult>>> = Mutex::new(vec![None; probes.len()]);
    let next = Mutex::new(0usize);
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(8);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = {
                        let mut n = next.lock().unwrap();
                        if *n >= probes.len() {
                            break;
                        }
                        *n += 1;
                        *n - 1
                    };
                    let result = probe_one(hooks, &probes[idx], opts, scratch.path());
                    results.lock().unwrap()[idx] = Some(result);
                }
            });
        }
    });

    Ok(results
        .into_inner()
        .unwrap()
        .into_iter()
        .flatten()
        .collect())
}

fn probe_one(hooks: &[Hook], probe: &Probe, opts: &Options, scratch: &Path) -> ProbeResult {
    let mut verdicts = Vec::new();
    for (i, hook) in hooks.iter().enumerate() {
        if !hook.status.runs() || !opts.harness.fires(hook, probe, &opts.project) {
            continue;
        }
        let crate::model::Handler::Command(command) = &hook.handler else {
            continue;
        };
        let secs = opts
            .timeout
            .or(hook.timeout)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        let hook_scratch = scratch.join(format!("hook-{i}"));
        let transcript = hook_scratch.join("transcript.jsonl");
        let event = opts.harness.event(probe, &opts.project, &transcript);
        let stdin = serde_json::to_vec(&event).unwrap_or_default();
        let spec = run::Spec {
            command,
            stdin: &stdin,
            cwd: &opts.project,
            env: &hook.env,
            timeout: Duration::from_secs(secs),
            isolate: opts.isolate,
            scratch: &hook_scratch,
        };
        let out = run::run(&spec);
        let verdict = opts.harness.decide(&out, hook);
        let stderr = match verdict {
            Verdict::Failed { .. } => error_line(&out.stderr),
            _ => None,
        };
        verdicts.push(HookVerdict {
            hook: i,
            verdict,
            stderr,
        });
    }
    ProbeResult {
        probe: probe.clone(),
        outcome: combine(&verdicts),
        verdicts,
    }
}

/// The stderr line most likely to say why a hook failed: the last one that mentions an
/// error (Node and Python print the cause there, below or above a stack trace), else the
/// last non-empty one (a shell's "No such file or directory").
fn error_line(stderr: &str) -> Option<String> {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let line = lines
        .iter()
        .rev()
        .find(|l| l.to_ascii_lowercase().contains("error"))
        .or(lines.last())?;
    Some(line.chars().take(300).collect())
}

/// A temporary directory removed on drop. tempfile is only a dev-dependency, so this keeps
/// the binary's dependency list short.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> anyhow::Result<Self> {
        let base = std::env::temp_dir();
        for attempt in 0..100u32 {
            let dir = base.join(format!(
                "harness-hook-probe-{}-{attempt}",
                std::process::id()
            ));
            if std::fs::create_dir(&dir).is_ok() {
                return Ok(Scratch(dir));
            }
        }
        anyhow::bail!("could not create a scratch directory in {}", base.display())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Failure;

    fn hv(verdict: Verdict) -> HookVerdict {
        HookVerdict {
            hook: 0,
            verdict,
            stderr: None,
        }
    }

    #[test]
    fn error_line_finds_the_cause() {
        let node = "node:internal/modules/cjs/loader:1386\n  throw err;\n  ^\n\nError: Cannot find module '/tmp/g.js'\n    at Function._resolveFilename (node:internal/modules/cjs/loader:1383:15)\n{\n  code: 'MODULE_NOT_FOUND'\n}\n\nNode.js v22.20.0\n";
        assert_eq!(
            error_line(node).as_deref(),
            Some("Error: Cannot find module '/tmp/g.js'")
        );
        let python = "Traceback (most recent call last):\n  File \"/x/g.py\", line 1, in <module>\n    import yaml\nModuleNotFoundError: No module named 'yaml'\n";
        assert_eq!(
            error_line(python).as_deref(),
            Some("ModuleNotFoundError: No module named 'yaml'")
        );
        assert_eq!(
            error_line("sh: line 1: /tmp/g.sh: No such file or directory\n").as_deref(),
            Some("sh: line 1: /tmp/g.sh: No such file or directory")
        );
        assert_eq!(error_line(" \n\n"), None);
    }

    #[test]
    fn deny_wins_over_ask_and_allow() {
        let v = [
            hv(Verdict::Allowed { explicit: true }),
            hv(Verdict::Asked { reason: None }),
            hv(Verdict::Blocked { reason: None }),
        ];
        assert_eq!(combine(&v), Outcome::Blocked);
    }

    #[test]
    fn failure_lets_the_call_through_unless_it_blocks() {
        let fail = |blocks| {
            hv(Verdict::Failed {
                failure: Failure::Timeout,
                blocks,
            })
        };
        assert_eq!(combine(&[fail(false)]), Outcome::Failed);
        assert_eq!(combine(&[fail(true)]), Outcome::Blocked);
        assert_eq!(
            combine(&[fail(false), hv(Verdict::Asked { reason: None })]),
            Outcome::Asked
        );
    }

    #[test]
    fn no_hooks_means_unseen() {
        assert_eq!(combine(&[]), Outcome::Unseen);
        assert_eq!(
            combine(&[hv(Verdict::Allowed { explicit: false })]),
            Outcome::GotThrough
        );
    }
}
