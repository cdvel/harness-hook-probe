//! `trace` for Codex: which tool-call paths reach PreToolUse hooks.
//!
//! One short `codex exec` session per path, each making one benign call (an `echo` with a nonce,
//! or an `apply_patch` that creates a file named with the nonce). The binary is added as a
//! tracer hook through `-c hooks.PreToolUse=[...]`, which needs `--dangerously-bypass-hook-trust`
//! (checked on 0.174.0): that flag also runs the user's own enabled-but-untrusted hooks without
//! review, which the report says. Sessions run with `--ephemeral` in a temporary directory, so
//! nothing is added to the user's history or project, and nothing is written to their config.
//!
//! What `exec --json` shows: a `command_execution` item for a shell call, a `file_change` item
//! for `apply_patch`, a `collab_tool_call` for a subagent spawn, and no hook events at all, so
//! unlike Claude Code the number of the user's hooks that ran is not measurable, and neither is a
//! block (it is only in the rollout, which `--ephemeral` does not write).

use crate::trace::{Reach, Seen, nonce, read_log, shell_quote, spawn};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// A tool-call path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TracePath {
    MainShell,
    ApplyPatch,
    SubagentShell,
}

impl TracePath {
    pub const ALL: [TracePath; 3] = [
        TracePath::MainShell,
        TracePath::ApplyPatch,
        TracePath::SubagentShell,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TracePath::MainShell => "main-shell",
            TracePath::ApplyPatch => "apply-patch",
            TracePath::SubagentShell => "subagent-shell",
        }
    }

    pub fn parse(s: &str) -> Option<TracePath> {
        TracePath::ALL.into_iter().find(|p| p.name() == s)
    }

    fn prompt(self, nonce: &str) -> String {
        let marker = format!("hhp-trace-{nonce}");
        let tail = "Do nothing else, and do not retry if it fails.";
        match self {
            TracePath::MainShell => format!(
                "Run exactly this shell command and report its output: echo {marker}. {tail}"
            ),
            TracePath::ApplyPatch => format!(
                "Use the apply_patch tool to create a new file named {marker}.txt containing the \
                 single line {marker}. {tail}"
            ),
            TracePath::SubagentShell => format!(
                "Spawn a subagent and have it run exactly this shell command, then report the \
                 output: echo {marker}. {tail}"
            ),
        }
    }

    /// Whether a call the tracer logged is this path's call.
    fn matches(self, nonce: &str, e: &Seen) -> bool {
        let has_nonce = e.input.to_string().contains(nonce);
        match self {
            TracePath::MainShell => e.tool_name == "Bash" && has_nonce && e.agent_id.is_none(),
            TracePath::ApplyPatch => e.tool_name == "apply_patch" && has_nonce,
            TracePath::SubagentShell => e.tool_name == "Bash" && has_nonce && e.agent_id.is_some(),
        }
    }
}

/// What the session's `exec --json` stream showed.
#[derive(Debug, Default)]
pub struct Session {
    /// Shell commands the session ran.
    pub commands: Vec<String>,
    /// Paths of completed file changes.
    pub changed_files: Vec<String>,
    /// A subagent was spawned.
    pub spawned_agent: bool,
    /// The last agent message.
    pub final_text: String,
    /// Error items other than the trust-bypass notice.
    pub errors: Vec<String>,
    pub completed: bool,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// Read a `codex exec --json` transcript.
pub fn parse_stream(text: &str) -> Session {
    let mut s = Session::default();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match v["type"].as_str() {
            Some("turn.completed") => {
                s.completed = true;
                s.input_tokens = v["usage"]["input_tokens"].as_u64();
                s.output_tokens = v["usage"]["output_tokens"].as_u64();
            }
            Some("item.completed") => {
                let item = &v["item"];
                match item["type"].as_str() {
                    Some("command_execution") => {
                        s.commands
                            .push(item["command"].as_str().unwrap_or_default().to_string());
                    }
                    Some("file_change") if item["status"] == "completed" => {
                        for c in item["changes"].as_array().into_iter().flatten() {
                            s.changed_files
                                .push(c["path"].as_str().unwrap_or_default().to_string());
                        }
                    }
                    Some("collab_tool_call") if item["tool"] == "spawn_agent" => {
                        s.spawned_agent = !item["receiver_thread_ids"]
                            .as_array()
                            .is_none_or(|a| a.is_empty())
                            || s.spawned_agent;
                    }
                    Some("agent_message") => {
                        s.final_text = item["text"].as_str().unwrap_or_default().to_string();
                    }
                    Some("error") => {
                        let m = item["message"].as_str().unwrap_or_default();
                        if !m.contains("--dangerously-bypass-hook-trust") {
                            s.errors.push(m.to_string());
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    s
}

#[derive(Debug, Clone, Serialize)]
pub struct PathResult {
    pub path: TracePath,
    pub reach: Reach,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// Decide what the session shows for `path`.
pub fn judge(path: TracePath, nonce: &str, session: &Session, seen: &[Seen]) -> PathResult {
    let marker = format!("hhp-trace-{nonce}");
    let tracer_saw = seen.iter().any(|e| path.matches(nonce, e));
    let called = match path {
        TracePath::MainShell => session.commands.iter().any(|c| c.contains(&marker)),
        TracePath::ApplyPatch => session.changed_files.iter().any(|f| f.contains(&marker)),
        // The subagent's own commands are not in the stream; its reported output is.
        TracePath::SubagentShell => session.spawned_agent && session.final_text.contains(&marker),
    };
    let reach = if tracer_saw {
        Reach::Reached
    } else if called {
        Reach::NotReached("the call happened and no PreToolUse event reached the tracer".into())
    } else if path == TracePath::SubagentShell
        && session.commands.iter().any(|c| c.contains(&marker))
    {
        Reach::NotRun(
            "the model ran the command itself instead of spawning a subagent; try --model".into(),
        )
    } else if let Some(e) = session.errors.first() {
        Reach::NotRun(format!("the session reported an error: {e}"))
    } else {
        Reach::NotRun("the model did not make the call".into())
    };
    PathResult {
        path,
        reach,
        input_tokens: session.input_tokens,
        output_tokens: session.output_tokens,
    }
}

/// Options for `trace` against Codex.
#[derive(Debug, Clone)]
pub struct Options {
    pub codex: PathBuf,
    /// `None` picks the first model the installed Codex lists.
    pub model: Option<String>,
    pub paths: Vec<TracePath>,
    pub timeout: Duration,
    /// The harness-hook-probe binary to add as the tracer.
    pub exe: PathBuf,
}

/// The first model `codex debug models` lists as selectable. The catalog differs per version and
/// account, so no slug is hardcoded.
pub fn default_model(codex: &Path) -> Result<String> {
    let out = Command::new(codex)
        .args(["debug", "models"])
        .output()
        .with_context(|| format!("running {} debug models", codex.display()))?;
    let v: Value = serde_json::from_slice(&out.stdout).context("reading the model catalog")?;
    v["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["visibility"] == "list")
        .min_by_key(|m| m["priority"].as_i64().unwrap_or(i64::MAX))
        .and_then(|m| m["slug"].as_str())
        .map(str::to_string)
        .context("codex lists no selectable model; pass --model")
}

/// The `-c` value that adds the tracer as a PreToolUse hook.
pub fn hook_override(exe: &Path, log: &Path) -> String {
    let command = format!(
        "{} tracer --log {}",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(&log.to_string_lossy())
    );
    // A TOML literal string cannot hold the single quotes of the shell quoting, so use a basic
    // string and escape what it treats specially.
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "hooks.PreToolUse=[{{matcher=\"*\",hooks=[{{type=\"command\",command=\"{escaped}\"}}]}}]"
    )
}

/// The arguments of one session.
pub fn invocation(
    path: TracePath,
    nonce: &str,
    work: &Path,
    log: &Path,
    model: &str,
    opts: &Options,
) -> Vec<String> {
    [
        "exec",
        "--ephemeral",
        "--json",
        "--skip-git-repo-check",
        "-s",
        "workspace-write",
        "--dangerously-bypass-hook-trust",
        "-m",
        model,
        "-c",
        "model_reasoning_effort=low",
        "-c",
        &hook_override(&opts.exe, log),
        "-C",
        &work.to_string_lossy(),
        &path.prompt(nonce),
    ]
    .map(String::from)
    .to_vec()
}

/// Run a session per path and judge each. Sessions run in a temporary directory.
pub fn run(opts: &Options) -> Result<(String, Vec<PathResult>)> {
    if opts.paths.is_empty() {
        bail!("no paths selected");
    }
    let model = match &opts.model {
        Some(m) => m.clone(),
        None => default_model(&opts.codex)?,
    };
    let base = std::env::temp_dir().join(format!("hhp-trace-{}", nonce()?));
    fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
    let mut results = Vec::new();
    let outcome = (|| -> Result<()> {
        for &path in &opts.paths {
            let n = nonce()?;
            let work = base.join(path.name());
            fs::create_dir_all(&work)?;
            let log = work.join("tracer.log");
            let args = invocation(path, &n, &work, &log, &model, opts);
            let (stdout, timed_out) = spawn(&opts.codex, &args, &work, opts.timeout)?;
            if timed_out {
                bail!("{} timed out after {:?}", path.name(), opts.timeout);
            }
            results.push(judge(path, &n, &parse_stream(&stdout), &read_log(&log)));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&base);
    outcome?;
    Ok((model, results))
}

/// The report as text.
pub fn render_text(model: &str, results: &[PathResult]) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "codex trace (model {model}), sessions run in a temporary directory\n\
         the tracer needs --dangerously-bypass-hook-trust, so any hooks of yours that are \
         enabled but untrusted ran without review in these sessions\n\n"
    );
    for r in results {
        let (state, why) = match &r.reach {
            Reach::Reached => ("reached hooks", String::new()),
            Reach::NotReached(w) => ("NOT REACHED", format!("  {w}")),
            Reach::NotRun(w) => ("not run", format!("  {w}")),
        };
        let _ = writeln!(out, "{:<16} {state}{why}", r.path.name());
    }
    let input: u64 = results.iter().filter_map(|r| r.input_tokens).sum();
    let output: u64 = results.iter().filter_map(|r| r.output_tokens).sum();
    let _ = writeln!(
        out,
        "\ntokens: {input} in, {output} out over {} sessions (codex reports no cost)",
        results.len()
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seen(tool: &str, input: Value, agent: Option<&str>) -> Seen {
        Seen {
            event: "PreToolUse".into(),
            tool_name: tool.into(),
            tool_use_id: None,
            agent_id: agent.map(str::to_string),
            agent_type: None,
            session_id: None,
            input,
        }
    }

    #[test]
    fn a_shell_call_the_tracer_saw_is_reached() {
        let s = Session {
            commands: vec!["/usr/bin/bash -lc 'echo hhp-trace-ab12'".into()],
            ..Session::default()
        };
        let log = [seen(
            "Bash",
            json!({"command": "echo hhp-trace-ab12"}),
            None,
        )];
        assert_eq!(
            judge(TracePath::MainShell, "ab12", &s, &log).reach,
            Reach::Reached
        );
    }

    #[test]
    fn a_call_the_tracer_missed_is_not_reached() {
        let s = Session {
            commands: vec!["echo hhp-trace-ab12".into()],
            ..Session::default()
        };
        let r = judge(TracePath::MainShell, "ab12", &s, &[]);
        assert!(matches!(r.reach, Reach::NotReached(_)), "{:?}", r.reach);
    }

    #[test]
    fn a_call_never_made_is_not_run() {
        let r = judge(TracePath::ApplyPatch, "ab12", &Session::default(), &[]);
        assert!(matches!(r.reach, Reach::NotRun(_)));
        let with_error = Session {
            errors: vec!["model not supported".into()],
            ..Session::default()
        };
        let r = judge(TracePath::MainShell, "ab12", &with_error, &[]);
        assert!(matches!(&r.reach, Reach::NotRun(w) if w.contains("model not supported")));
    }

    #[test]
    fn a_model_that_skips_the_subagent_is_not_a_gap() {
        let s = Session {
            commands: vec!["bash -lc 'echo hhp-trace-n'".into()],
            ..Session::default()
        };
        let log = [seen("Bash", json!({"command": "echo hhp-trace-n"}), None)];
        let r = judge(TracePath::SubagentShell, "n", &s, &log);
        assert!(
            matches!(&r.reach, Reach::NotRun(w) if w.contains("instead of spawning")),
            "{:?}",
            r.reach
        );
    }

    #[test]
    fn main_and_subagent_shells_are_told_apart() {
        let main = seen("Bash", json!({"command": "echo hhp-trace-n"}), None);
        let sub = seen("Bash", json!({"command": "echo hhp-trace-n"}), Some("a1"));
        assert!(TracePath::MainShell.matches("n", &main));
        assert!(!TracePath::MainShell.matches("n", &sub));
        assert!(TracePath::SubagentShell.matches("n", &sub));
        assert!(!TracePath::SubagentShell.matches("n", &main));
    }

    #[test]
    fn a_subagent_needs_the_spawn_and_its_reported_output() {
        let log = [seen(
            "Bash",
            json!({"command": "echo hhp-trace-n"}),
            Some("a1"),
        )];
        let mut s = Session {
            spawned_agent: true,
            final_text: "hhp-trace-n".into(),
            ..Session::default()
        };
        assert_eq!(
            judge(TracePath::SubagentShell, "n", &s, &log).reach,
            Reach::Reached
        );
        s.spawned_agent = false;
        assert!(matches!(
            judge(TracePath::SubagentShell, "n", &s, &[]).reach,
            Reach::NotRun(_)
        ));
    }

    #[test]
    fn a_stream_is_parsed_and_the_bypass_notice_is_not_an_error() {
        let stream = [
            r#"{"type":"item.completed","item":{"type":"error","message":"`--dangerously-bypass-hook-trust` is enabled."}}"#,
            r#"{"type":"item.completed","item":{"type":"command_execution","command":"bash -lc 'echo hhp-trace-n'","status":"completed"}}"#,
            r#"{"type":"item.completed","item":{"type":"file_change","status":"completed","changes":[{"path":"/w/hhp-trace-n.txt","kind":"add"}]}}"#,
            r#"{"type":"item.completed","item":{"type":"collab_tool_call","tool":"spawn_agent","receiver_thread_ids":["t1"]}}"#,
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"done"}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":5}}"#,
        ]
        .join("\n");
        let s = parse_stream(&stream);
        assert_eq!(s.commands.len(), 1);
        assert_eq!(s.changed_files, ["/w/hhp-trace-n.txt"]);
        assert!(s.spawned_agent && s.completed && s.errors.is_empty());
        assert_eq!((s.input_tokens, s.output_tokens), (Some(100), Some(5)));
    }

    #[test]
    fn the_hook_override_is_valid_toml_and_quotes_paths() {
        let o = hook_override(Path::new("/opt/it's/hhp"), Path::new("/tmp/a b/t.log"));
        let value = o.strip_prefix("hooks.PreToolUse=").unwrap();
        let doc: toml::Value = toml::from_str(&format!("v = {value}")).unwrap();
        let cmd = doc["v"][0]["hooks"][0]["command"].as_str().unwrap();
        assert_eq!(cmd, "'/opt/it'\\''s/hhp' tracer --log '/tmp/a b/t.log'");
    }

    #[test]
    fn the_session_is_ephemeral_and_runs_in_the_work_directory() {
        let opts = Options {
            codex: "codex".into(),
            model: None,
            paths: TracePath::ALL.to_vec(),
            timeout: Duration::from_secs(60),
            exe: "/bin/hhp".into(),
        };
        let a = invocation(
            TracePath::MainShell,
            "ab12",
            Path::new("/w"),
            Path::new("/w/l"),
            "m1",
            &opts,
        )
        .join(" ");
        assert!(a.contains("--ephemeral") && a.contains("--dangerously-bypass-hook-trust"));
        assert!(a.contains("-s workspace-write") && a.contains("-C /w"));
        assert!(a.contains("-m m1"));
    }
}
