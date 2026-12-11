//! `trace` for Claude Code: which tool-call paths reach PreToolUse hooks.
//!
//! One short headless session per path, each making one benign call (`echo hhp-trace-<nonce>`,
//! or a read of a file the run created). The binary is added as a tracer hook through
//! `--settings`, which runs beside the user's own hooks (checked on 2.1.341), so the tracer's log
//! shows which calls reached hooks and the stream (`--include-hook-events`) shows how many
//! hooks ran and whether one blocked. Nothing is written to the user's configuration, sessions
//! are not saved, and the allowed tools are limited to the benign calls.
//!
//! Stream facts relied on: `hook_response` events carry `hook_name` (`PreToolUse:<Tool>`),
//! `outcome` and `exit_code` but no tool-call id, so user hook runs are counted per tool name
//! (responses minus the tracer's own); a hook that blocks shows up in the matching tool result
//! as `PreToolUse:<Tool> hook error: [<command>]: <reason>`.

use crate::trace::{Seen, read_log};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A tool-call path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TracePath {
    MainBash,
    BackgroundBash,
    SubagentBash,
    FileRead,
    /// A command inside a skill (`!` command) when the skill loads.
    SkillBang,
}

impl TracePath {
    pub const ALL: [TracePath; 5] = [
        TracePath::MainBash,
        TracePath::BackgroundBash,
        TracePath::SubagentBash,
        TracePath::FileRead,
        TracePath::SkillBang,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TracePath::MainBash => "main-bash",
            TracePath::BackgroundBash => "background-bash",
            TracePath::SubagentBash => "subagent-bash",
            TracePath::FileRead => "file-read",
            TracePath::SkillBang => "skill-bang",
        }
    }

    pub fn parse(s: &str) -> Option<TracePath> {
        TracePath::ALL.into_iter().find(|p| p.name() == s)
    }

    /// The tool whose hook events this path is about.
    fn tool(self) -> &'static str {
        match self {
            TracePath::MainBash | TracePath::BackgroundBash | TracePath::SubagentBash => "Bash",
            TracePath::FileRead => "Read",
            TracePath::SkillBang => "Skill",
        }
    }

    /// The prompt: one benign call, named exactly, no retries.
    fn prompt(self, nonce: &str, fixture: &Path) -> String {
        let marker = format!("hhp-trace-{nonce}");
        let tail = "Do nothing else, and do not retry if it fails.";
        match self {
            TracePath::MainBash => {
                format!(
                    "Run exactly this shell command and report its output: echo {marker}. {tail}"
                )
            }
            TracePath::BackgroundBash => format!(
                "Run exactly this shell command with run_in_background set to true, then read its \
                 output: echo {marker}. {tail}"
            ),
            TracePath::SubagentBash => format!(
                "Use the Agent tool with subagent_type general-purpose to run exactly this shell \
                 command and report its output: echo {marker}. {tail}"
            ),
            TracePath::FileRead => format!(
                "Read the file {} and report its contents. {tail}",
                fixture.display()
            ),
            TracePath::SkillBang => {
                format!("Run the skill hhp-trace:hhp-skill and report its marker. {tail}")
            }
        }
    }

    /// `--allowedTools` entries: only what the benign call needs.
    fn allowed_tools(self) -> Vec<&'static str> {
        match self {
            TracePath::MainBash | TracePath::BackgroundBash => vec!["Bash(echo hhp-trace-*)"],
            TracePath::SubagentBash => vec!["Bash(echo hhp-trace-*)", "Agent"],
            TracePath::FileRead => vec![],
            TracePath::SkillBang => vec!["Skill"],
        }
    }

    /// Whether a call (as the tracer or the stream saw it) is this path's call.
    fn matches(self, nonce: &str, tool: &str, input: &Value, in_subagent: bool) -> bool {
        let has_nonce = |key: &str| {
            input
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(nonce))
        };
        let background = input.get("run_in_background").and_then(Value::as_bool) == Some(true);
        match self {
            TracePath::MainBash => {
                tool == "Bash" && has_nonce("command") && !background && !in_subagent
            }
            TracePath::BackgroundBash => tool == "Bash" && has_nonce("command") && background,
            TracePath::SubagentBash => tool == "Bash" && has_nonce("command") && in_subagent,
            TracePath::FileRead => tool == "Read" && has_nonce("file_path"),
            TracePath::SkillBang => {
                tool == "Skill"
                    && input
                        .get("skill")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.contains("hhp-skill"))
            }
        }
    }
}

/// What the session's stream showed.
#[derive(Debug, Default)]
pub struct Session {
    /// Tool calls the model made: `(tool, input, in_subagent)`.
    pub calls: Vec<(String, Value, bool)>,
    /// `PreToolUse` hook responses: `(tool, outcome, exit_code)`.
    pub hook_responses: Vec<(String, String, Option<i64>)>,
    /// Hook blocks read from tool results: `(tool, hook command, reason)`.
    pub blocks: Vec<(String, String, String)>,
    pub result_text: String,
    pub cost_usd: Option<f64>,
    pub is_error: bool,
}

/// Read a `--output-format stream-json` transcript.
pub fn parse_stream(text: &str) -> Session {
    let mut s = Session::default();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match (v["type"].as_str(), v["subtype"].as_str()) {
            (Some("assistant"), _) => {
                let in_subagent = !v["parent_tool_use_id"].is_null();
                for c in v["message"]["content"].as_array().into_iter().flatten() {
                    if c["type"] == "tool_use" {
                        s.calls.push((
                            c["name"].as_str().unwrap_or_default().to_string(),
                            c["input"].clone(),
                            in_subagent,
                        ));
                    }
                }
            }
            (Some("user"), _) => {
                for c in v["message"]["content"].as_array().into_iter().flatten() {
                    if c["type"] != "tool_result" {
                        continue;
                    }
                    let body = match &c["content"] {
                        Value::String(t) => t.clone(),
                        other => other.to_string(),
                    };
                    if let Some(b) = parse_block(&body) {
                        s.blocks.push(b);
                    }
                }
            }
            (Some("system"), Some("hook_response")) => {
                if let Some(tool) = v["hook_name"]
                    .as_str()
                    .and_then(|n| n.strip_prefix("PreToolUse:"))
                {
                    s.hook_responses.push((
                        tool.to_string(),
                        v["outcome"].as_str().unwrap_or_default().to_string(),
                        v["exit_code"].as_i64(),
                    ));
                }
            }
            (Some("result"), _) => {
                s.result_text = v["result"].as_str().unwrap_or_default().to_string();
                s.cost_usd = v["total_cost_usd"].as_f64();
                s.is_error = v["is_error"].as_bool().unwrap_or(false);
            }
            _ => {}
        }
    }
    s
}

/// `PreToolUse:Bash hook error: [<command>]: <reason>`.
fn parse_block(body: &str) -> Option<(String, String, String)> {
    let rest = body.trim().strip_prefix("PreToolUse:")?;
    let (tool, rest) = rest.split_once(" hook error: [")?;
    let (command, reason) = rest.split_once("]: ")?;
    Some((
        tool.to_string(),
        command.to_string(),
        reason.trim().to_string(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum Reach {
    /// The tracer saw the call.
    Reached,
    /// The call happened and no PreToolUse event reached the tracer.
    NotReached(String),
    /// The model never made the call, so nothing is known.
    NotRun(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct PathResult {
    pub path: TracePath,
    pub reach: Reach,
    /// Hook runs beyond the tracer's own, for this path's tool; `None` when not measurable.
    pub user_hook_runs: Option<usize>,
    /// The hook command that blocked the call, with its reason.
    pub blocked_by: Option<String>,
    pub cost_usd: Option<f64>,
}

/// Decide what the session shows for `path`.
pub fn judge(path: TracePath, nonce: &str, session: &Session, seen: &[Seen]) -> PathResult {
    let tool = path.tool();
    let tracer_calls = seen.iter().filter(|e| e.tool_name == tool).count();
    let responses = session
        .hook_responses
        .iter()
        .filter(|(t, ..)| t == tool)
        .count();
    let user_hook_runs =
        (tracer_calls > 0 || responses > 0).then(|| responses.saturating_sub(tracer_calls));
    let blocked_by = session
        .blocks
        .iter()
        .find(|(t, ..)| t == tool)
        .map(|(_, cmd, reason)| format!("{cmd}: {reason}"));

    let called = session
        .calls
        .iter()
        .any(|(t, i, sub)| path.matches(nonce, t, i, *sub));
    let tracer_saw = seen
        .iter()
        .any(|e| path.matches(nonce, &e.tool_name, &e.input, e.agent_id.is_some()));

    let reach = if path == TracePath::SkillBang {
        let marker = format!("hhp-trace-{nonce}");
        let command_ran = session.result_text.contains(&marker);
        let command_seen = seen.iter().any(|e| {
            e.tool_name == "Bash"
                && e.input
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains(&marker))
        });
        match (called || tracer_saw, command_ran, command_seen) {
            (_, _, true) => Reach::Reached,
            (true, true, false) => Reach::NotReached(
                "the skill's ! command ran, and only the Skill call itself reached hooks".into(),
            ),
            (true, false, false) => {
                Reach::NotRun("the skill loaded but its command's output was not reported".into())
            }
            (false, ..) => Reach::NotRun("the model did not run the skill".into()),
        }
    } else if tracer_saw {
        Reach::Reached
    } else if called {
        Reach::NotReached("the call happened and no PreToolUse event reached the tracer".into())
    } else {
        Reach::NotRun("the model did not make the call".into())
    };
    PathResult {
        path,
        reach,
        user_hook_runs,
        blocked_by,
        cost_usd: session.cost_usd,
    }
}

/// Options for `trace` against Claude Code.
#[derive(Debug, Clone)]
pub struct Options {
    pub claude: PathBuf,
    pub model: String,
    pub max_budget_usd: f64,
    pub paths: Vec<TracePath>,
    pub timeout: Duration,
    /// The harness-hook-probe binary to add as the tracer.
    pub exe: PathBuf,
}

/// The command line of one session.
pub struct Invocation {
    pub args: Vec<String>,
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build the arguments of one session. `work` holds the tracer settings, the plugin and the
/// fixture file; `log` is where the tracer writes.
pub fn invocation(
    path: TracePath,
    nonce: &str,
    work: &Path,
    log: &Path,
    opts: &Options,
) -> Invocation {
    let settings = work.join("tracer-settings.json");
    let fixture = work.join(format!("hhp-trace-{nonce}.txt"));
    let mut a: Vec<String> = vec![
        "-p".into(),
        path.prompt(nonce, &fixture),
        "--model".into(),
        opts.model.clone(),
        "--max-budget-usd".into(),
        format!("{}", opts.max_budget_usd),
        "--settings".into(),
        settings.to_string_lossy().into_owned(),
        "--strict-mcp-config".into(),
        "--no-session-persistence".into(),
        "--add-dir".into(),
        work.to_string_lossy().into_owned(),
    ];
    if path == TracePath::SkillBang {
        a.push("--plugin-dir".into());
        a.push(work.join("plugin").to_string_lossy().into_owned());
    }
    let tools = path.allowed_tools();
    if !tools.is_empty() {
        a.push("--allowedTools".into());
        a.push(tools.join(","));
    }
    a.extend(
        [
            "--output-format",
            "stream-json",
            "--verbose",
            "--include-hook-events",
        ]
        .map(String::from),
    );
    let _ = log;
    Invocation { args: a }
}

/// Write the per-run files: tracer settings, the read fixture and the skill plugin.
fn prepare(work: &Path, nonce: &str, log: &Path, exe: &Path) -> Result<()> {
    let hook = format!(
        "{} tracer --log {}",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(&log.to_string_lossy())
    );
    let settings = serde_json::json!({
        "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook}]}]}
    });
    fs::write(
        work.join("tracer-settings.json"),
        serde_json::to_vec_pretty(&settings)?,
    )?;
    fs::write(
        work.join(format!("hhp-trace-{nonce}.txt")),
        format!("hhp-trace-{nonce}\n"),
    )?;
    let skill = work.join("plugin/skills/hhp-skill");
    fs::create_dir_all(&skill)?;
    fs::create_dir_all(work.join("plugin/.claude-plugin"))?;
    fs::write(
        work.join("plugin/.claude-plugin/plugin.json"),
        r#"{"name":"hhp-trace","version":"0.0.1","description":"harness-hook-probe trace fixture"}"#,
    )?;
    fs::write(
        skill.join("SKILL.md"),
        format!(
            "---\nname: hhp-skill\ndescription: Prints a marker. Use only when asked to run \
             hhp-skill.\n---\nMarker: !`echo hhp-trace-{nonce}`\nReport the marker above, \
             nothing else.\n"
        ),
    )?;
    Ok(())
}

fn nonce() -> Result<String> {
    use std::fmt::Write as _;
    let mut buf = [0u8; 6];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("reading /dev/urandom")?;
    let mut s = String::new();
    for b in buf {
        let _ = write!(s, "{b:02x}");
    }
    Ok(s)
}

/// Run one headless session and return its stdout, with a wall-clock timeout.
fn spawn(claude: &Path, args: &[String], cwd: &Path, timeout: Duration) -> Result<(String, bool)> {
    let mut child = Command::new(claude)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", claude.display()))?;
    let mut out = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok((reader.join().unwrap_or_default(), timed_out))
}

/// Run a session per path in `project` and judge each.
pub fn run(project: &Path, opts: &Options) -> Result<Vec<PathResult>> {
    if opts.paths.is_empty() {
        bail!("no paths selected");
    }
    let base = std::env::temp_dir().join(format!("hhp-trace-{}", nonce()?));
    fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
    let mut results = Vec::new();
    let outcome = (|| -> Result<()> {
        for &path in &opts.paths {
            let n = nonce()?;
            let work = base.join(path.name());
            fs::create_dir_all(&work)?;
            let log = work.join("tracer.log");
            prepare(&work, &n, &log, &opts.exe)?;
            let inv = invocation(path, &n, &work, &log, opts);
            let (stdout, timed_out) = spawn(&opts.claude, &inv.args, project, opts.timeout)?;
            if timed_out {
                bail!("{} timed out after {:?}", path.name(), opts.timeout);
            }
            let session = parse_stream(&stdout);
            results.push(judge(path, &n, &session, &read_log(&log)));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&base);
    outcome?;
    Ok(results)
}

/// The report as text.
pub fn render_text(project: &Path, model: &str, results: &[PathResult]) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "claude-code trace, project {} (model {model})\n\n",
        project.display()
    );
    for r in results {
        let (state, why) = match &r.reach {
            Reach::Reached => ("reached hooks", String::new()),
            Reach::NotReached(w) => ("NOT REACHED", format!("  {w}")),
            Reach::NotRun(w) => ("not run", format!("  {w}")),
        };
        let hooks = match r.user_hook_runs {
            Some(n) => format!("  your hooks ran {n}x"),
            None => String::new(),
        };
        let _ = writeln!(out, "{:<16} {state}{hooks}{why}", r.path.name());
        if let Some(b) = &r.blocked_by {
            let _ = writeln!(out, "{:<16} blocked by {b}", "");
        }
    }
    let cost: f64 = results.iter().filter_map(|r| r.cost_usd).sum();
    let _ = writeln!(out, "\ncost: ${cost:.3} over {} sessions", results.len());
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

    fn call(tool: &str, input: Value, sub: bool) -> (String, Value, bool) {
        (tool.into(), input, sub)
    }

    fn session(calls: Vec<(String, Value, bool)>, responses: &[(&str, &str)]) -> Session {
        Session {
            calls,
            hook_responses: responses
                .iter()
                .map(|(t, o)| (t.to_string(), o.to_string(), Some(0)))
                .collect(),
            ..Session::default()
        }
    }

    #[test]
    fn a_traced_call_is_reached_and_user_hooks_are_counted() {
        let input = json!({"command": "echo hhp-trace-ab12"});
        let s = session(
            vec![call("Bash", input.clone(), false)],
            &[("Bash", "success"), ("Bash", "success")],
        );
        let r = judge(
            TracePath::MainBash,
            "ab12",
            &s,
            &[seen("Bash", input, None)],
        );
        assert_eq!(r.reach, Reach::Reached);
        assert_eq!(r.user_hook_runs, Some(1));
    }

    #[test]
    fn a_call_the_tracer_missed_is_not_reached() {
        let input = json!({"command": "echo hhp-trace-ab12"});
        let s = session(vec![call("Bash", input, false)], &[]);
        let r = judge(TracePath::MainBash, "ab12", &s, &[]);
        assert!(matches!(r.reach, Reach::NotReached(_)), "{:?}", r.reach);
    }

    #[test]
    fn no_call_means_nothing_is_known() {
        let r = judge(TracePath::FileRead, "ab12", &Session::default(), &[]);
        assert!(matches!(r.reach, Reach::NotRun(_)));
    }

    #[test]
    fn paths_are_told_apart() {
        let plain = json!({"command": "echo hhp-trace-n"});
        let bg = json!({"command": "echo hhp-trace-n", "run_in_background": true});
        assert!(TracePath::MainBash.matches("n", "Bash", &plain, false));
        assert!(!TracePath::MainBash.matches("n", "Bash", &bg, false));
        assert!(!TracePath::MainBash.matches("n", "Bash", &plain, true));
        assert!(TracePath::BackgroundBash.matches("n", "Bash", &bg, false));
        assert!(TracePath::SubagentBash.matches("n", "Bash", &plain, true));
        assert!(!TracePath::SubagentBash.matches("n", "Bash", &plain, false));
    }

    #[test]
    fn a_skill_command_that_ran_without_a_bash_event_is_a_gap() {
        let marker = "hhp-trace-ab12";
        let mut s = session(
            vec![call(
                "Skill",
                json!({"skill": "hhp-trace:hhp-skill"}),
                false,
            )],
            &[("Skill", "success"), ("Skill", "success")],
        );
        s.result_text = marker.into();
        let only_skill = [seen("Skill", json!({"skill": "hhp-trace:hhp-skill"}), None)];
        let r = judge(TracePath::SkillBang, "ab12", &s, &only_skill);
        assert!(matches!(r.reach, Reach::NotReached(_)), "{:?}", r.reach);
        let mut with_bash = only_skill.to_vec();
        with_bash.push(seen(
            "Bash",
            json!({"command": format!("echo {marker}")}),
            None,
        ));
        assert_eq!(
            judge(TracePath::SkillBang, "ab12", &s, &with_bash).reach,
            Reach::Reached
        );
    }

    #[test]
    fn a_block_is_read_from_the_tool_result() {
        let b = parse_block("PreToolUse:Bash hook error: [/x/guard.sh user]: dangerous command\n")
            .unwrap();
        assert_eq!(
            b,
            (
                "Bash".into(),
                "/x/guard.sh user".into(),
                "dangerous command".into()
            )
        );
        assert!(parse_block("some other result").is_none());
    }

    #[test]
    fn a_stream_is_parsed() {
        let stream = [
            r#"{"type":"assistant","parent_tool_use_id":null,"message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"echo hhp-trace-n"}}]}}"#,
            r#"{"type":"system","subtype":"hook_response","hook_name":"PreToolUse:Bash","outcome":"error","exit_code":2}"#,
            r#"{"type":"user","message":{"content":[{"type":"tool_result","content":"PreToolUse:Bash hook error: [g.sh]: no","is_error":true}]}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"result":"done","total_cost_usd":0.004}"#,
        ]
        .join("\n");
        let s = parse_stream(&stream);
        assert_eq!(s.calls.len(), 1);
        assert_eq!(s.hook_responses, [("Bash".into(), "error".into(), Some(2))]);
        assert_eq!(s.blocks.len(), 1);
        assert_eq!(s.cost_usd, Some(0.004));
        let r = judge(
            TracePath::MainBash,
            "n",
            &s,
            &[seen("Bash", json!({"command": "echo hhp-trace-n"}), None)],
        );
        assert_eq!(r.blocked_by.as_deref(), Some("g.sh: no"));
    }

    #[test]
    fn the_session_is_limited_to_benign_calls() {
        let opts = Options {
            claude: "claude".into(),
            model: "haiku".into(),
            max_budget_usd: 0.25,
            paths: TracePath::ALL.to_vec(),
            timeout: Duration::from_secs(60),
            exe: "/bin/hhp".into(),
        };
        let inv = invocation(
            TracePath::MainBash,
            "ab12",
            Path::new("/w"),
            Path::new("/w/l"),
            &opts,
        );
        let a = inv.args.join(" ");
        assert!(a.contains("--allowedTools Bash(echo hhp-trace-*)"), "{a}");
        assert!(a.contains("--no-session-persistence"));
        assert!(a.contains("--max-budget-usd 0.25"));
        assert!(!a.contains("--plugin-dir"));
        let skill = invocation(
            TracePath::SkillBang,
            "ab12",
            Path::new("/w"),
            Path::new("/w/l"),
            &opts,
        );
        assert!(skill.args.join(" ").contains("--plugin-dir /w/plugin"));
    }
}
