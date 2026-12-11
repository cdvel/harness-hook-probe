//! The tracer: a PreToolUse hook that records the calls a harness sends to hooks.
//!
//! `trace` adds the binary itself to a headless session as a hook (`harness-hook-probe tracer
//! --log <file>`). It logs each event and allows the call, so the user's own hooks still
//! decide. It never fails a call: any error is swallowed and the exit code is always 0, with
//! nothing on stdout, which every supported harness reads as "no decision".

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest string kept from a tool input, so a log line stays small.
const MAX_INPUT_STRING: usize = 300;

/// One call the tracer saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub event: String,
    pub tool_name: String,
    /// The harness's id for the call; links the log to the session's own stream.
    pub tool_use_id: Option<String>,
    /// Set inside a subagent.
    pub agent_id: Option<String>,
    pub agent_type: Option<String>,
    pub session_id: Option<String>,
    pub input: Value,
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

fn shorten(v: &Value) -> Value {
    match v {
        Value::String(s) if s.chars().count() > MAX_INPUT_STRING => {
            let head: String = s.chars().take(MAX_INPUT_STRING).collect();
            Value::String(format!("{head}..."))
        }
        Value::Array(a) => Value::Array(a.iter().map(shorten).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), shorten(x))).collect()),
        other => other.clone(),
    }
}

/// Parse one hook event (Claude Code or Codex payload shape).
pub fn parse_event(stdin: &str) -> Option<Seen> {
    let v: Value = serde_json::from_str(stdin).ok()?;
    Some(Seen {
        event: text(&v, "hook_event_name").unwrap_or_default(),
        tool_name: text(&v, "tool_name")?,
        tool_use_id: text(&v, "tool_use_id"),
        agent_id: text(&v, "agent_id"),
        agent_type: text(&v, "agent_type"),
        session_id: text(&v, "session_id"),
        input: shorten(v.get("tool_input").unwrap_or(&Value::Null)),
    })
}

/// Append one line for the event to `log`. Does nothing for input that is not a tool event.
pub fn record(stdin: &str, log: &Path) -> std::io::Result<()> {
    let Some(seen) = parse_event(stdin) else {
        return Ok(());
    };
    let mut line = serde_json::to_string(&seen).map_err(std::io::Error::other)?;
    line.push('\n');
    // One write call, so lines from hooks running in parallel do not interleave.
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?
        .write_all(line.as_bytes())
}

/// Read the log back. Lines that do not parse are skipped.
pub fn read_log(log: &Path) -> Vec<Seen> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// What the tracer's log and the session's own output show for one path.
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

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn nonce() -> Result<String> {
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
pub fn spawn(
    claude: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<(String, bool)> {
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

/// The tracer's entry point: read the event from stdin, log it, say nothing.
pub fn run_tracer(log: &Path) {
    let mut input = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut input);
    let _ = record(&input, log);
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = r#"{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash",
        "tool_use_id":"toolu_1","tool_input":{"command":"echo hhp-trace-1"},
        "agent_id":"a9","agent_type":"general-purpose","permission_mode":"default"}"#;

    #[test]
    fn an_event_is_logged_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("t.log");
        record(EVENT, &log).unwrap();
        record(EVENT, &log).unwrap();
        let seen = read_log(&log);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].tool_name, "Bash");
        assert_eq!(seen[0].tool_use_id.as_deref(), Some("toolu_1"));
        assert_eq!(seen[0].agent_type.as_deref(), Some("general-purpose"));
        assert_eq!(seen[0].input["command"], "echo hhp-trace-1");
    }

    #[test]
    fn input_that_is_not_a_tool_event_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("t.log");
        record("not json", &log).unwrap();
        record(r#"{"hook_event_name":"SessionStart"}"#, &log).unwrap();
        assert!(read_log(&log).is_empty());
    }

    #[test]
    fn long_inputs_are_shortened() {
        let long = "x".repeat(1000);
        let ev = format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"{long}"}}}}"#);
        let seen = parse_event(&ev).unwrap();
        let cmd = seen.input["command"].as_str().unwrap();
        assert!(cmd.len() < 400 && cmd.ends_with("..."));
    }

    #[test]
    fn a_codex_event_parses_too() {
        let ev = r#"{"session_id":"s","turn_id":"t","hook_event_name":"PreToolUse",
            "tool_name":"Bash","tool_use_id":"call_1","tool_input":{"command":"echo hi"}}"#;
        assert_eq!(
            parse_event(ev).unwrap().tool_use_id.as_deref(),
            Some("call_1")
        );
    }
}
