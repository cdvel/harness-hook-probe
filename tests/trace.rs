//! End-to-end tests of `trace` with a fake `claude` that plays one session from the arguments.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

/// `mode` is `reach` (runs the tracer hook for the call) or `skip` (makes the call but never
/// runs the hook).
fn fake_claude(dir: &std::path::Path, mode: &str) -> PathBuf {
    let script = format!(
        r#"#!/bin/sh
prompt="$2"
while [ $# -gt 0 ]; do [ "$1" = "--settings" ] && settings="$2"; shift; done
nonce=$(printf %s "$prompt" | sed -n 's/.*hhp-trace-\([0-9a-f]*\).*/\1/p' | head -1)
cmd=$(sed -n 's/.*"command": "\(.*\)".*/\1/p' "$settings")
input="{{\"command\":\"echo hhp-trace-$nonce\"}}"
if [ "{mode}" = reach ]; then
  printf '%s' "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_use_id\":\"t1\",\"tool_input\":$input}}" | sh -c "$cmd"
fi
printf '%s\n' "{{\"type\":\"assistant\",\"parent_tool_use_id\":null,\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\",\"input\":$input}}]}}}}"
printf '%s\n' '{{"type":"system","subtype":"hook_response","hook_name":"PreToolUse:Bash","outcome":"success","exit_code":0}}'
printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"result":"ok","total_cost_usd":0.004}}'
"#
    );
    let p = dir.join("claude");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn trace(mode: &str, extra: &[&str]) -> (i32, Value, String) {
    trace_with("claude-code", mode, extra)
}

fn trace_with(harness: &str, mode: &str, extra: &[&str]) -> (i32, Value, String) {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path(), mode);
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args([
            "trace",
            "--yes",
            "--harness",
            harness,
            "--path",
            "main-bash",
        ])
        .arg("--project")
        .arg(dir.path())
        .arg("--claude")
        .arg(&claude)
        .args(["--format", "json"])
        .args(extra)
        .output()
        .expect("run harness-hook-probe");
    (
        out.status.code().unwrap_or(-1),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_call_that_reaches_the_tracer_is_reported_reached() {
    let (code, json, err) = trace("reach", &[]);
    assert_eq!(code, 0, "{json} {err}");
    assert_eq!(json["results"][0]["path"], "main-bash");
    assert_eq!(json["results"][0]["reach"]["state"], "reached");
    // The stream shows one hook run and the tracer was it, so no user hook ran.
    assert_eq!(json["results"][0]["user_hook_runs"], 0);
}

#[test]
fn a_call_that_never_reaches_the_tracer_is_a_gap() {
    let (code, json, _) = trace("skip", &[]);
    assert_eq!(code, 1);
    assert_eq!(json["results"][0]["reach"]["state"], "not-reached");
}

#[test]
fn an_unknown_path_is_an_error() {
    let (code, _, err) = trace("reach", &["--path", "nope"]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown path"), "{err}");
}

#[test]
fn goose_is_not_supported() {
    let (code, _, err) = trace_with("goose", "reach", &[]);
    assert_eq!(code, 2);
    assert!(err.contains("claude-code or codex"), "{err}");
}

#[test]
fn without_yes_and_without_a_terminal_nothing_is_started() {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path(), "reach");
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args(["trace", "--harness", "claude-code", "--path", "main-bash"])
        .arg("--project")
        .arg(dir.path())
        .arg("--claude")
        .arg(&claude)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pass --yes"));
}

// ---- Codex ----

/// A fake `codex`: `debug models` lists a hidden and two listed models; `exec` logs its
/// arguments, runs the tracer hook it was given (in `reach` mode) and prints a stream.
fn fake_codex(dir: &std::path::Path, mode: &str) -> PathBuf {
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = debug ]; then
  echo '{{"models":[{{"slug":"hidden-1","visibility":"hide","priority":1}},{{"slug":"listed-b","visibility":"list","priority":3}},{{"slug":"listed-a","visibility":"list","priority":2}}]}}'
  exit 0
fi
printf '%s\n' "$*" >> '{log}'
for a in "$@"; do prompt="$a"; case "$a" in hooks.PreToolUse=*) hook="$a";; esac; done
nonce=$(printf %s "$prompt" | sed -n 's/.*hhp-trace-\([0-9a-f]*\).*/\1/p' | head -1)
cmd=$(printf %s "$hook" | sed -n 's/.*command=\"\(.*\)\"}}\]}}\]$/\1/p')
if [ "{mode}" = reach ]; then
  printf '%s' "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c1\",\"tool_input\":{{\"command\":\"echo hhp-trace-$nonce\"}}}}" | sh -c "$cmd"
fi
printf '%s\n' "{{\"type\":\"item.completed\",\"item\":{{\"type\":\"command_execution\",\"command\":\"/usr/bin/bash -lc 'echo hhp-trace-$nonce'\",\"status\":\"completed\"}}}}"
printf '%s\n' '{{"type":"turn.completed","usage":{{"input_tokens":10,"output_tokens":2}}}}'
"#,
        log = dir.join("args.log").display()
    );
    let p = dir.join("codex");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn trace_codex(mode: &str, extra: &[&str]) -> (i32, Value, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let codex = fake_codex(dir.path(), mode);
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args([
            "trace",
            "--yes",
            "--harness",
            "codex",
            "--path",
            "main-shell",
        ])
        .arg("--codex")
        .arg(&codex)
        .args(["--format", "json"])
        .args(extra)
        .output()
        .expect("run harness-hook-probe");
    let log = fs::read_to_string(dir.path().join("args.log")).unwrap_or_default();
    (
        out.status.code().unwrap_or(-1),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        log,
    )
}

#[test]
fn codex_a_call_that_reaches_the_tracer_is_reported_reached() {
    let (code, json, err, log) = trace_codex("reach", &[]);
    assert_eq!(code, 0, "{json} {err}");
    assert_eq!(json["harness"], "codex");
    assert_eq!(json["results"][0]["path"], "main-shell");
    assert_eq!(json["results"][0]["reach"]["state"], "reached");
    // The first listed model by priority, not the hidden one.
    assert_eq!(json["model"], "listed-a");
    assert!(log.contains("-m listed-a"), "{log}");
    assert!(log.contains("--ephemeral") && log.contains("--dangerously-bypass-hook-trust"));
}

#[test]
fn codex_a_call_that_never_reaches_the_tracer_is_a_gap() {
    let (code, json, _, _) = trace_codex("skip", &[]);
    assert_eq!(code, 1);
    assert_eq!(json["results"][0]["reach"]["state"], "not-reached");
}

#[test]
fn codex_a_named_model_is_used_as_given() {
    let (_, json, _, log) = trace_codex("reach", &["--model", "my-model"]);
    assert_eq!(json["model"], "my-model");
    assert!(log.contains("-m my-model"), "{log}");
}

#[test]
fn codex_an_unknown_path_is_an_error() {
    let (code, _, err, _) = trace_codex("reach", &["--path", "main-bash"]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown path"), "{err}");
}
