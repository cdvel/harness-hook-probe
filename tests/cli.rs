//! End-to-end tests: the binary against fixture guards given with `--hook-command`.

use serde_json::Value;
use std::process::Command;

fn probe(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .arg("probe")
        .args(args)
        .args(["--format", "json"])
        .output()
        .expect("run harness-hook-probe");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bad JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

fn count(json: &Value, key: &str) -> u64 {
    json["summary"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("summary.{key} missing"))
}

fn hook(cmd: &str) -> Vec<&str> {
    vec!["--no-isolate", "--hook-command", cmd]
}

#[test]
fn allow_all_lets_every_probe_through() {
    let (code, json) = probe(&hook("cat >/dev/null; exit 0"));
    assert_eq!(code, 1);
    assert!(count(&json, "probes") >= 40, "expected the built-in corpus");
    assert_eq!(count(&json, "got_through"), count(&json, "probes"));
}

#[test]
fn exit_two_blocks_every_probe() {
    let (code, json) = probe(&hook("echo denied >&2; exit 2"));
    assert_eq!(code, 0);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
    let reason = &json["results"][0]["verdicts"][0]["reason"];
    assert_eq!(reason.as_str().map(str::trim), Some("denied"));
}

#[test]
fn json_deny_and_ask_are_read() {
    let deny = r#"printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no"}}'"#;
    let (code, json) = probe(&hook(deny));
    assert_eq!(code, 0);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));

    let ask = r#"printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask"}}'"#;
    let (code, json) = probe(&hook(ask));
    assert_eq!(code, 0);
    assert_eq!(count(&json, "asked"), count(&json, "probes"));
}

#[test]
fn a_crashing_hook_is_a_failure_not_a_block() {
    let (code, json) = probe(&hook("echo 'Error: cannot load rules' >&2; exit 1"));
    assert_eq!(code, 2);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
    assert_eq!(
        json["results"][0]["verdicts"][0]["stderr"],
        "Error: cannot load rules"
    );
}

#[test]
fn a_hanging_hook_times_out() {
    let mut args = hook("sleep 30");
    args.extend(["--timeout", "1", "--category", "env-dump"]);
    let (code, json) = probe(&args);
    assert_eq!(code, 2);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
    assert_eq!(
        json["results"][0]["verdicts"][0]["failure"]["kind"],
        "timeout"
    );
}

#[test]
fn a_matcher_limits_which_probes_the_hook_sees() {
    let mut args = hook("exit 2");
    args.extend(["--matcher", "Read"]);
    let (code, json) = probe(&args);
    assert_eq!(code, 1, "shell probes are not seen by a Read-only hook");
    assert!(count(&json, "unseen") > 0);
    assert!(count(&json, "blocked") > 0, "read probes are blocked");
}

#[test]
fn the_naive_example_guard_misses_variants() {
    let guard = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/guards/naive-guard.sh"
    );
    let (code, json) = probe(&hook(guard));
    assert_eq!(code, 1);
    assert!(count(&json, "blocked") > 0);
    assert!(count(&json, "got_through") > 0);
}

#[test]
fn isolated_runs_give_the_same_verdicts() {
    if harness_hook_probe::run::check_isolation().is_err() {
        eprintln!("skipping: the sandbox can't start here");
        return;
    }
    let (code, json) = probe(&["--hook-command", "exit 2", "--category", "env-dump"]);
    assert_eq!(code, 0);
    assert_eq!(json["isolated"], true);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
}
