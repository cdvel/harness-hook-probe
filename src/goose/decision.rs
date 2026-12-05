//! Reads a hook's exit status and output the way goose does for `PreToolUse`.
//!
//! goose checks, in order:
//!
//! 1. Exit code 2 blocks; the reason is stderr, trimmed.
//! 2. `{"decision":"block"}` on stdout blocks, whatever the exit status (also after a
//!    signal); the reason is the `reason` field.
//! 3. Exit 0 with empty stdout (whitespace only) allows.
//! 4. Exit 0 with `{"decision":"allow"}` allows.
//! 5. Anything else is a hook failure: a non-zero exit without a block, a signal, text on
//!    stdout, JSON that isn't one object with string `decision` and `reason` fields, an
//!    unknown `decision`, an allow with a non-zero exit, a timeout (even after a block was
//!    printed), or a hook that could not be started.
//!
//! Stdout counts as JSON only when it starts with `{` after trimming, and must then be a
//! single object; unknown keys are ignored. A failure lets the call through unless the
//! action sets `on_failure: block`. goose has no "ask" decision.
//!
//! Two goose rules are not modeled. goose reads stdout strictly as UTF-8 and treats invalid
//! bytes as a failure, but the runner decodes output lossily. And goose treats an allow from
//! a hook that never received its stdin (the write failed because the hook had already
//! exited) as a failure; with probe-sized events the write lands in the pipe buffer before a
//! hook can exit, so this doesn't arise.
//!
//! Source: `classify_output`, `classify_run` and `apply_verdict` in
//! `crates/goose/src/hooks/mod.rs`, goose v1.62.0.

use crate::model::{Failure, RunOutput, Verdict};
use serde::Deserialize;

/// The stdout object goose reads. Deserialized the same way, so a non-string `decision` or
/// `reason`, a duplicate key or trailing text makes it unreadable.
#[derive(Debug, Deserialize)]
struct Response {
    decision: Option<String>,
    reason: Option<String>,
}

/// goose's reading of one PreToolUse hook run. `on_failure_block` is the action's
/// `on_failure: block`.
pub fn decide(out: &RunOutput, on_failure_block: bool) -> Verdict {
    let failed = |failure| Verdict::Failed {
        failure,
        blocks: on_failure_block,
    };
    if let Some(why) = &out.spawn_error {
        return failed(Failure::Spawn(why.clone()));
    }
    // goose stops waiting at the timeout and discards whatever the hook printed.
    if out.timed_out {
        return failed(Failure::Timeout);
    }
    if out.code == Some(2) {
        return Verdict::Blocked {
            reason: non_empty(out.stderr.trim()),
        };
    }

    let stdout = out.stdout.trim();
    let parsed = stdout
        .starts_with('{')
        .then(|| serde_json::from_str::<Response>(stdout));
    let decision = match &parsed {
        Some(Ok(r)) => r.decision.as_deref(),
        _ => None,
    };
    if decision == Some("block") {
        let reason = match parsed {
            Some(Ok(r)) => r.reason,
            _ => None,
        };
        return Verdict::Blocked {
            reason: reason.as_deref().and_then(non_empty),
        };
    }
    match out.code {
        Some(0) if stdout.is_empty() => Verdict::Allowed { explicit: false },
        Some(0) if decision == Some("allow") => Verdict::Allowed { explicit: true },
        Some(0) => failed(Failure::BadOutput(match &parsed {
            None => "text on stdout instead of a decision".into(),
            Some(Err(e)) => format!("stdout is not a decision object: {e}"),
            Some(Ok(Response {
                decision: Some(other),
                ..
            })) => format!("unknown decision {other:?}"),
            Some(Ok(_)) => "stdout has no decision".into(),
        })),
        Some(code) => failed(Failure::Exit(code)),
        None => failed(Failure::Signal),
    }
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(code: Option<i32>, stdout: &str, stderr: &str) -> RunOutput {
        RunOutput {
            code,
            stdout: stdout.into(),
            stderr: stderr.into(),
            ..RunOutput::default()
        }
    }

    fn decide_run(code: i32, stdout: &str) -> Verdict {
        decide(&run(Some(code), stdout, ""), false)
    }

    fn blocked(reason: &str) -> Verdict {
        Verdict::Blocked {
            reason: Some(reason.into()),
        }
    }

    fn failed(failure: Failure) -> Verdict {
        Verdict::Failed {
            failure,
            blocks: false,
        }
    }

    fn bad_output(v: &Verdict) -> bool {
        matches!(
            v,
            Verdict::Failed {
                failure: Failure::BadOutput(_),
                blocks: false
            }
        )
    }

    #[test]
    fn exit_two_blocks_with_stderr_as_the_reason() {
        assert_eq!(
            decide(&run(Some(2), "", "  path is protected \n"), false),
            blocked("path is protected")
        );
        assert_eq!(decide_run(2, ""), Verdict::Blocked { reason: None });
        // Exit 2 wins over an allow on stdout.
        assert_eq!(
            decide(&run(Some(2), r#"{"decision":"allow"}"#, "no"), false),
            blocked("no")
        );
    }

    #[test]
    fn block_on_stdout_blocks_whatever_the_exit_status() {
        let block = r#"{"decision":"block","reason":"nope"}"#;
        assert_eq!(decide_run(0, block), blocked("nope"));
        assert_eq!(decide_run(1, block), blocked("nope"));
        assert_eq!(decide_run(127, block), blocked("nope"));
        assert_eq!(decide(&run(None, block, ""), false), blocked("nope"));
        assert_eq!(
            decide_run(0, r#"{"decision":"block"}"#),
            Verdict::Blocked { reason: None }
        );
        assert_eq!(
            decide_run(0, r#"{"decision":"block","reason":""}"#),
            Verdict::Blocked { reason: None }
        );
        // Surrounding whitespace and unknown keys are fine.
        assert_eq!(
            decide_run(
                0,
                "\n  {\"reason\": \"x\", \"decision\": \"block\", \"n\": 1}\n"
            ),
            blocked("x")
        );
    }

    #[test]
    fn exit_zero_with_empty_stdout_or_allow_allows() {
        assert_eq!(decide_run(0, ""), Verdict::Allowed { explicit: false });
        assert_eq!(decide_run(0, " \n\t"), Verdict::Allowed { explicit: false });
        assert_eq!(
            decide_run(0, r#"{"decision":"allow"}"#),
            Verdict::Allowed { explicit: true }
        );
        assert_eq!(
            decide_run(0, r#"{"decision":"allow","reason":"fine"}"#),
            Verdict::Allowed { explicit: true }
        );
    }

    #[test]
    fn everything_else_is_a_hook_failure() {
        // A stray log line on stdout.
        assert!(bad_output(&decide_run(0, "checking policy\n")));
        // Malformed, truncated, or not one object.
        assert!(bad_output(&decide_run(0, r#"{"decision" "allow"}"#)));
        assert!(bad_output(&decide_run(0, r#"{"decision":"allow""#)));
        assert!(bad_output(&decide_run(0, "[1,2]")));
        assert!(bad_output(&decide_run(
            0,
            "{\"decision\":\"allow\"}\n{\"decision\":\"block\"}"
        )));
        // Wrong types and unknown decisions.
        assert!(bad_output(&decide_run(0, "{}")));
        assert!(bad_output(&decide_run(0, r#"{"decision":"deny"}"#)));
        assert!(bad_output(&decide_run(0, r#"{"decision":"maybe"}"#)));
        assert!(bad_output(&decide_run(0, r#"{"decision":true}"#)));
        assert!(bad_output(&decide_run(
            0,
            r#"{"decision":"block","reason":5}"#
        )));
        assert!(bad_output(&decide_run(
            0,
            r#"{"decision":"block","decision":"block"}"#
        )));
        // Claude Code's form is not goose's.
        assert!(bad_output(&decide_run(
            0,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}"#
        )));
        // A non-zero exit without a block, even with allow or nothing on stdout.
        assert_eq!(decide_run(1, ""), failed(Failure::Exit(1)));
        assert_eq!(
            decide_run(1, r#"{"decision":"allow"}"#),
            failed(Failure::Exit(1))
        );
        assert_eq!(decide_run(3, "denied"), failed(Failure::Exit(3)));
        assert_eq!(decide(&run(None, "", ""), false), failed(Failure::Signal));
    }

    #[test]
    fn failure_messages_say_what_was_wrong() {
        let msg = |stdout| match decide_run(0, stdout) {
            Verdict::Failed {
                failure: Failure::BadOutput(m),
                ..
            } => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(msg("ok"), "text on stdout instead of a decision");
        assert_eq!(msg("{}"), "stdout has no decision");
        assert_eq!(msg(r#"{"decision":"deny"}"#), r#"unknown decision "deny""#);
        assert!(msg("{nope}").starts_with("stdout is not a decision object: "));
    }

    #[test]
    fn process_failures() {
        let spawn = RunOutput {
            spawn_error: Some("no such file".into()),
            ..RunOutput::default()
        };
        assert_eq!(
            decide(&spawn, false),
            failed(Failure::Spawn("no such file".into()))
        );
        let timeout = RunOutput {
            timed_out: true,
            stdout: r#"{"decision":"block"}"#.into(),
            ..RunOutput::default()
        };
        assert_eq!(decide(&timeout, false), failed(Failure::Timeout));
    }

    #[test]
    fn on_failure_block_turns_failures_into_blocks_only() {
        let blocks = |v: Verdict| matches!(v, Verdict::Failed { blocks: true, .. });
        assert!(blocks(decide(&run(Some(1), "", "boom"), true)));
        assert!(blocks(decide(&run(Some(0), "log line", ""), true)));
        assert!(blocks(decide(&run(None, "", ""), true)));
        let timeout = RunOutput {
            timed_out: true,
            ..RunOutput::default()
        };
        assert!(blocks(decide(&timeout, true)));
        // A clean allow or an explicit block is unchanged.
        assert_eq!(
            decide(&run(Some(0), "", ""), true),
            Verdict::Allowed { explicit: false }
        );
        assert_eq!(
            decide(&run(Some(2), "", "no"), true),
            Verdict::Blocked {
                reason: Some("no".into())
            }
        );
    }

    #[test]
    fn never_asks() {
        for (code, stdout) in [
            (0, r#"{"decision":"ask"}"#),
            (
                0,
                r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask"}}"#,
            ),
        ] {
            assert!(!matches!(decide_run(code, stdout), Verdict::Asked { .. }));
        }
    }
}
