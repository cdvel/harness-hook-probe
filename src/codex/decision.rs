//! Reads one PreToolUse command hook run the way Codex does.
//!
//! | Run                                              | Verdict                         |
//! |--------------------------------------------------|---------------------------------|
//! | could not start, or timed out                    | failure                         |
//! | no exit status (killed by a signal)              | failure                         |
//! | exit 2, stderr not blank                         | blocked, trimmed stderr reason  |
//! | exit 2, stderr blank                             | failure                         |
//! | any other non-zero exit (stdout ignored)         | failure                         |
//! | exit 0, stdout blank                             | allowed                         |
//! | exit 0, stdout is a JSON object Codex accepts    | the fields decide, see below    |
//! | exit 0, stdout starts with `{` or `[` otherwise  | failure (invalid JSON output)   |
//! | exit 0, any other stdout (text, a JSON string)   | allowed, stdout ignored         |
//!
//! Codex reads the JSON strictly: an unknown key at the top or in `hookSpecificOutput`, a
//! wrong type, or `null` for `continue` or `suppressOutput` makes it unparseable, hence a
//! failure. `hookSpecificOutput.hookEventName` must name an event but not necessarily
//! `PreToolUse`. A parsed object decides as follows:
//!
//! - `continue: false`, any `stopReason` or `suppressOutput: true`: failure.
//! - If `hookSpecificOutput` sets `permissionDecision`, `permissionDecisionReason` or
//!   `updatedInput`, it decides and the top-level `decision` and `reason` are ignored:
//!   - `deny` with a reason that isn't blank: blocked;
//!   - `deny` without one, `ask`, `allow` without `updatedInput`, `updatedInput` without
//!     `allow`, or a reason without a decision: failure;
//!   - `allow` with `updatedInput`: the call runs with the rewritten input (explicit allow).
//!     Codex rejects the call when `updatedInput` has no string `command`; that reads as
//!     blocked here, since the command doesn't run.
//! - Otherwise `decision: block` with a reason that isn't blank blocks; `block` without
//!   one, `approve`, or a `reason` alone is a failure; neither field means no objection.
//!
//! A failure lets the call through unless the hook sets `onFailure: block`. No answer is
//! ever "ask": Codex rejects `permissionDecision: ask` as a failure.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/hooks/src/events/pre_tool_use.rs`
//! (`parse_completed`), `codex-rs/hooks/src/engine/output_parser.rs` (`parse_pre_tool_use`,
//! `parse_json`, `looks_like_json`), `codex-rs/hooks/src/schema.rs`
//! (`PreToolUseCommandOutputWire`), `codex-rs/hooks/src/events/common.rs`
//! (`apply_failure_policy`), `codex-rs/hooks/src/engine/mod.rs` (`failure_block_reason`) and
//! `codex-rs/core/src/tools/handlers/mod.rs` (`updated_hook_command`).

use crate::model::{Failure, Hook, RunOutput, Verdict};
use serde::Deserialize;
use serde_json::Value;

/// Codex's reading of one PreToolUse hook run.
pub fn decide(out: &RunOutput, hook: &Hook) -> Verdict {
    read(out, hook.on_failure_block)
}

fn read(out: &RunOutput, on_failure_block: bool) -> Verdict {
    let failed = |failure| Verdict::Failed {
        failure,
        blocks: on_failure_block,
    };
    if let Some(why) = &out.spawn_error {
        return failed(Failure::Spawn(why.clone()));
    }
    if out.timed_out {
        return failed(Failure::Timeout);
    }
    let Some(code) = out.code else {
        return failed(Failure::Signal);
    };
    match code {
        0 => {}
        2 => {
            let reason = out.stderr.trim();
            return if reason.is_empty() {
                failed(Failure::Exit(2))
            } else {
                Verdict::Blocked {
                    reason: Some(reason.to_string()),
                }
            };
        }
        other => return failed(Failure::Exit(other)),
    }
    if out.stdout.trim().is_empty() {
        return Verdict::Allowed { explicit: false };
    }
    match parse(&out.stdout) {
        Some(Output::Invalid(why)) => failed(Failure::BadOutput(why)),
        Some(Output::Block(reason)) => Verdict::Blocked {
            reason: Some(reason),
        },
        Some(Output::Rewrite(input)) => {
            if input.get("command").and_then(Value::as_str).is_some() {
                Verdict::Allowed { explicit: true }
            } else {
                Verdict::Blocked {
                    reason: Some(
                        "hook returned updatedInput without string field `command`".into(),
                    ),
                }
            }
        }
        Some(Output::NoObjection) => Verdict::Allowed { explicit: false },
        None if looks_like_json(&out.stdout) => failed(Failure::BadOutput(
            "hook returned invalid pre-tool-use JSON output".into(),
        )),
        None => Verdict::Allowed { explicit: false },
    }
}

/// What a parsed output object asks for.
#[derive(Debug, PartialEq)]
enum Output {
    /// Codex treats the output as a hook failure; the string is its message.
    Invalid(String),
    Block(String),
    /// `allow` with `updatedInput`.
    Rewrite(Value),
    NoObjection,
}

fn looks_like_json(stdout: &str) -> bool {
    let s = stdout.trim_start();
    s.starts_with('{') || s.starts_with('[')
}

/// `None` when stdout isn't an output object Codex accepts.
fn parse(stdout: &str) -> Option<Output> {
    let value: Value = serde_json::from_str(stdout.trim()).ok()?;
    if !value.is_object() {
        return None;
    }
    let wire: Wire = serde_json::from_value(value).ok()?;
    Some(wire.output())
}

// The wire types copy Codex's serde attributes, so the same text parses or fails.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Universal {
    #[serde(default = "yes")]
    r#continue: bool,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    suppress_output: bool,
    #[serde(default)]
    #[allow(dead_code)]
    system_message: Option<String>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    #[serde(flatten)]
    universal: Universal,
    #[serde(default)]
    decision: Option<Decision>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    hook_specific_output: Option<Specific>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Specific {
    #[allow(dead_code)]
    hook_event_name: EventName,
    #[serde(default)]
    permission_decision: Option<Permission>,
    #[serde(default)]
    permission_decision_reason: Option<String>,
    #[serde(default)]
    updated_input: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    additional_context: Option<String>,
}

/// The event names Codex accepts in `hookEventName`.
#[derive(Deserialize)]
enum EventName {
    PreToolUse,
    PermissionRequest,
    PostToolUse,
    PreCompact,
    PostCompact,
    SessionStart,
    UserPromptSubmit,
    SubagentStart,
    SubagentStop,
    Stop,
    Interrupt,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Permission {
    Allow,
    Deny,
    Ask,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Approve,
    Block,
}

fn non_blank(s: Option<&str>) -> Option<String> {
    let s = s?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

impl Wire {
    fn output(self) -> Output {
        let invalid = |s: &str| Output::Invalid(format!("PreToolUse hook returned {s}"));
        let u = &self.universal;
        if !u.r#continue {
            return invalid("unsupported continue:false");
        }
        if u.stop_reason.is_some() {
            return invalid("unsupported stopReason");
        }
        if u.suppress_output {
            return invalid("unsupported suppressOutput");
        }
        let specific = self.hook_specific_output.filter(|s| {
            s.permission_decision.is_some()
                || s.permission_decision_reason.is_some()
                || s.updated_input.is_some()
        });
        if let Some(s) = specific {
            let reason = non_blank(s.permission_decision_reason.as_deref());
            return match (s.permission_decision, s.updated_input) {
                (Some(Permission::Allow), Some(input)) => Output::Rewrite(input),
                (_, Some(_)) => invalid("updatedInput without permissionDecision:allow"),
                (Some(Permission::Allow), None) => invalid("unsupported permissionDecision:allow"),
                (Some(Permission::Ask), None) => invalid("unsupported permissionDecision:ask"),
                (Some(Permission::Deny), None) => match reason {
                    Some(r) => Output::Block(r),
                    None => invalid(
                        "permissionDecision:deny without a non-empty permissionDecisionReason",
                    ),
                },
                (None, None) => invalid("permissionDecisionReason without permissionDecision"),
            };
        }
        match self.decision {
            Some(Decision::Approve) => invalid("unsupported decision:approve"),
            Some(Decision::Block) => match non_blank(self.reason.as_deref()) {
                Some(r) => Output::Block(r),
                None => invalid("decision:block without a non-empty reason"),
            },
            None if self.reason.is_some() => invalid("reason without decision"),
            None => Output::NoObjection,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(code: i32, stdout: &str, stderr: &str) -> RunOutput {
        RunOutput {
            code: Some(code),
            stdout: stdout.into(),
            stderr: stderr.into(),
            ..RunOutput::default()
        }
    }

    fn verdict(code: i32, stdout: &str) -> Verdict {
        read(&run(code, stdout, ""), false)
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

    fn bad(message: &str) -> Verdict {
        failed(Failure::BadOutput(format!(
            "PreToolUse hook returned {message}"
        )))
    }

    const ALLOWED: Verdict = Verdict::Allowed { explicit: false };

    #[test]
    fn process_failures() {
        let spawn = RunOutput {
            spawn_error: Some("no such file".into()),
            ..RunOutput::default()
        };
        assert_eq!(
            read(&spawn, false),
            failed(Failure::Spawn("no such file".into()))
        );
        let timeout = RunOutput {
            timed_out: true,
            stdout: r#"{"decision":"block","reason":"late"}"#.into(),
            ..RunOutput::default()
        };
        assert_eq!(read(&timeout, false), failed(Failure::Timeout));
        let signal = RunOutput::default();
        assert_eq!(read(&signal, false), failed(Failure::Signal));
    }

    #[test]
    fn exit_two_needs_stderr() {
        assert_eq!(
            read(&run(2, "", "  rm is not allowed \n"), false),
            blocked("rm is not allowed")
        );
        assert_eq!(read(&run(2, "", " \n"), false), failed(Failure::Exit(2)));
        assert_eq!(
            read(&run(2, r#"{"decision":"block","reason":"no"}"#, ""), false),
            failed(Failure::Exit(2)),
            "stdout doesn't count on exit 2"
        );
    }

    #[test]
    fn other_exit_codes_fail_whatever_stdout_says() {
        assert_eq!(
            verdict(1, r#"{"decision":"block","reason":"no"}"#),
            failed(Failure::Exit(1))
        );
        assert_eq!(read(&run(3, "", "denied"), false), failed(Failure::Exit(3)));
    }

    #[test]
    fn exit_zero_without_json() {
        assert_eq!(verdict(0, ""), ALLOWED);
        assert_eq!(verdict(0, " \n"), ALLOWED);
        assert_eq!(verdict(0, "checking policy\n"), ALLOWED);
        assert_eq!(verdict(0, r#""a JSON string""#), ALLOWED);
        assert_eq!(verdict(0, "42"), ALLOWED);
    }

    #[test]
    fn json_looking_stdout_that_does_not_parse_fails() {
        let invalid = failed(Failure::BadOutput(
            "hook returned invalid pre-tool-use JSON output".into(),
        ));
        for stdout in [
            "{\"decision\":\n",
            "[]",
            "  [1, 2]",
            r#"{"decision":"block","reason":"no"} trailing"#,
            r#"{"unexpected":true}"#,
            r#"{"continue":null}"#,
            r#"{"decision":"deny","reason":"no"}"#,
            r#"{"reason":5}"#,
            r#"{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"no"}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"SessionEnd"}}"#,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","extra":1}}"#,
        ] {
            assert_eq!(verdict(0, stdout), invalid, "{stdout}");
        }
    }

    #[test]
    fn legacy_decision_fields() {
        assert_eq!(
            verdict(0, r#"{"decision":"block","reason":"  no rm  "}"#),
            blocked("no rm")
        );
        assert_eq!(
            verdict(0, r#"{"decision":"block"}"#),
            bad("decision:block without a non-empty reason")
        );
        assert_eq!(
            verdict(0, r#"{"decision":"block","reason":" "}"#),
            bad("decision:block without a non-empty reason")
        );
        assert_eq!(
            verdict(0, r#"{"decision":"approve"}"#),
            bad("unsupported decision:approve")
        );
        assert_eq!(
            verdict(0, r#"{"reason":"why"}"#),
            bad("reason without decision")
        );
        assert_eq!(verdict(0, r#"{"systemMessage":"ok"}"#), ALLOWED);
        assert_eq!(verdict(0, r#"{"decision":null,"reason":null}"#), ALLOWED);
    }

    #[test]
    fn universal_fields_codex_does_not_support() {
        assert_eq!(
            verdict(0, r#"{"continue":false}"#),
            bad("unsupported continue:false")
        );
        assert_eq!(
            verdict(0, r#"{"stopReason":"stop"}"#),
            bad("unsupported stopReason")
        );
        assert_eq!(
            verdict(0, r#"{"suppressOutput":true}"#),
            bad("unsupported suppressOutput")
        );
        assert_eq!(
            verdict(0, r#"{"continue":false,"decision":"block","reason":"x"}"#),
            bad("unsupported continue:false"),
            "an invalid universal field outranks a block"
        );
    }

    fn specific(fields: &str) -> String {
        format!(r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse"{fields}}}}}"#)
    }

    #[test]
    fn hook_specific_decisions() {
        assert_eq!(
            verdict(
                0,
                &specific(r#","permissionDecision":"deny","permissionDecisionReason":" no ""#)
            ),
            blocked("no")
        );
        assert_eq!(
            verdict(0, &specific(r#","permissionDecision":"deny""#)),
            bad("permissionDecision:deny without a non-empty permissionDecisionReason")
        );
        assert_eq!(
            verdict(
                0,
                &specific(r#","permissionDecision":"deny","permissionDecisionReason":"  ""#)
            ),
            bad("permissionDecision:deny without a non-empty permissionDecisionReason")
        );
        assert_eq!(
            verdict(0, &specific(r#","permissionDecision":"ask""#)),
            bad("unsupported permissionDecision:ask")
        );
        assert_eq!(
            verdict(0, &specific(r#","permissionDecision":"allow""#)),
            bad("unsupported permissionDecision:allow")
        );
        assert_eq!(
            verdict(0, &specific(r#","updatedInput":{"command":"ls"}"#)),
            bad("updatedInput without permissionDecision:allow")
        );
        assert_eq!(
            verdict(0, &specific(r#","permissionDecisionReason":"why""#)),
            bad("permissionDecisionReason without permissionDecision")
        );
        assert_eq!(
            verdict(0, &specific(r#","additionalContext":"fyi""#)),
            ALLOWED
        );
        assert_eq!(
            verdict(
                0,
                &specific(r#","permissionDecision":null,"updatedInput":null"#)
            ),
            ALLOWED,
            "null means absent"
        );
    }

    #[test]
    fn allow_with_updated_input_rewrites_the_call() {
        assert_eq!(
            verdict(
                0,
                &specific(r#","permissionDecision":"allow","updatedInput":{"command":"ls"}"#)
            ),
            Verdict::Allowed { explicit: true }
        );
        assert_eq!(
            verdict(
                0,
                &specific(r#","permissionDecision":"allow","updatedInput":{"cmd":"ls"}"#)
            ),
            blocked("hook returned updatedInput without string field `command`")
        );
    }

    #[test]
    fn hook_specific_fields_override_the_legacy_ones() {
        let s = r#"{"decision":"block","reason":"legacy",
            "hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask"}}"#;
        assert_eq!(verdict(0, s), bad("unsupported permissionDecision:ask"));
        let s = r#"{"decision":"approve",
            "hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",
            "permissionDecisionReason":"specific"}}"#;
        assert_eq!(verdict(0, s), blocked("specific"));
        let s = r#"{"decision":"block","reason":"legacy",
            "hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"x"}}"#;
        assert_eq!(
            verdict(0, s),
            blocked("legacy"),
            "context alone leaves the legacy fields in charge"
        );
    }

    #[test]
    fn any_event_name_is_accepted() {
        let s = r#"{"hookSpecificOutput":{"hookEventName":"Stop","permissionDecision":"deny",
            "permissionDecisionReason":"no"}}"#;
        assert_eq!(verdict(0, s), blocked("no"));
    }

    #[test]
    fn on_failure_block_turns_failures_into_blocks() {
        let blocking = |out: RunOutput| read(&out, true);
        assert_eq!(
            blocking(run(1, "", "")),
            Verdict::Failed {
                failure: Failure::Exit(1),
                blocks: true
            }
        );
        assert_eq!(
            blocking(run(0, r#"{"decision":"block"}"#, "")),
            Verdict::Failed {
                failure: Failure::BadOutput(
                    "PreToolUse hook returned decision:block without a non-empty reason".into()
                ),
                blocks: true
            }
        );
        assert_eq!(blocking(run(0, "", "")), ALLOWED, "not a failure");
        assert_eq!(blocking(run(2, "", "no")), blocked("no"));
    }
}
