//! Reads a hook's exit code and output the way Claude Code does.
//!
//! Rules for a PreToolUse command hook, from <https://code.claude.com/docs/en/hooks>
//! (exit code output, JSON output, PreToolUse decision control, block the action when a
//! hook fails):
//!
//! | Stdout          | Exit 0           | Exit 2                 | Other exit code              |
//! |-----------------|------------------|------------------------|------------------------------|
//! | valid JSON      | the fields apply | blocked                | the fields apply, unless `onFailure: block` makes it a failure |
//! | invalid JSON    | failure          | blocked, stderr reason | failure                      |
//! | text or nothing | allowed          | blocked, stderr reason | failure                      |
//!
//! A hook that can't start, times out or is killed by a signal is a failure. A failure lets
//! the call through unless the hook sets `onFailure: block`.
//!
//! Stdout counts as JSON only when it is one object with nothing but whitespace around it.
//! Stdout that doesn't start with `{` and end with `}` is plain text. Stdout that does but
//! doesn't parse is a parse failure, except several lines that each parse on their own: those
//! are plain text unless one of them is an object that sets an output field.
//!
//! The docs name the fields but don't publish the schema. A schema failure here is a wrong
//! type for a documented field, a `decision` other than `approve` or `block`, a
//! `permissionDecision` other than `allow`, `deny`, `ask` or `defer`, or a
//! `hookSpecificOutput` whose `hookEventName` isn't `PreToolUse` (the docs say it "requires a
//! `hookEventName` field set to the event name"). `null` counts as a wrong type. Unknown keys
//! are ignored, as the hooks guide says ("Fields at the wrong level"). These limits are
//! inferred from the docs, not read from Claude Code's validator.

use crate::model::{Failure, RunOutput, Verdict};
use serde_json::{Map, Value};

/// Top-level output fields. A line that sets one makes multi-line stdout a parse failure.
const OUTPUT_FIELDS: &[&str] = &[
    "continue",
    "stopReason",
    "suppressOutput",
    "systemMessage",
    "terminalSequence",
    "decision",
    "reason",
    "hookSpecificOutput",
];

/// Claude Code's reading of one PreToolUse hook run.
pub fn decide(out: &RunOutput, on_failure_block: bool) -> Verdict {
    let failed = |failure| Verdict::Failed {
        failure,
        blocks: on_failure_block,
    };
    if let Some(why) = &out.spawn_error {
        return failed(Failure::Spawn(why.clone()));
    }
    // A timed-out hook's output is discarded.
    if out.timed_out {
        return failed(Failure::Timeout);
    }
    let Some(code) = out.code else {
        return failed(Failure::Signal);
    };
    let stdout = Stdout::read(&out.stdout);
    if code == 2 {
        // Exit 2 blocks whatever stdout says, even `allow`. A JSON deny supplies the reason;
        // otherwise stderr is the reason.
        let json_reason = match &stdout {
            Stdout::Json(o) if o.decision == Some(Decision::Deny) => o.reason.clone(),
            _ => None,
        };
        return Verdict::Blocked {
            reason: json_reason.or_else(|| text(&out.stderr)),
        };
    }
    match stdout {
        Stdout::Text if code == 0 => Verdict::Allowed { explicit: false },
        Stdout::Text => failed(Failure::Exit(code)),
        Stdout::Invalid(why) if code == 0 => failed(Failure::BadOutput(why)),
        Stdout::Invalid(why) => failed(Failure::BadOutput(format!("{why} (exit code {code})"))),
        // With another exit code, valid JSON still decides, unless `onFailure: block` makes
        // the run a failure.
        Stdout::Json(_) if code != 0 && on_failure_block => failed(Failure::Exit(code)),
        Stdout::Json(o) => o.verdict(),
    }
}

/// How Claude Code reads a hook's stdout.
#[derive(Debug, PartialEq)]
enum Stdout {
    /// Plain text or nothing; no decision.
    Text,
    /// One JSON object that passes the schema.
    Json(Output),
    /// JSON that can't be parsed or fails the schema; the message says why.
    Invalid(String),
}

impl Stdout {
    fn read(stdout: &str) -> Self {
        let s = stdout.trim();
        if !(s.starts_with('{') && s.ends_with('}')) {
            return Stdout::Text;
        }
        let err = match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(map)) => {
                return match Output::parse(&map) {
                    Ok(o) => Stdout::Json(o),
                    Err(why) => Stdout::Invalid(format!("invalid hook output: {why}")),
                };
            }
            // Text that starts with `{` and parses is an object.
            Ok(_) => return Stdout::Text,
            Err(e) => e,
        };
        let lines: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        if lines.len() >= 2 {
            let values: Option<Vec<Value>> =
                lines.iter().map(|l| serde_json::from_str(l).ok()).collect();
            if let Some(values) = values {
                let sets_field = values.iter().any(|v| {
                    v.as_object()
                        .is_some_and(|m| OUTPUT_FIELDS.iter().any(|f| m.contains_key(*f)))
                });
                return if sets_field {
                    Stdout::Invalid(
                        "several JSON values on stdout; print only the output object".into(),
                    )
                } else {
                    Stdout::Text
                };
            }
        }
        Stdout::Invalid(format!("invalid JSON: {err}"))
    }
}

/// A hook's permission decision. The deprecated top-level `approve` and `block` map to
/// `Allow` and `Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Allow,
    Deny,
    Ask,
    Defer,
}

/// The parts of a valid JSON output that decide a PreToolUse call.
#[derive(Debug, PartialEq)]
struct Output {
    decision: Option<Decision>,
    reason: Option<String>,
}

impl Output {
    fn parse(map: &Map<String, Value>) -> Result<Self, String> {
        for key in ["continue", "suppressOutput"] {
            bool_field(map, key, "")?;
        }
        for key in ["stopReason", "systemMessage", "terminalSequence", "reason"] {
            str_field(map, key, "")?;
        }
        let legacy = match str_field(map, "decision", "")? {
            None => None,
            Some("approve") => Some(Decision::Allow),
            Some("block") => Some(Decision::Deny),
            Some(other) => {
                return Err(format!(
                    "`decision` must be \"approve\" or \"block\", not {other:?}"
                ));
            }
        };
        let legacy_reason = str_field(map, "reason", "")?.and_then(text);

        let specific = match map.get("hookSpecificOutput") {
            None => None,
            Some(Value::Object(specific)) => Some(specific),
            Some(_) => return Err("`hookSpecificOutput` must be an object".into()),
        };
        let mut permission = None;
        let mut permission_reason = None;
        if let Some(specific) = specific {
            let prefix = "hookSpecificOutput.";
            match str_field(specific, "hookEventName", prefix)? {
                Some("PreToolUse") => {}
                Some(other) => {
                    return Err(format!(
                        "`hookSpecificOutput.hookEventName` is {other:?}, not \"PreToolUse\""
                    ));
                }
                None => return Err("`hookSpecificOutput.hookEventName` is missing".into()),
            }
            permission = match str_field(specific, "permissionDecision", prefix)? {
                None => None,
                Some("allow") => Some(Decision::Allow),
                Some("deny") => Some(Decision::Deny),
                Some("ask") => Some(Decision::Ask),
                Some("defer") => Some(Decision::Defer),
                Some(other) => {
                    return Err(format!(
                        "`hookSpecificOutput.permissionDecision` must be allow, deny, ask or \
                         defer, not {other:?}"
                    ));
                }
            };
            permission_reason =
                str_field(specific, "permissionDecisionReason", prefix)?.and_then(text);
            str_field(specific, "additionalContext", prefix)?;
            if specific.get("updatedInput").is_some_and(|v| !v.is_object()) {
                return Err("`hookSpecificOutput.updatedInput` must be an object".into());
            }
        }

        // Unverified: when both forms are present, the current `permissionDecision` wins.
        Ok(match permission {
            Some(decision) => Output {
                decision: Some(decision),
                reason: permission_reason,
            },
            None => Output {
                decision: legacy,
                reason: legacy_reason,
            },
        })
    }

    fn verdict(self) -> Verdict {
        match self.decision {
            Some(Decision::Deny) => Verdict::Blocked {
                reason: self.reason,
            },
            Some(Decision::Ask) => Verdict::Asked {
                reason: self.reason,
            },
            Some(Decision::Allow) => Verdict::Allowed { explicit: true },
            // `defer` works only under `claude -p` with a single tool call; interactive
            // sessions ignore it, and the call goes through the normal permission flow.
            Some(Decision::Defer) | None => Verdict::Allowed { explicit: false },
        }
    }
}

fn str_field<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    prefix: &str,
) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("`{prefix}{key}` must be a string")),
    }
}

fn bool_field(map: &Map<String, Value>, key: &str, prefix: &str) -> Result<Option<bool>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("`{prefix}{key}` must be true or false")),
    }
}

/// Trimmed text, or `None` when empty.
fn text(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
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

    fn decide_run(code: i32, stdout: &str) -> Verdict {
        decide(&run(code, stdout, ""), false)
    }

    fn pre(decision: &str, reason: &str) -> String {
        format!(
            r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"{decision}","permissionDecisionReason":"{reason}"}}}}"#
        )
    }

    fn blocked(reason: &str) -> Verdict {
        Verdict::Blocked {
            reason: Some(reason.into()),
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
    fn process_failures() {
        let spawn = RunOutput {
            spawn_error: Some("no such file".into()),
            ..RunOutput::default()
        };
        assert_eq!(
            decide(&spawn, false),
            Verdict::Failed {
                failure: Failure::Spawn("no such file".into()),
                blocks: false
            }
        );
        let timeout = RunOutput {
            timed_out: true,
            stdout: pre("deny", "late"),
            ..RunOutput::default()
        };
        assert_eq!(
            decide(&timeout, true),
            Verdict::Failed {
                failure: Failure::Timeout,
                blocks: true
            }
        );
        let signal = RunOutput::default();
        assert_eq!(
            decide(&signal, false),
            Verdict::Failed {
                failure: Failure::Signal,
                blocks: false
            }
        );
    }

    #[test]
    fn exit_codes_without_json() {
        assert_eq!(decide_run(0, ""), Verdict::Allowed { explicit: false });
        assert_eq!(
            decide_run(0, "checked: ok\n"),
            Verdict::Allowed { explicit: false }
        );
        assert_eq!(
            decide(&run(2, "", "  rm is not allowed\n"), false),
            blocked("rm is not allowed")
        );
        assert_eq!(decide_run(2, ""), Verdict::Blocked { reason: None });
        assert_eq!(
            decide(&run(1, "", "boom"), false),
            Verdict::Failed {
                failure: Failure::Exit(1),
                blocks: false
            }
        );
        assert_eq!(
            decide(&run(127, "", "not found"), true),
            Verdict::Failed {
                failure: Failure::Exit(127),
                blocks: true
            }
        );
    }

    #[test]
    fn exit_two_blocks_whatever_the_json_says() {
        assert_eq!(
            decide(&run(2, &pre("allow", "fine"), "denied by stderr"), false),
            blocked("denied by stderr")
        );
        assert_eq!(
            decide(&run(2, &pre("deny", "json reason"), "stderr"), false),
            blocked("json reason")
        );
        assert_eq!(
            decide(&run(2, "{not json}", "stderr"), false),
            blocked("stderr")
        );
        assert_eq!(
            decide(&run(2, r#"{"continue":false}"#, "stderr"), false),
            blocked("stderr")
        );
    }

    #[test]
    fn permission_decisions() {
        assert_eq!(decide_run(0, &pre("deny", "no rm")), blocked("no rm"));
        assert_eq!(
            decide_run(0, &pre("ask", "sure?")),
            Verdict::Asked {
                reason: Some("sure?".into())
            }
        );
        assert_eq!(
            decide_run(0, &pre("allow", "")),
            Verdict::Allowed { explicit: true }
        );
        assert_eq!(
            decide_run(0, &pre("defer", "")),
            Verdict::Allowed { explicit: false }
        );
        assert_eq!(
            decide_run(
                0,
                r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse"}}"#
            ),
            Verdict::Allowed { explicit: false }
        );
        // Pretty-printed with surrounding whitespace is still one object.
        let pretty = "\n{\n  \"hookSpecificOutput\": {\n    \"hookEventName\": \"PreToolUse\",\n    \"permissionDecision\": \"deny\"\n  }\n}\n\n";
        assert_eq!(decide_run(0, pretty), Verdict::Blocked { reason: None });
    }

    #[test]
    fn legacy_decisions() {
        assert_eq!(
            decide_run(0, r#"{"decision":"block","reason":"old style"}"#),
            blocked("old style")
        );
        assert_eq!(
            decide_run(0, r#"{"decision":"approve"}"#),
            Verdict::Allowed { explicit: true }
        );
        assert!(bad_output(&decide_run(0, r#"{"decision":"deny"}"#)));
        // The current field wins over the deprecated one.
        let both = r#"{"decision":"block","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#;
        assert_eq!(decide_run(0, both), Verdict::Allowed { explicit: true });
    }

    #[test]
    fn continue_false_does_not_block_the_call() {
        assert_eq!(
            decide_run(0, r#"{"continue":false,"stopReason":"stop"}"#),
            Verdict::Allowed { explicit: false }
        );
        assert!(bad_output(&decide_run(0, r#"{"continue":"no"}"#)));
    }

    #[test]
    fn misplaced_and_unknown_fields_are_ignored() {
        assert_eq!(
            decide_run(0, r#"{"permissionDecision":"deny","note":1}"#),
            Verdict::Allowed { explicit: false }
        );
    }

    #[test]
    fn invalid_json_is_a_failure() {
        assert!(bad_output(&decide_run(0, "{not json}")));
        assert!(bad_output(&decide_run(0, r#"{"a":1} trailing }"#)));
        assert!(bad_output(&decide_run(
            0,
            r#"{"hookSpecificOutput":{"permissionDecision":"deny"}}"#
        )));
        assert!(bad_output(&decide_run(
            0,
            r#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"deny"}}"#
        )));
        assert!(bad_output(&decide_run(0, &pre("nope", ""))));
        assert!(bad_output(&decide_run(
            0,
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":null}}"#
        )));
        assert_eq!(
            decide(&run(0, "{bad", ""), true),
            Verdict::Allowed { explicit: false },
            "no closing brace: plain text"
        );
        assert_eq!(
            decide(&run(0, "{not json}", ""), true),
            Verdict::Failed {
                failure: Failure::BadOutput(
                    "invalid JSON: key must be a string at line 1 column 2".into()
                ),
                blocks: true
            }
        );
    }

    #[test]
    fn arrays_strings_and_noise_are_plain_text() {
        assert_eq!(decide_run(0, "[1,2]"), Verdict::Allowed { explicit: false });
        assert_eq!(
            decide_run(0, "\"deny\""),
            Verdict::Allowed { explicit: false }
        );
        assert_eq!(
            decide_run(0, &format!("Shell ready\n{}", pre("deny", "x"))),
            Verdict::Allowed { explicit: false }
        );
    }

    #[test]
    fn several_json_lines() {
        assert_eq!(
            decide_run(0, "{\"a\":1}\n{\"b\":2}"),
            Verdict::Allowed { explicit: false }
        );
        assert!(bad_output(&decide_run(
            0,
            &format!("{{\"log\":true}}\n{}", pre("deny", "x"))
        )));
    }

    #[test]
    fn other_exit_codes_with_json() {
        assert_eq!(
            decide_run(1, &pre("deny", "exit 1 deny")),
            blocked("exit 1 deny")
        );
        assert_eq!(
            decide_run(1, &pre("allow", "")),
            Verdict::Allowed { explicit: true }
        );
        assert_eq!(
            decide(&run(1, &pre("allow", ""), ""), true),
            Verdict::Failed {
                failure: Failure::Exit(1),
                blocks: true
            }
        );
        assert_eq!(
            decide_run(3, "{nope}"),
            Verdict::Failed {
                failure: Failure::BadOutput(
                    "invalid JSON: key must be a string at line 1 column 2 (exit code 3)".into()
                ),
                blocks: false
            }
        );
    }
}
