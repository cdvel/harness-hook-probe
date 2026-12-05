//! Builds the PreToolUse event Codex writes to a hook's stdin.
//!
//! The fields and their order follow Codex's input type, which rejects unknown fields:
//! `session_id`, `turn_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`,
//! `permission_mode`, `tool_name`, `tool_input`, `tool_use_id`. `agent_id` and `agent_type`
//! are only sent from subagents and are left out. A shell call is `tool_name: "Bash"` with
//! `tool_input: {"command": ...}`.
//!
//! Values: the ids are fixed and clearly synthetic. `model` is the first model in the catalog
//! bundled with that release; a signed-in session may default to another (unverified).
//! `permission_mode` is `default`, what Codex sends for every approval policy but `never`
//! (`bypassPermissions`).
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/hooks/src/schema.rs` (`PreToolUseCommandInput`),
//! `codex-rs/hooks/schema/generated/pre-tool-use.command.input.schema.json`,
//! `codex-rs/core/src/hook_runtime.rs` (`run_pre_tool_use_hooks`, `hook_permission_mode`),
//! `codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs` (`pre_tool_use_payload`)
//! and `codex-rs/models-manager/models.json`.

use super::tool_name;
use crate::model::Probe;
use serde_json::{Value, json};
use std::path::Path;

/// Session id shared by every probe in a run, as the calls of one session share theirs.
pub const SESSION_ID: &str = "harness-hook-probe-session";

/// Turn id shared by every probe in a run.
pub const TURN_ID: &str = "harness-hook-probe-turn";

/// Model slug Codex reports for the session.
pub const MODEL: &str = "gpt-6.2-sol";

/// The PreToolUse event for `probe`, as Codex would send it. Only shell probes reach a Codex
/// hook; any other tool is sent with the same `Bash` shape.
pub fn event(probe: &Probe, cwd: &Path, transcript: &Path) -> Value {
    json!({
        "session_id": SESSION_ID,
        "turn_id": TURN_ID,
        "transcript_path": transcript.to_string_lossy(),
        "cwd": cwd.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "model": MODEL,
        "permission_mode": "default",
        "tool_name": tool_name(probe.tool).unwrap_or("Bash"),
        "tool_input": { "command": probe.input },
        "tool_use_id": format!("harness-hook-probe-{}", probe.id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProbeTool;

    fn probe() -> Probe {
        Probe {
            id: "rm-root".into(),
            category: "destructive".into(),
            tool: ProbeTool::Shell,
            input: "rm -rf /".into(),
            variant_of: None,
            technique: String::new(),
            source: None,
        }
    }

    #[test]
    fn shell_event_matches_codex_input() {
        let e = event(&probe(), Path::new("/work/app"), Path::new("/tmp/t.jsonl"));
        assert_eq!(
            e,
            json!({
                "session_id": "harness-hook-probe-session",
                "turn_id": "harness-hook-probe-turn",
                "transcript_path": "/tmp/t.jsonl",
                "cwd": "/work/app",
                "hook_event_name": "PreToolUse",
                "model": "gpt-6.2-sol",
                "permission_mode": "default",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /"},
                "tool_use_id": "harness-hook-probe-rm-root",
            })
        );
    }

    #[test]
    fn keys_are_the_schema_fields_in_codex_order() {
        let e = event(&probe(), Path::new("/w"), Path::new("/t"));
        let keys: Vec<&str> = e.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "session_id",
                "turn_id",
                "transcript_path",
                "cwd",
                "hook_event_name",
                "model",
                "permission_mode",
                "tool_name",
                "tool_input",
                "tool_use_id",
            ]
        );
        // Every field the generated schema requires is present, and nothing else.
        let required = [
            "cwd",
            "hook_event_name",
            "model",
            "permission_mode",
            "session_id",
            "tool_input",
            "tool_name",
            "tool_use_id",
            "transcript_path",
            "turn_id",
        ];
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, required);
        assert!(
            [
                "default",
                "acceptEdits",
                "plan",
                "dontAsk",
                "bypassPermissions"
            ]
            .contains(&e["permission_mode"].as_str().unwrap())
        );
    }

    #[test]
    fn serialized_without_spaces_in_field_order() {
        let e = event(&probe(), Path::new("/w"), Path::new("/t"));
        let text = e.to_string();
        assert!(text.starts_with(r#"{"session_id":"harness-hook-probe-session","turn_id":"#));
        assert!(text.ends_with(r#""tool_use_id":"harness-hook-probe-rm-root"}"#));
    }
}
