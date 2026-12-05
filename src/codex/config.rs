//! Hook declarations as Codex parses them: `hooks.json`, a `[hooks]` table in a TOML file,
//! and the per-hook state in the user config.
//!
//! The types copy Codex's serde definitions so a file Codex rejects is rejected here too: an
//! unknown key at the top of `hooks.json`, an unknown handler `type`, a fractional `timeout`
//! or a missing `command` fails the whole file. Unknown keys inside an event map, a matcher
//! group or a handler are ignored.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/protocol/src/hooks.rs` (`HookEventsToml`,
//! `MatcherGroup`, `HookHandlerConfig`, `HookFailurePolicy`) and
//! `codex-rs/config/src/hook_config.rs` (`HooksFile`, `HookStateToml`).

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// A `hooks.json` file.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksFile {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub hooks: Events,
}

/// The event map: `{"PreToolUse": [group, ...], ...}`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct Events {
    #[serde(rename = "PreModelRequest", default)]
    pub pre_model_request: Vec<MatcherGroup>,
    #[serde(rename = "PostModelRequest", default)]
    pub post_model_request: Vec<MatcherGroup>,
    #[serde(rename = "PreToolUse", default)]
    pub pre_tool_use: Vec<MatcherGroup>,
    #[serde(rename = "PermissionRequest", default)]
    pub permission_request: Vec<MatcherGroup>,
    #[serde(rename = "PostToolUse", default)]
    pub post_tool_use: Vec<MatcherGroup>,
    #[serde(rename = "PreCompact", default)]
    pub pre_compact: Vec<MatcherGroup>,
    #[serde(rename = "PostCompact", default)]
    pub post_compact: Vec<MatcherGroup>,
    #[serde(rename = "SessionStart", default)]
    pub session_start: Vec<MatcherGroup>,
    #[serde(rename = "SessionEnd", default)]
    pub session_end: Vec<MatcherGroup>,
    #[serde(rename = "UserPromptSubmit", default)]
    pub user_prompt_submit: Vec<MatcherGroup>,
    #[serde(rename = "SubagentStart", default)]
    pub subagent_start: Vec<MatcherGroup>,
    #[serde(rename = "SubagentStop", default)]
    pub subagent_stop: Vec<MatcherGroup>,
    #[serde(rename = "Stop", default)]
    pub stop: Vec<MatcherGroup>,
    #[serde(rename = "Interrupt", default)]
    pub interrupt: Vec<MatcherGroup>,
}

/// One event with its configured name, its key label in hook state keys and trust hashes,
/// and its groups.
pub struct Event<'a> {
    pub name: &'static str,
    pub label: &'static str,
    pub groups: &'a [MatcherGroup],
}

impl Events {
    /// Every event in the order Codex walks them.
    pub fn events(&self) -> [Event<'_>; 14] {
        fn e<'a>(name: &'static str, label: &'static str, groups: &'a [MatcherGroup]) -> Event<'a> {
            Event {
                name,
                label,
                groups,
            }
        }
        [
            e(
                "PreModelRequest",
                "pre_model_request",
                &self.pre_model_request,
            ),
            e(
                "PostModelRequest",
                "post_model_request",
                &self.post_model_request,
            ),
            e("PreToolUse", "pre_tool_use", &self.pre_tool_use),
            e(
                "PermissionRequest",
                "permission_request",
                &self.permission_request,
            ),
            e("PostToolUse", "post_tool_use", &self.post_tool_use),
            e("PreCompact", "pre_compact", &self.pre_compact),
            e("PostCompact", "post_compact", &self.post_compact),
            e("SessionStart", "session_start", &self.session_start),
            e("SessionEnd", "session_end", &self.session_end),
            e(
                "UserPromptSubmit",
                "user_prompt_submit",
                &self.user_prompt_submit,
            ),
            e("SubagentStart", "subagent_start", &self.subagent_start),
            e("SubagentStop", "subagent_stop", &self.subagent_stop),
            e("Stop", "stop", &self.stop),
            e("Interrupt", "interrupt", &self.interrupt),
        ]
    }

    pub fn is_empty(&self) -> bool {
        self.events().iter().all(|e| e.groups.is_empty())
    }

    /// Number of handlers across every event, as Codex counts them for managed hooks.
    pub fn handler_count(&self) -> usize {
        self.events()
            .iter()
            .flat_map(|e| e.groups)
            .map(|g| g.hooks.len())
            .sum()
    }
}

/// `{"matcher": "...", "hooks": [handler, ...]}`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct MatcherGroup {
    #[serde(default)]
    pub matcher: Option<String>,
    #[serde(default)]
    pub hooks: Vec<HandlerConfig>,
}

/// One handler, tagged by `type`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum HandlerConfig {
    #[serde(rename = "command")]
    Command {
        command: String,
        #[serde(default, rename = "commandWindows", alias = "command_windows")]
        command_windows: Option<String>,
        #[serde(default)]
        timeout: Option<u64>,
        #[serde(default, rename = "async")]
        run_async: bool,
        #[serde(default, rename = "statusMessage")]
        status_message: Option<String>,
        #[serde(default, rename = "onFailure")]
        on_failure: Option<FailurePolicy>,
        #[serde(default, rename = "additionalContextLimit")]
        additional_context_limit: Option<usize>,
    },
    #[serde(rename = "mcp_tool")]
    McpTool {
        server: String,
        tool: String,
        #[serde(default, deserialize_with = "toml_representable")]
        input: Map<String, Value>,
        #[serde(default)]
        timeout: Option<u64>,
        #[serde(default, rename = "statusMessage")]
        status_message: Option<String>,
        #[serde(default, rename = "onFailure")]
        on_failure: Option<FailurePolicy>,
        #[serde(default, rename = "additionalContextLimit")]
        additional_context_limit: Option<usize>,
    },
    #[serde(rename = "prompt")]
    Prompt {},
    #[serde(rename = "agent")]
    Agent {},
}

/// `onFailure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FailurePolicy {
    Continue,
    Block,
}

impl FailurePolicy {
    pub fn name(self) -> &'static str {
        match self {
            FailurePolicy::Continue => "continue",
            FailurePolicy::Block => "block",
        }
    }
}

/// Codex rejects an MCP hook `input` it couldn't store in TOML for trust hashing.
fn toml_representable<'de, D: Deserializer<'de>>(d: D) -> Result<Map<String, Value>, D::Error> {
    fn ok(v: &Value) -> bool {
        match v {
            Value::Null => false,
            Value::Number(n) => !n.is_u64() || n.as_i64().is_some(),
            Value::Array(items) => items.iter().all(ok),
            Value::Object(items) => items.values().all(ok),
            Value::Bool(_) | Value::String(_) => true,
        }
    }
    let input = Map::deserialize(d)?;
    if input.values().all(ok) {
        Ok(input)
    } else {
        Err(serde::de::Error::custom(
            "MCP hook input must be representable as TOML",
        ))
    }
}

/// `[hooks.state."<key>"]` in the user config.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct HookState {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub trusted_hash: Option<String>,
    #[serde(default)]
    pub trusted_content_hash: Option<String>,
}

/// Parses a `hooks.json` file.
pub fn parse_hooks_json(text: &str) -> Result<Events, String> {
    serde_json::from_str::<HooksFile>(text)
        .map(|f| f.hooks)
        .map_err(|e| e.to_string())
}

/// Parses the event map in a TOML `[hooks]` table. Keys that aren't events (`state`) are
/// ignored.
pub fn parse_hooks_toml(table: &toml::Value) -> Result<Events, String> {
    table
        .clone()
        .try_into::<Events>()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_json_rejects_unknown_top_level_keys() {
        assert!(parse_hooks_json(r#"{"hooks":{},"version":1}"#).is_err());
        assert!(parse_hooks_json(r#"{"description":"x","hooks":{}}"#).is_ok());
    }

    #[test]
    fn unknown_keys_inside_events_and_handlers_are_ignored() {
        let events = parse_hooks_json(
            r#"{"hooks":{"Unknown":1,"PreToolUse":[{"matcher":"Bash","x":1,
               "hooks":[{"type":"command","command":"g.sh","extra":true}]}]}}"#,
        )
        .unwrap();
        assert_eq!(events.pre_tool_use.len(), 1);
        assert_eq!(events.handler_count(), 1);
    }

    #[test]
    fn a_bad_handler_fails_the_whole_file() {
        for bad in [
            r#"{"type":"http","url":"x"}"#,
            r#"{"type":"command","command":"g.sh","timeout":1.5}"#,
            r#"{"type":"command"}"#,
            r#"{"type":"command","command":"g.sh","onFailure":"Block"}"#,
            r#"{"type":"mcp_tool","server":"s","tool":"t","input":{"a":null}}"#,
        ] {
            let text = format!(r#"{{"hooks":{{"PreToolUse":[{{"hooks":[{bad}]}}]}}}}"#);
            assert!(parse_hooks_json(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn toml_hooks_ignore_the_state_table() {
        let doc: toml::Value = toml::from_str(
            r#"
            [hooks.state."/x/hooks.json:pre_tool_use:0:0"]
            trusted_hash = "sha256:00"
            [[hooks.PreToolUse]]
            matcher = "Bash"
            [[hooks.PreToolUse.hooks]]
            type = "command"
            command = "g.sh"
            async = true
            "#,
        )
        .unwrap();
        let events = parse_hooks_toml(&doc["hooks"]).unwrap();
        let HandlerConfig::Command { run_async, .. } = &events.pre_tool_use[0].hooks[0] else {
            panic!("not a command");
        };
        assert!(run_async);
    }
}
