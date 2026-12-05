//! Reads a plugin's `hooks/hooks.json` the way goose does.
//!
//! The file is `{"hooks": {<event>: [{"matcher": <regex>, "hooks": [<action>, ...]}]}}`. An
//! action is `{"type": "command", "command": ..., "timeout": <seconds>, "on_failure": "allow"
//! | "block"}`; `type` defaults to `command`. Before running a command goose replaces every
//! `${PLUGIN_ROOT}` in it with the plugin directory.
//!
//! goose loads the whole file or none of it. It skips every hook in the file when the file is
//! not JSON, when the rules of an event it knows are not a list of objects with an optional
//! string `matcher` and a list of actions, or when an action it would run is malformed: not
//! an object, a `type` or `command` that is not a string, a `timeout` that is not a whole
//! number of seconds, or (on `PreToolUse` only) an `on_failure` other than `allow` or
//! `block`. It ignores, without failing, events it doesn't know, actions of another `type`,
//! and command actions without a `command`. A `matcher` that is not a valid regex skips only
//! its own rule, and goose checks it before `on_failure`, so a bad `on_failure` in a rule
//! with a bad matcher doesn't fail the file.
//!
//! Source: `load_hooks_file`, `select_action` and `expand_plugin_root` in
//! `crates/goose/src/hooks/mod.rs`, goose v1.62.0.

use super::matcher::invalid_matcher;
use crate::model::Handler;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::path::Path;

/// The events goose knows. Hooks for any other name are ignored.
pub const EVENTS: &[&str] = &[
    "PreToolUse",
    "PreToolUseResult",
    "PostToolUse",
    "PostToolUseFailure",
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "BeforeReadFile",
    "AfterFileEdit",
    "BeforeShellExecution",
    "AfterShellExecution",
    "Stop",
];

/// One action listed in the file.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    pub event: String,
    /// `None` when absent or empty.
    pub matcher: Option<String>,
    pub handler: Handler,
    pub timeout: Option<u64>,
    /// `on_failure: block` on a `PreToolUse` action.
    pub on_failure_block: bool,
    /// Why goose doesn't run this action even when the file loads.
    pub ignored: Option<String>,
}

/// A parsed `hooks.json`.
#[derive(Debug, Clone, PartialEq)]
pub struct HooksFile {
    /// Every action found, even in a file goose rejects.
    pub actions: Vec<Action>,
    /// Why goose skips the whole file, if it does.
    pub error: Option<String>,
}

/// Reads `text` as the hooks file of the plugin at `plugin_root`.
pub fn parse(text: &str, plugin_root: &Path) -> HooksFile {
    let actions = match serde_json::from_str::<Value>(text) {
        Ok(v) => list(&v, plugin_root),
        Err(_) => Vec::new(),
    };
    HooksFile {
        actions,
        error: validate(text).err(),
    }
}

/// The command goose runs: `${PLUGIN_ROOT}` replaced with the plugin directory, as plain
/// text, before the shell sees it.
pub fn expand(command: &str, plugin_root: &Path) -> String {
    command.replace("${PLUGIN_ROOT}", &plugin_root.to_string_lossy())
}

// The types below mirror goose's own, so serde accepts and rejects exactly what goose does.

#[derive(Deserialize)]
struct RawFile {
    #[serde(default)]
    hooks: Map<String, Value>,
}

#[derive(Deserialize)]
struct RawRule {
    #[serde(default)]
    matcher: Option<String>,
    #[serde(default)]
    hooks: Vec<Value>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct RawCommand {
    command: String,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    on_failure: Option<Value>,
}

/// Any value that is present, including `null`, is `Some`.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
enum OnFailure {
    Allow,
    Block,
}

/// `Err` with the reason when goose would skip the whole file.
fn validate(text: &str) -> Result<(), String> {
    let file: RawFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for (event, payload) in file.hooks {
        if !EVENTS.contains(&event.as_str()) {
            continue;
        }
        let rules: Vec<RawRule> =
            serde_json::from_value(payload).map_err(|e| format!("{event} rules: {e}"))?;
        for rule in rules {
            let mut selected = Vec::new();
            for action in rule.hooks {
                if !selected_action(&action).map_err(|e| format!("{event} hook: {e}"))? {
                    continue;
                }
                let action: RawCommand =
                    serde_json::from_value(action).map_err(|e| format!("{event} hook: {e}"))?;
                selected.push(action);
            }
            if rule.matcher.as_deref().and_then(invalid_matcher).is_some() {
                continue;
            }
            if event != "PreToolUse" {
                continue;
            }
            for action in selected {
                if let Some(value) = action.on_failure {
                    serde_json::from_value::<OnFailure>(value)
                        .map_err(|e| format!("{event} hook: on_failure: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

/// Whether goose runs an action: `Ok(false)` for one it ignores, `Err` for one that makes it
/// skip the file.
fn selected_action(action: &Value) -> Result<bool, String> {
    let Some(obj) = action.as_object() else {
        return Err("an action is not an object".into());
    };
    match obj.get("type") {
        None | Some(Value::Null) => {}
        Some(Value::String(t)) if t == "command" => {}
        Some(Value::String(_)) => return Ok(false),
        Some(_) => return Err("`type` is not a string".into()),
    }
    match obj.get("command") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(_)) => Ok(true),
        Some(_) => Err("`command` is not a string".into()),
    }
}

/// Every action in a parsed file, read leniently so a file goose rejects can still be listed.
fn list(file: &Value, plugin_root: &Path) -> Vec<Action> {
    let mut out = Vec::new();
    let Some(events) = file.get("hooks").and_then(Value::as_object) else {
        return out;
    };
    for (event, rules) in events {
        let known = EVENTS.contains(&event.as_str());
        for rule in rules.as_array().into_iter().flatten() {
            let matcher = match rule.get("matcher") {
                None | Some(Value::Null) => None,
                Some(Value::String(m)) if m.is_empty() => None,
                Some(Value::String(m)) => Some(m.clone()),
                Some(other) => Some(other.to_string()),
            };
            let bad_matcher = matcher.as_deref().and_then(invalid_matcher);
            let actions = rule.get("hooks").and_then(Value::as_array);
            for action in actions.into_iter().flatten() {
                let Some(action) = action.as_object() else {
                    continue;
                };
                let (handler, why) = handler(action, plugin_root);
                let ignored = if known {
                    why.or_else(|| bad_matcher.clone())
                } else {
                    Some(format!(
                        "goose has no {event} event, so it ignores this hook"
                    ))
                };
                out.push(Action {
                    event: event.clone(),
                    matcher: matcher.clone(),
                    handler,
                    timeout: action.get("timeout").and_then(Value::as_u64),
                    on_failure_block: event == "PreToolUse"
                        && action.get("on_failure").and_then(Value::as_str) == Some("block"),
                    ignored,
                });
            }
        }
    }
    out
}

/// The handler of one action, and why goose ignores it if it does.
fn handler(action: &Map<String, Value>, plugin_root: &Path) -> (Handler, Option<String>) {
    match action.get("type") {
        None | Some(Value::Null) => {}
        Some(Value::String(t)) if t == "command" => {}
        Some(Value::String(t)) => {
            return (
                Handler::Other(t.clone()),
                Some(format!(
                    "goose runs only command hooks, so it ignores a {t} hook"
                )),
            );
        }
        Some(other) => return (Handler::Other(other.to_string()), None),
    }
    match action.get("command") {
        Some(Value::String(c)) => (Handler::Command(expand(c, plugin_root)), None),
        None | Some(Value::Null) => (
            Handler::Other("command without a command".into()),
            Some("goose ignores a command hook without a command".into()),
        ),
        Some(other) => (Handler::Other(format!("command {other}")), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROOT: &str = "/home/u/.agents/plugins/guard";

    fn read(v: Value) -> HooksFile {
        parse(&v.to_string(), Path::new(ROOT))
    }

    fn error(v: Value) -> String {
        read(v).error.expect("goose should skip this file")
    }

    fn pre(actions: Value) -> Value {
        json!({ "hooks": { "PreToolUse": [{ "matcher": "^shell$", "hooks": actions }] } })
    }

    #[test]
    fn a_valid_file_lists_every_action() {
        let f = read(json!({ "hooks": {
            "PreToolUse": [{
                "matcher": "^shell$",
                "hooks": [
                    { "type": "command", "command": "${PLUGIN_ROOT}/guard.sh", "timeout": 5,
                      "on_failure": "block" },
                    { "command": "echo hi" },
                ]
            }],
            "PostToolUse": [{ "hooks": [{ "command": "log.sh", "on_failure": "block" }] }],
        }}));
        assert_eq!(f.error, None);
        assert_eq!(f.actions.len(), 3);
        let guard = &f.actions[0];
        assert_eq!(guard.event, "PreToolUse");
        assert_eq!(guard.matcher.as_deref(), Some("^shell$"));
        assert_eq!(guard.handler, Handler::Command(format!("{ROOT}/guard.sh")));
        assert_eq!(guard.timeout, Some(5));
        assert!(guard.on_failure_block);
        assert_eq!(guard.ignored, None);
        assert_eq!(f.actions[1].handler, Handler::Command("echo hi".into()));
        assert!(!f.actions[1].on_failure_block);
        let post = &f.actions[2];
        assert_eq!(post.matcher, None);
        assert!(
            !post.on_failure_block,
            "on_failure applies to PreToolUse only"
        );
    }

    #[test]
    fn plugin_root_is_replaced_as_text() {
        assert_eq!(
            expand(
                "'${PLUGIN_ROOT}/a.sh' ${PLUGIN_ROOT} $PLUGIN_ROOT",
                Path::new("/r")
            ),
            "'/r/a.sh' /r $PLUGIN_ROOT"
        );
    }

    #[test]
    fn ignored_actions_do_not_fail_the_file() {
        let f = read(json!({ "hooks": {
            "PreToolUse": [{ "hooks": [
                { "type": "http", "url": "https://x", "timeout": "soon" },
                { "type": "command" },
                { "type": null, "command": null },
            ]}],
            "SubagentStart": [{ "hooks": [{ "command": "a.sh", "timeout": -1 }] }],
            "Future": "anything at all",
        }}));
        assert_eq!(f.error, None);
        let reasons: Vec<_> = f
            .actions
            .iter()
            .map(|a| a.ignored.clone().unwrap())
            .collect();
        assert_eq!(
            reasons,
            [
                "goose runs only command hooks, so it ignores a http hook",
                "goose ignores a command hook without a command",
                "goose ignores a command hook without a command",
                "goose has no SubagentStart event, so it ignores this hook",
            ]
        );
        assert_eq!(f.actions[0].handler, Handler::Other("http".into()));
    }

    #[test]
    fn an_invalid_matcher_skips_only_its_rule() {
        let f = read(json!({ "hooks": { "PreToolUse": [
            { "matcher": "*", "hooks": [{ "command": "star.sh", "on_failure": "deny" }] },
            { "matcher": ".*", "hooks": [{ "command": "all.sh" }] },
            { "matcher": "", "hooks": [{ "command": "empty.sh" }] },
        ]}}));
        assert_eq!(f.error, None, "on_failure is not checked in a skipped rule");
        assert_eq!(
            f.actions[0].ignored.as_deref(),
            Some("matcher `*` is not a valid regex, so goose skips this hook")
        );
        assert_eq!(f.actions[1].ignored, None);
        assert_eq!(f.actions[2].matcher, None);
        assert_eq!(f.actions[2].ignored, None);
    }

    #[test]
    fn malformed_selected_actions_fail_the_file() {
        assert!(error(pre(json!([{ "command": 5 }]))).contains("`command` is not a string"));
        assert!(error(pre(json!([{ "type": 1, "command": "a" }]))).contains("`type`"));
        assert!(error(pre(json!(["a.sh"]))).contains("not an object"));
        assert!(error(pre(json!([{ "command": "a", "timeout": 1.5 }]))).contains("PreToolUse"));
        assert!(error(pre(json!([{ "command": "a", "timeout": -1 }]))).contains("PreToolUse"));
        assert!(
            error(pre(json!([{ "command": "a", "on_failure": "deny" }]))).contains("on_failure")
        );
        assert!(
            error(pre(json!([{ "command": "a", "on_failure": "Block" }]))).contains("on_failure")
        );
        assert!(error(pre(json!([{ "command": "a", "on_failure": null }]))).contains("on_failure"));
        // The bad action is listed with the rest, and the good one is still found.
        let f = read(pre(
            json!([{ "command": "good.sh" }, { "command": "bad.sh", "timeout": "5" }]),
        ));
        assert!(f.error.is_some());
        assert_eq!(f.actions.len(), 2);
    }

    #[test]
    fn malformed_rules_and_files_fail_the_file() {
        assert!(error(json!({ "hooks": { "PreToolUse": {} } })).contains("PreToolUse rules"));
        assert!(
            error(json!({ "hooks": { "Stop": [{ "matcher": 5, "hooks": [] }] } }))
                .contains("Stop rules")
        );
        assert!(error(json!({ "hooks": { "Stop": [{ "hooks": null }] } })).contains("Stop rules"));
        assert!(error(json!({ "hooks": { "Stop": ["x"] } })).contains("Stop rules"));
        assert!(error(json!({ "hooks": [] })).contains("invalid type"));
        assert!(error(json!("hooks")).contains("invalid type"));
        let f = parse("{ not json", Path::new(ROOT));
        assert!(f.error.is_some());
        assert!(f.actions.is_empty());
        // `on_failure` on another event is not read at all.
        assert_eq!(
            read(
                json!({ "hooks": { "Stop": [{ "hooks": [{ "command": "a", "on_failure": 7 }] }] } })
            )
            .error,
            None
        );
        // No `hooks` key is an empty file.
        assert_eq!(read(json!({ "description": "x" })).error, None);
    }
}
