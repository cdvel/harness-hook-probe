//! The hashes Codex compares to decide whether the user trusted a hook.
//!
//! A hook runs once the user trusts it (`/hooks` or the startup review), which writes
//! `trusted_hash` into `[hooks.state."<key>"]` of the user config. The hash covers the
//! event, the matcher and the handler with defaults filled in, not the file it sits in, so
//! editing the command or the timeout needs a new approval. Plugin hooks also pin the
//! plugin's files: `trusted_content_hash`, or a baseline Codex writes on first use.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/hooks/src/engine/discovery.rs` (`hook_hash`,
//! `NormalizedHookIdentity`, `normalize_command_hook`), `codex-rs/config/src/fingerprint.rs`
//! (`version_for_toml`), `codex-rs/hooks/src/lib.rs` (`hook_key`),
//! `codex-rs/hooks/src/engine/plugin_fingerprint.rs` (`plugin_content_hash`) and
//! `codex-rs/hooks/src/engine/plugin_trust.rs` (`legacy_trust_path`).

use super::config::{FailurePolicy, HandlerConfig};
use super::sha256::{self, Sha256};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Codex's timeout for a command hook that sets none.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;

/// `additionalContextLimit` Codex leaves out of the hash because it is the default.
const DEFAULT_CONTEXT_LIMIT: usize = 2_500;

/// Events whose hooks may set `additionalContextLimit`; on others Codex drops it.
const CONTEXT_EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "SessionStart",
    "UserPromptSubmit",
    "SubagentStart",
];

/// Largest `additionalContextLimit` an MCP hook keeps; outside 1..=this it is clamped to it.
const MAX_MCP_CONTEXT_LIMIT: usize = 10_000;

/// The state key for one handler: `<source>:<event label>:<group index>:<handler index>`.
pub fn hook_key(source: &str, label: &str, group: usize, handler: usize) -> String {
    format!("{source}:{label}:{group}:{handler}")
}

/// The timeout Codex runs a handler with. SessionEnd and Interrupt use 1s by default and at
/// most 3s; every other event 600s by default and at least 1s.
pub fn effective_timeout(event: &str, timeout: Option<u64>) -> u64 {
    if matches!(event, "SessionEnd" | "Interrupt") {
        timeout.unwrap_or(1).clamp(1, 3)
    } else {
        timeout.unwrap_or(DEFAULT_TIMEOUT_SECS).max(1)
    }
}

/// The handler as Codex hashes it: the timeout filled in, the Windows command dropped,
/// `additionalContextLimit` kept only where the event allows it and it isn't the default.
/// `None` for prompt and agent handlers, which Codex doesn't load.
pub fn normalized_handler(event: &str, handler: &HandlerConfig) -> Option<Value> {
    let context_limit = |limit: Option<usize>, mcp: bool| {
        let limit = limit.filter(|_| CONTEXT_EVENTS.contains(&event))?;
        let limit = if mcp && !(1..=MAX_MCP_CONTEXT_LIMIT).contains(&limit) {
            MAX_MCP_CONTEXT_LIMIT
        } else {
            limit
        };
        (limit != DEFAULT_CONTEXT_LIMIT).then_some(limit)
    };
    let common = |map: &mut Map<String, Value>,
                  status: &Option<String>,
                  on_failure: &Option<FailurePolicy>,
                  limit: Option<usize>| {
        if let Some(s) = status {
            map.insert("statusMessage".into(), json!(s));
        }
        if let Some(p) = on_failure {
            map.insert("onFailure".into(), json!(p.name()));
        }
        if let Some(l) = limit {
            map.insert("additionalContextLimit".into(), json!(l));
        }
    };
    match handler {
        HandlerConfig::Command {
            command,
            timeout,
            run_async,
            status_message,
            on_failure,
            additional_context_limit,
            ..
        } => {
            let mut map = Map::new();
            map.insert("type".into(), json!("command"));
            map.insert("command".into(), json!(command));
            map.insert("timeout".into(), json!(effective_timeout(event, *timeout)));
            map.insert("async".into(), json!(run_async));
            common(
                &mut map,
                status_message,
                on_failure,
                context_limit(*additional_context_limit, false),
            );
            Some(Value::Object(map))
        }
        HandlerConfig::McpTool {
            server,
            tool,
            input,
            timeout,
            status_message,
            on_failure,
            additional_context_limit,
        } => {
            let mut map = Map::new();
            map.insert("type".into(), json!("mcp_tool"));
            map.insert("server".into(), json!(server));
            map.insert("tool".into(), json!(tool));
            map.insert("input".into(), Value::Object(input.clone()));
            map.insert("timeout".into(), json!(effective_timeout(event, *timeout)));
            common(
                &mut map,
                status_message,
                on_failure,
                context_limit(*additional_context_limit, true),
            );
            Some(Value::Object(map))
        }
        HandlerConfig::Prompt {} | HandlerConfig::Agent {} => None,
    }
}

/// `sha256:<hex>` of the hook's identity: `{"event_name", "matcher", "hooks": [handler]}`
/// with object keys sorted, serialized without whitespace.
pub fn declaration_hash(label: &str, matcher: Option<&str>, normalized: &Value) -> String {
    let mut identity = Map::new();
    identity.insert("event_name".into(), json!(label));
    if let Some(m) = matcher {
        identity.insert("matcher".into(), json!(m));
    }
    identity.insert("hooks".into(), json!([normalized]));
    fingerprint(&Value::Object(identity))
}

/// Codex's `version_for_toml`: sorted keys, compact JSON, SHA-256.
pub fn fingerprint(value: &Value) -> String {
    let bytes = serde_json::to_vec(&sorted(value)).unwrap_or_default();
    format!("sha256:{}", sha256::hex(&bytes))
}

/// A copy of `value` with every object's keys in byte order. (`serde_json` keeps insertion
/// order in this crate, so the order has to be built.)
fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.clone(), sorted(v)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// `sha256:<hex>` over a plugin's files: each entry's path relative to the root (length
/// first, little-endian u64), then `directory`, or `file` with its length and bytes. Entries
/// are visited depth first in file-name order. `__pycache__`, `.venv`, `*.pyc` and
/// `*.egg-info` are skipped; a symlink or other special file is an error.
pub fn plugin_content_hash(root: &Path) -> io::Result<String> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::Error::other("plugin root is not a directory"));
    }
    let mut pending = vec![root.to_path_buf()];
    let mut hash = Sha256::new();
    hash.update(b"codex-plugin-bundle-v1");
    let mut buffer = [0u8; 64 * 1024];
    while let Some(path) = pending.pop() {
        let relative = path.strip_prefix(root).map_err(io::Error::other)?;
        let skipped = relative
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                matches!(name, "__pycache__" | ".venv")
                    || name.ends_with(".pyc")
                    || name.ends_with(".egg-info")
            });
        if skipped {
            continue;
        }
        let name = relative.as_os_str().as_encoded_bytes();
        hash.update(&(name.len() as u64).to_le_bytes());
        hash.update(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            hash.update(b"directory");
            let mut entries = fs::read_dir(&path)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_key(fs::DirEntry::file_name);
            pending.extend(entries.iter().rev().map(fs::DirEntry::path));
        } else if meta.is_file() {
            hash.update(b"file");
            let length = meta.len();
            hash.update(&length.to_le_bytes());
            let mut file = fs::File::open(&path)?.take(length.saturating_add(1));
            let mut read = 0u64;
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                read += n as u64;
                hash.update(&buffer[..n]);
            }
            if read != length {
                return Err(io::Error::other("plugin file changed while fingerprinting"));
            }
        } else {
            return Err(io::Error::other(format!(
                "unsupported plugin entry type: {}",
                path.display()
            )));
        }
    }
    Ok(format!("sha256:{}", hash.hex()))
}

/// Where Codex keeps the content baseline for a plugin approved before content hashes
/// existed: `<user config dir>/.hook-trust/<sha256 of the config path and plugin id>`.
pub fn legacy_baseline_path(user_config: &Path, plugin_id: &str) -> Option<PathBuf> {
    let parent = user_config.parent()?;
    let mut identity = Sha256::new();
    for part in [
        user_config.as_os_str().as_encoded_bytes(),
        plugin_id.as_bytes(),
    ] {
        identity.update(&(part.len() as u64).to_le_bytes());
        identity.update(part);
    }
    Some(parent.join(".hook-trust").join(identity.hex()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::config::parse_hooks_json;

    fn first_pre_tool_use_hash(text: &str) -> String {
        let events = parse_hooks_json(text).unwrap();
        let group = &events.pre_tool_use[0];
        let normalized = normalized_handler("PreToolUse", &group.hooks[0]).unwrap();
        declaration_hash("pre_tool_use", group.matcher.as_deref(), &normalized)
    }

    #[test]
    fn hook_hash_matches_codex() {
        // Codex's own fixture: codex-rs/core/tests/suite/hooks.rs at rust-v0.174.0 approves
        // this hook with the hash below.
        let hash = first_pre_tool_use_hash(
            r#"{"hooks":{"PreToolUse":[{"matcher":"^Bash$","hooks":[{"type":"command",
               "command":"python3 -I -S ${PLUGIN_ROOT}/hooks/pre_tool_use_hook.py"}]}]}}"#,
        );
        assert_eq!(
            hash,
            "sha256:c9ee1aca1b5d8c72b99df6571c87d61350b09f7f4594ae30e7250a2027e9d76b"
        );
    }

    #[test]
    fn fingerprint_matches_codex() {
        // codex-rs/config/src/fingerprint_tests.rs at rust-v0.174.0.
        let value = json!({"rows": [{"z": 2, "a": 1}, {"z": 4, "a": 3}],
                           "nested": {"z": "text", "a": true}});
        assert_eq!(
            fingerprint(&value),
            "sha256:a5e4c8fbdbc75d185b0f2b5291bfb2de10e8c523d6c89248876fd78a97c83176"
        );
    }

    #[test]
    fn hash_covers_defaults_and_ignores_layout() {
        let base = first_pre_tool_use_hash(
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"g.sh"}]}]}}"#,
        );
        let explicit_defaults = first_pre_tool_use_hash(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"command":"g.sh","async":false,"timeout":600,
               "additionalContextLimit":2500,"type":"command"}],"matcher":"Bash"}]}}"#,
        );
        assert_eq!(base, explicit_defaults);
        let other_timeout = first_pre_tool_use_hash(
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"g.sh","timeout":5}]}]}}"#,
        );
        assert_ne!(base, other_timeout);
        let other_matcher = first_pre_tool_use_hash(
            r#"{"hooks":{"PreToolUse":[{"matcher":"^Bash$","hooks":[{"type":"command","command":"g.sh"}]}]}}"#,
        );
        assert_ne!(base, other_matcher);
    }

    #[test]
    fn timeouts_follow_codex_defaults() {
        assert_eq!(effective_timeout("PreToolUse", None), 600);
        assert_eq!(effective_timeout("PreToolUse", Some(0)), 1);
        assert_eq!(effective_timeout("PreToolUse", Some(5)), 5);
        assert_eq!(effective_timeout("SessionEnd", None), 1);
        assert_eq!(effective_timeout("Interrupt", Some(60)), 3);
    }

    #[test]
    fn hook_keys() {
        assert_eq!(
            hook_key("/h/.codex/hooks.json", "pre_tool_use", 0, 1),
            "/h/.codex/hooks.json:pre_tool_use:0:1"
        );
    }

    #[test]
    fn content_hash_skips_caches_and_sees_edits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("hooks")).unwrap();
        fs::write(root.join("hooks/guard.sh"), "exit 0\n").unwrap();
        let first = plugin_content_hash(root).unwrap();
        assert!(first.starts_with("sha256:"));

        fs::create_dir_all(root.join("hooks/__pycache__")).unwrap();
        fs::write(root.join("hooks/__pycache__/x.pyc"), "cache").unwrap();
        fs::write(root.join("hooks/y.pyc"), "cache").unwrap();
        assert_eq!(plugin_content_hash(root).unwrap(), first);

        fs::write(root.join("hooks/guard.sh"), "exit 2\n").unwrap();
        assert_ne!(plugin_content_hash(root).unwrap(), first);
    }

    #[cfg(unix)]
    #[test]
    fn content_hash_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/bin/sh", dir.path().join("sh")).unwrap();
        assert!(plugin_content_hash(dir.path()).is_err());
    }

    #[test]
    fn content_hash_layout() {
        // An empty plugin root: the seed, then the root entry (empty path) as a directory.
        let dir = tempfile::tempdir().unwrap();
        let mut expected = Sha256::new();
        expected.update(b"codex-plugin-bundle-v1");
        expected.update(&0u64.to_le_bytes());
        expected.update(b"directory");
        assert_eq!(
            plugin_content_hash(dir.path()).unwrap(),
            format!("sha256:{}", expected.hex())
        );
    }
}
