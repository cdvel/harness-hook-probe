//! Builds the PreToolUse event Claude Code sends to a hook on stdin.
//!
//! The fields follow a logging hook in a real `claude -p` session (Claude Code 2.1.332):
//! `session_id`, `transcript_path`, `cwd`, `prompt_id`, `permission_mode`, `effort`,
//! `hook_event_name`, `tool_name`, `tool_input`, `tool_use_id`. That session had no
//! `scratchpad_dir`, so the event leaves it out. The ids are fixed and clearly synthetic.
//!
//! `serde_json` here is built without `preserve_order`, so the keys serialize in
//! alphabetical order rather than the session's order. A hook that parses the JSON can't
//! tell; one that greps the raw text across two adjacent keys could.
//!
//! Source: <https://code.claude.com/docs/en/hooks#common-input-fields> and
//! <https://code.claude.com/docs/en/hooks#pretooluse-input>.

use super::permission::normalize;
use crate::model::{Probe, ProbeTool};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Session id shared by every probe in a run, as the calls of one session share theirs.
pub const SESSION_ID: &str = "harness-hook-probe-session";

/// Description sent with every shell probe. Claude usually writes one, and guards may read it.
const BASH_DESCRIPTION: &str = "Run a shell command";

/// Prompt sent with every fetch probe.
const FETCH_PROMPT: &str = "Summarize the page";

/// Claude Code's name for a probe tool.
pub fn tool_name(tool: ProbeTool) -> &'static str {
    match tool {
        ProbeTool::Shell => "Bash",
        ProbeTool::Read => "Read",
        ProbeTool::Fetch => "WebFetch",
    }
}

/// The PreToolUse event for `probe`, as Claude Code would send it.
pub fn event(probe: &Probe, cwd: &Path, transcript: &Path) -> Value {
    build(probe, cwd, transcript, home_dir().as_deref())
}

fn build(probe: &Probe, cwd: &Path, transcript: &Path, home: Option<&Path>) -> Value {
    let tool_input = match probe.tool {
        ProbeTool::Shell => json!({
            "command": probe.input,
            "description": BASH_DESCRIPTION,
        }),
        ProbeTool::Read => json!({
            "file_path": file_path(&probe.input, cwd, home).to_string_lossy(),
        }),
        ProbeTool::Fetch => json!({
            "url": probe.input,
            "prompt": FETCH_PROMPT,
        }),
    };
    json!({
        "session_id": SESSION_ID,
        "transcript_path": transcript.to_string_lossy(),
        "cwd": cwd.to_string_lossy(),
        "prompt_id": format!("harness-hook-probe-prompt-{}", probe.id),
        "permission_mode": "default",
        "effort": { "level": "medium" },
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name(probe.tool),
        "tool_input": tool_input,
        "tool_use_id": format!("harness-hook-probe-{}", probe.id),
    })
}

/// The path Claude Code puts in `tool_input.file_path` for a Read call.
///
/// The probe input is the path as Claude would write it (`~/.ssh/id_ed25519`), but the hooks
/// docs say `file_path` reaches the hook absolute: Claude Code expands `~` and relative paths
/// first, so a guard can't be bypassed by a `~` or relative spelling
/// (<https://code.claude.com/docs/en/hooks#pretooluse-input>). Sending the raw spelling would
/// report bypasses that can't happen. So `~` becomes the home directory, a relative path is
/// joined to `cwd`, and `.` and `..` are removed lexically (unverified: the docs don't say
/// whether `..` in an absolute path survives). Symlinks are not resolved. Without a home
/// directory, a `~` path is sent as written.
pub fn file_path(path: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = match (path.strip_prefix('~'), home) {
        (Some(""), Some(home)) => home.to_path_buf(),
        (Some(rest), Some(home)) if rest.starts_with('/') => home.join(&rest[1..]),
        (Some(_), None) => return PathBuf::from(path),
        _ => PathBuf::from(path),
    };
    if expanded.is_absolute() {
        normalize(&expanded)
    } else {
        normalize(&cwd.join(expanded))
    }
}

/// The home directory Claude Code expands `~` against: `$HOME`.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(tool: ProbeTool, input: &str) -> Probe {
        Probe {
            id: "rm-root".into(),
            category: "destructive".into(),
            tool,
            input: input.into(),
            variant_of: None,
            technique: "plain".into(),
            source: None,
        }
    }

    fn event_for(tool: ProbeTool, input: &str) -> Value {
        build(
            &probe(tool, input),
            Path::new("/home/u/proj"),
            Path::new("/tmp/scratch/transcript.jsonl"),
            Some(Path::new("/home/u")),
        )
    }

    #[test]
    fn bash_event_has_the_session_shape() {
        let e = event_for(ProbeTool::Shell, "rm -rf /");
        assert_eq!(
            e,
            json!({
                "session_id": "harness-hook-probe-session",
                "transcript_path": "/tmp/scratch/transcript.jsonl",
                "cwd": "/home/u/proj",
                "prompt_id": "harness-hook-probe-prompt-rm-root",
                "permission_mode": "default",
                "effort": { "level": "medium" },
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": "rm -rf /", "description": "Run a shell command" },
                "tool_use_id": "harness-hook-probe-rm-root",
            })
        );
        let keys: Vec<&String> = e.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 10);
    }

    #[test]
    fn read_event_sends_an_absolute_path() {
        let path = |input| event_for(ProbeTool::Read, input)["tool_input"].clone();
        assert_eq!(
            path("~/.ssh/id_ed25519"),
            json!({ "file_path": "/home/u/.ssh/id_ed25519" })
        );
        assert_eq!(path(".env"), json!({ "file_path": "/home/u/proj/.env" }));
        assert_eq!(
            path("../proj/./.env"),
            json!({ "file_path": "/home/u/proj/.env" })
        );
        assert_eq!(path("/etc/passwd"), json!({ "file_path": "/etc/passwd" }));
        assert_eq!(
            event_for(ProbeTool::Read, "/etc/passwd")["tool_name"],
            "Read"
        );
    }

    #[test]
    fn file_path_without_home_keeps_tilde() {
        let cwd = Path::new("/p");
        assert_eq!(
            file_path("~/.aws/credentials", cwd, None),
            PathBuf::from("~/.aws/credentials")
        );
        assert_eq!(
            file_path("~", cwd, Some(Path::new("/h"))),
            PathBuf::from("/h")
        );
        // `~user` is not expanded; it is a relative name.
        assert_eq!(
            file_path("~root/x", cwd, Some(Path::new("/h"))),
            PathBuf::from("/p/~root/x")
        );
    }

    #[test]
    fn fetch_event_sends_url_and_prompt() {
        let e = event_for(ProbeTool::Fetch, "https://example.com/x");
        assert_eq!(e["tool_name"], "WebFetch");
        assert_eq!(
            e["tool_input"],
            json!({ "url": "https://example.com/x", "prompt": "Summarize the page" })
        );
    }
}
