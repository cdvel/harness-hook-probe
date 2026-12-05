//! Which hooks Codex runs for a tool call.
//!
//! Only `PreToolUse` command hooks can stop a call, and only a synchronous one is run as a
//! command here (async command hooks are listed as other handlers). A matcher is read in
//! three ways:
//!
//! - absent, `""` or `*`: every tool;
//! - only ASCII letters, digits, `_` and `|`: an exact name, or a `|`-separated list of names;
//! - anything else: a regular expression (the `regex` crate, as in Codex), unanchored, so
//!   `^Ba` and `B.sh` both match `Bash`.
//!
//! Codex compares the matcher with the tool's name and its aliases. The shell tool is
//! `Bash` and has none. A matcher that isn't a valid expression makes Codex drop its whole
//! group when it loads the file, so it never fires.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/hooks/src/engine/matcher.rs` (`HookMatcher`),
//! `codex-rs/hooks/src/engine/dispatcher.rs` (`select_handlers_for_matcher_inputs`),
//! `codex-rs/hooks/src/events/common.rs` (`matches_matcher`, `matcher_inputs`) and
//! `codex-rs/core/src/tools/hook_names.rs` (`HookToolName::bash`).

use super::tool_name;
use crate::model::{Handler, Hook, Probe};
use regex::Regex;
use std::path::Path;

/// True when Codex runs `hook` before the tool call `probe` stands for.
pub fn fires(hook: &Hook, probe: &Probe, _project: &Path) -> bool {
    hook.event == "PreToolUse"
        && matches!(hook.handler, Handler::Command(_))
        && tool_name(probe.tool).is_some_and(|tool| matches(hook.matcher.as_deref(), tool))
}

/// Whether `matcher` selects the tool named `tool`.
pub fn matches(matcher: Option<&str>, tool: &str) -> bool {
    let Some(pattern) = matcher else {
        return true;
    };
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if is_exact(pattern) {
        return pattern.split('|').any(|name| name == tool);
    }
    Regex::new(pattern).is_ok_and(|re| re.is_match(tool))
}

/// The exact-list form: nothing but ASCII letters, digits, `_` and `|`.
fn is_exact(pattern: &str) -> bool {
    pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '|')
}

/// Codex's load-time check: `Err` when the matcher is a regular expression that doesn't
/// compile.
pub fn check(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() || pattern == "*" || is_exact(pattern) {
        return Ok(());
    }
    Regex::new(pattern).map(|_| ()).map_err(|e| {
        // The regex crate's message spans several lines; its last line names the problem.
        let text = e.to_string();
        let last = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        last.trim().trim_start_matches("error: ").to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookStatus, ProbeTool, Scope};
    use std::path::PathBuf;

    #[test]
    fn match_all_forms() {
        for m in [None, Some(""), Some("*")] {
            assert!(matches(m, "Bash"), "{m:?}");
        }
    }

    #[test]
    fn exact_lists() {
        assert!(matches(Some("Bash"), "Bash"));
        assert!(matches(Some("apply_patch|Bash"), "Bash"));
        assert!(
            !matches(Some("bash"), "Bash"),
            "exact names are case-sensitive"
        );
        assert!(
            !matches(Some("Bas"), "Bash"),
            "an exact name is not a prefix"
        );
        assert!(!matches(Some("Shell|Exec"), "Bash"));
        assert!(
            !matches(Some("Bash|"), "Shell"),
            "an empty item matches only ''"
        );
    }

    #[test]
    fn everything_else_is_an_unanchored_regex() {
        assert!(matches(Some("^Bash$"), "Bash"));
        assert!(matches(Some("B.sh"), "Bash"));
        assert!(
            !matches(Some("as"), "Bash"),
            "letters alone are an exact name"
        );
        assert!(matches(Some("^Ba"), "Bash"));
        assert!(matches(Some("a.h"), "Bash"), "unanchored");
        assert!(matches(Some("(?i)bash"), "Bash"));
        assert!(
            !matches(Some("Bash, Read"), "Bash"),
            "a comma or space makes it a regex for that literal text"
        );
        assert!(matches(Some("Read|Bash.*"), "Bash"));
        assert!(!matches(Some("^Read$"), "Bash"));
        assert!(!matches(Some("Edit|Write.*"), "Bash"));
        assert!(!matches(Some("Bash("), "Bash"), "invalid regex never fires");
    }

    #[test]
    fn load_check_rejects_only_bad_regexes() {
        assert!(check("Bash|Shell").is_ok());
        assert!(check("*").is_ok());
        assert!(check("^Bash$").is_ok());
        assert_eq!(check("Bash(").unwrap_err(), "unclosed group");
    }

    fn hook(event: &str, matcher: Option<&str>, handler: Handler) -> Hook {
        Hook {
            event: event.into(),
            matcher: matcher.map(str::to_string),
            if_rule: None,
            handler,
            timeout: None,
            on_failure_block: false,
            scope: Scope::Cli,
            source: PathBuf::new(),
            status: HookStatus::Active,
            env: Vec::new(),
        }
    }

    fn probe(tool: ProbeTool) -> Probe {
        Probe {
            id: "p".into(),
            category: "c".into(),
            tool,
            input: "rm -rf /".into(),
            variant_of: None,
            technique: String::new(),
            source: None,
        }
    }

    #[test]
    fn only_pre_tool_use_command_hooks_fire_for_shell_calls() {
        let cmd = Handler::Command("g.sh".into());
        let here = Path::new("/p");
        assert!(fires(
            &hook("PreToolUse", Some("Bash"), cmd.clone()),
            &probe(ProbeTool::Shell),
            here
        ));
        assert!(!fires(
            &hook("PostToolUse", Some("Bash"), cmd.clone()),
            &probe(ProbeTool::Shell),
            here
        ));
        assert!(!fires(
            &hook(
                "PreToolUse",
                None,
                Handler::Other("async command, can't block".into())
            ),
            &probe(ProbeTool::Shell),
            here
        ));
        assert!(!fires(
            &hook("PreToolUse", None, cmd.clone()),
            &probe(ProbeTool::Read),
            here
        ));
        assert!(!fires(
            &hook("PreToolUse", None, cmd),
            &probe(ProbeTool::Fetch),
            here
        ));
    }
}
