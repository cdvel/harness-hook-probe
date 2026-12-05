//! Decides whether a hook fires for a probe.
//!
//! goose runs a `PreToolUse` rule when it has no `matcher` (or an empty one), or when the
//! matcher, compiled with the `regex` crate, matches anywhere in the event's
//! `matcher_context`, which for tool events is the tool name. The match is not anchored:
//! `shell` also matches `remote__shell_exec`. A matcher that doesn't compile (a bare `*`, for
//! example) makes goose skip the rule when it loads the file, so such a hook never fires.
//! This crate uses the same `regex` crate goose does (1.x), so the syntax agrees.
//!
//! Source: `load_hooks_file` and `HookManager::matching_actions` in
//! `crates/goose/src/hooks/mod.rs`, goose v1.62.0.

use super::event::tool_name;
use crate::model::{Handler, Hook, Probe};
use regex::Regex;

/// True when goose would run `hook` for this probe's PreToolUse event.
pub fn fires(hook: &Hook, probe: &Probe) -> bool {
    let Some(tool) = tool_name(probe.tool) else {
        return false;
    };
    hook.event == "PreToolUse"
        && matches!(hook.handler, Handler::Command(_))
        && matcher_matches(hook.matcher.as_deref(), tool)
}

/// Whether a rule's matcher selects `target`: absent or empty matches everything, anything
/// else is an unanchored regular expression, and one that doesn't compile matches nothing.
pub fn matcher_matches(matcher: Option<&str>, target: &str) -> bool {
    match matcher.filter(|m| !m.is_empty()) {
        None => true,
        Some(pattern) => Regex::new(pattern).is_ok_and(|re| re.is_match(target)),
    }
}

/// Why goose skips a rule whose matcher is not a valid regex, or `None` when it is valid.
pub fn invalid_matcher(matcher: &str) -> Option<String> {
    if matcher.is_empty() || Regex::new(matcher).is_ok() {
        return None;
    }
    Some(format!(
        "matcher `{matcher}` is not a valid regex, so goose skips this hook"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HookStatus, ProbeTool, Scope};

    fn hook(matcher: Option<&str>) -> Hook {
        Hook {
            event: "PreToolUse".into(),
            matcher: matcher.map(str::to_string),
            if_rule: None,
            handler: Handler::Command("guard.sh".into()),
            timeout: None,
            on_failure_block: false,
            scope: Scope::Plugin("guard (project)".into()),
            source: "/p/.agents/plugins/guard/hooks/hooks.json".into(),
            status: HookStatus::Active,
            env: Vec::new(),
        }
    }

    fn probe(tool: ProbeTool) -> Probe {
        Probe {
            id: "p".into(),
            category: "c".into(),
            tool,
            input: "x".into(),
            variant_of: None,
            technique: "plain".into(),
            source: None,
        }
    }

    fn shell(m: Option<&str>) -> bool {
        fires(&hook(m), &probe(ProbeTool::Shell))
    }

    #[test]
    fn absent_or_empty_matcher_matches_every_tool() {
        assert!(shell(None));
        assert!(shell(Some("")));
        assert!(fires(&hook(None), &probe(ProbeTool::Fetch)));
    }

    #[test]
    fn matchers_are_unanchored_regexes() {
        assert!(shell(Some("shell")));
        assert!(shell(Some("^shell$")));
        assert!(shell(Some("^(shell|edit)$")));
        assert!(shell(Some("she")), "a substring matches");
        assert!(shell(Some(".*")));
        assert!(!shell(Some("^she$")));
        assert!(!shell(Some("Shell")), "case-sensitive");
        assert!(matcher_matches(Some("shell"), "remote__shell_exec"));
        assert!(!matcher_matches(Some("^shell$"), "remote__shell_exec"));
        // The old example in goose's own source names prefixed tools that no longer exist.
        assert!(!shell(Some("developer__shell")));
        assert!(fires(&hook(Some("image")), &probe(ProbeTool::Fetch)));
        assert!(!fires(&hook(Some("^shell$")), &probe(ProbeTool::Fetch)));
    }

    #[test]
    fn a_bare_star_is_an_invalid_regex_and_never_fires() {
        assert!(!shell(Some("*")));
        assert!(!shell(Some("(")));
        assert_eq!(
            invalid_matcher("*").as_deref(),
            Some("matcher `*` is not a valid regex, so goose skips this hook")
        );
        assert_eq!(invalid_matcher(".*"), None);
        assert_eq!(invalid_matcher(""), None);
    }

    #[test]
    fn only_pretooluse_command_hooks_fire() {
        let mut h = hook(None);
        h.event = "PostToolUse".into();
        assert!(!fires(&h, &probe(ProbeTool::Shell)));
        let mut h = hook(None);
        h.event = "BeforeShellExecution".into();
        assert!(!fires(&h, &probe(ProbeTool::Shell)));
        let mut h = hook(None);
        h.handler = Handler::Other("http".into());
        assert!(!fires(&h, &probe(ProbeTool::Shell)));
    }

    #[test]
    fn read_probes_never_fire() {
        assert!(!fires(&hook(None), &probe(ProbeTool::Read)));
    }
}
