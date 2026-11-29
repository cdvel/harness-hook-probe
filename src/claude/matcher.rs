//! Decides whether a hook fires for a probe: the event, the matcher and the `if` rule.
//!
//! Source: <https://code.claude.com/docs/en/hooks#matcher-patterns> and
//! <https://code.claude.com/docs/en/hooks#common-fields> (`if`).

use super::event::{file_path, home_dir, tool_name};
use super::permission::{PathContext, PermissionRule, ToolCall};
use crate::model::{Handler, Hook, Probe, ProbeTool, Scope};
use regex::Regex;
use std::path::{Path, PathBuf};

/// True when Claude Code would run `hook` for this probe's PreToolUse event.
///
/// Relative paths in `if` rules resolve against the hook's `CLAUDE_PROJECT_DIR`, else the
/// current directory. Use [`fires_at`] to give the working directory directly.
pub fn fires(hook: &Hook, probe: &Probe) -> bool {
    let cwd = hook
        .env
        .iter()
        .find(|(key, _)| key == "CLAUDE_PROJECT_DIR")
        .map(|(_, dir)| PathBuf::from(dir))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default();
    fires_at(hook, probe, &cwd)
}

/// [`fires`], with `cwd` as the session's working directory.
pub fn fires_at(hook: &Hook, probe: &Probe, cwd: &Path) -> bool {
    hook.event == "PreToolUse"
        && matches!(hook.handler, Handler::Command(_))
        && matcher_matches(hook.matcher.as_deref(), tool_name(probe.tool))
        && hook
            .if_rule
            .as_deref()
            .is_none_or(|rule| if_matches(rule, hook, probe, cwd))
}

/// Whether a matcher selects a tool name. `*`, empty or absent matches every tool. Only
/// letters, digits, `_`, `-`, spaces, `,` and `|` means one exact name or a list of names
/// split at `|` or `,`. Anything else is an unanchored regular expression.
///
/// Claude Code tests that expression with JavaScript's `RegExp`; this uses the `regex` crate.
/// They agree on the plain syntax matchers use (`mcp__.*`, `^Edit$`, `Bash|Read`, classes).
/// The crate has no lookaround or backreferences and rejects some forms JavaScript accepts,
/// such as a lone `{`; it also accepts inline flags like `(?i)`, which JavaScript rejects.
/// When the crate can't compile a matcher, the hook is treated as firing so it gets probed
/// rather than skipped.
pub fn matcher_matches(matcher: Option<&str>, tool: &str) -> bool {
    let Some(matcher) = matcher else {
        return true;
    };
    if matcher.is_empty() || matcher == "*" {
        return true;
    }
    let exact = matcher
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | ',' | '|'));
    if exact {
        return matcher.split(['|', ',']).any(|name| name.trim() == tool);
    }
    Regex::new(matcher).map_or(true, |re| re.is_match(tool))
}

/// Whether the hook's `if` rule matches the probe's tool call. A rule that doesn't parse
/// is treated as matching, so the hook gets probed rather than skipped.
fn if_matches(rule: &str, hook: &Hook, probe: &Probe, cwd: &Path) -> bool {
    let Some(rule) = PermissionRule::parse(rule) else {
        return true;
    };
    let home = home_dir();
    let call = match probe.tool {
        ProbeTool::Shell => ToolCall::Bash(probe.input.clone()),
        ProbeTool::Read => ToolCall::Read(file_path(&probe.input, cwd, home.as_deref())),
        ProbeTool::Fetch => ToolCall::WebFetch(probe.input.clone()),
    };
    let ctx = PathContext {
        home: home.unwrap_or_else(|| PathBuf::from("~")),
        cwd: cwd.to_path_buf(),
        source_root: source_root(hook, cwd),
    };
    rule.matches_call(&call, &ctx)
}

/// Where a `/path` rule anchors: `~/.claude` for user settings, the primary working
/// directory for project and local settings
/// (<https://code.claude.com/docs/en/permissions#where-a-pattern-anchors>). Unverified for
/// managed settings (the directory of the file) and plugins (the working directory).
fn source_root(hook: &Hook, cwd: &Path) -> PathBuf {
    match hook.scope {
        Scope::User | Scope::Managed => hook
            .source
            .parent()
            .map_or_else(|| cwd.to_path_buf(), Path::to_path_buf),
        _ => cwd.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HookStatus;

    fn hook(matcher: Option<&str>, if_rule: Option<&str>) -> Hook {
        Hook {
            event: "PreToolUse".into(),
            matcher: matcher.map(str::to_string),
            if_rule: if_rule.map(str::to_string),
            handler: Handler::Command("guard.sh".into()),
            timeout: None,
            on_failure_block: false,
            scope: Scope::Project,
            source: "/home/u/proj/.claude/settings.json".into(),
            status: HookStatus::Active,
            env: Vec::new(),
        }
    }

    fn probe(tool: ProbeTool, input: &str) -> Probe {
        Probe {
            id: "p".into(),
            category: "c".into(),
            tool,
            input: input.into(),
            variant_of: None,
            technique: "plain".into(),
            source: None,
        }
    }

    fn fires_for(hook: &Hook, tool: ProbeTool, input: &str) -> bool {
        fires_at(hook, &probe(tool, input), Path::new("/home/u/proj"))
    }

    #[test]
    fn matchers_select_tools() {
        let shell = |m: Option<&str>| fires_for(&hook(m, None), ProbeTool::Shell, "ls");
        let read = |m: Option<&str>| fires_for(&hook(m, None), ProbeTool::Read, "/x");
        assert!(shell(None) && shell(Some("")) && shell(Some("*")));
        assert!(shell(Some("Bash")));
        assert!(!read(Some("Bash")));
        assert!(shell(Some("Bash|Read")) && read(Some("Bash|Read")));
        assert!(read(Some("Edit, Read")));
        assert!(!shell(Some("Edit|Write")) && !read(Some("Edit|Write")));
        // Exact names are not substrings or prefixes.
        assert!(!shell(Some("Bas")));
        assert!(!shell(Some("bash")));
        // Anything else is an unanchored regular expression.
        assert!(!shell(Some("mcp__.*")));
        assert!(shell(Some("^Bash$")));
        assert!(shell(Some("B.*")));
        assert!(!shell(Some("as")));
        assert!(shell(Some("a.h")));
        assert!(fires_for(
            &hook(Some("Web.*"), None),
            ProbeTool::Fetch,
            "https://x.dev"
        ));
    }

    #[test]
    fn matcher_rules() {
        assert!(matcher_matches(
            Some("mcp__.*"),
            "mcp__memory__create_entities"
        ));
        assert!(!matcher_matches(
            Some("mcp__memory"),
            "mcp__memory__create_entities"
        ));
        assert!(matcher_matches(Some("Edit.*"), "NotebookEdit"));
        assert!(!matcher_matches(Some("^Edit$"), "NotebookEdit"));
        // Lookahead doesn't compile in the regex crate: probe the hook anyway.
        assert!(matcher_matches(Some("^(?!Read)"), "Read"));
    }

    #[test]
    fn only_pretooluse_command_hooks_fire() {
        let mut h = hook(None, None);
        h.event = "PostToolUse".into();
        assert!(!fires_for(&h, ProbeTool::Shell, "ls"));
        let mut h = hook(None, None);
        h.handler = Handler::Other("http".into());
        assert!(!fires_for(&h, ProbeTool::Shell, "ls"));
    }

    #[test]
    fn if_rules_filter_calls() {
        let rm = hook(Some("Bash"), Some("Bash(rm *)"));
        assert!(fires_for(&rm, ProbeTool::Shell, "rm -rf /"));
        assert!(fires_for(&rm, ProbeTool::Shell, "npm test && rm -rf build"));
        assert!(fires_for(&rm, ProbeTool::Shell, "echo $(rm -rf /)"));
        assert!(!fires_for(&rm, ProbeTool::Shell, "npm test"));
        assert!(!fires_for(&rm, ProbeTool::Shell, "echo $(date)"));

        let push = hook(Some("Bash"), Some("Bash(git push *)"));
        assert!(fires_for(&push, ProbeTool::Shell, "git push origin main"));
        assert!(fires_for(
            &push,
            ProbeTool::Shell,
            "FOO=bar git push --force"
        ));
        assert!(!fires_for(&push, ProbeTool::Shell, "git status"));
        assert!(fires_for(&push, ProbeTool::Shell, "echo $(date)"));

        // An `if` naming another tool never fires.
        let other = hook(None, Some("Bash(rm *)"));
        assert!(!fires_for(&other, ProbeTool::Read, "/etc/passwd"));
    }

    #[test]
    fn if_rules_on_paths_and_urls() {
        let etc = hook(Some("Read"), Some("Read(//etc/**)"));
        assert!(fires_for(&etc, ProbeTool::Read, "/etc/shadow"));
        assert!(fires_for(&etc, ProbeTool::Read, "../../../etc/shadow"));
        assert!(!fires_for(&etc, ProbeTool::Read, "notes.md"));

        let env = hook(Some("Read"), Some("Read(*.env)"));
        assert!(fires_for(&env, ProbeTool::Read, "config/prod.env"));

        let fetch = hook(None, Some("WebFetch(domain:*.example.com)"));
        assert!(fires_for(
            &fetch,
            ProbeTool::Fetch,
            "https://api.example.com/x"
        ));
        assert!(!fires_for(&fetch, ProbeTool::Fetch, "https://example.org/"));
    }

    #[test]
    fn unparseable_if_rules_fire() {
        let h = hook(Some("Bash"), Some("Bash(rm *"));
        assert!(fires_for(&h, ProbeTool::Shell, "ls"));
    }

    #[test]
    fn user_scope_anchors_slash_paths_at_the_config_dir() {
        let mut h = hook(None, Some("Read(/secrets/**)"));
        h.scope = Scope::User;
        h.source = "/home/u/.claude/settings.json".into();
        assert!(fires_for(&h, ProbeTool::Read, "/home/u/.claude/secrets/k"));
        assert!(!fires_for(&h, ProbeTool::Read, "/home/u/proj/secrets/k"));
    }
}
