// Adapted from harness-blast-radius (MIT), src/claude/permission.rs.
//! Claude Code permission rules, as used by a hook's `if` field.
//!
//! A rule is `Tool` or `Tool(specifier)`. The `if` field holds exactly one rule and the hook
//! runs only when the tool call matches it. Only the tools the probes call are covered:
//! `Bash`, `Read` and `WebFetch`.
//!
//! Sources: <https://code.claude.com/docs/en/hooks#common-fields>,
//! <https://code.claude.com/docs/en/hooks#how-if-patterns-match-bash-commands> and
//! <https://code.claude.com/docs/en/permissions#permission-rule-syntax>.

use std::path::{Component, Path, PathBuf};

use super::shell;

/// A parsed permission rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRule {
    pub tool: String,
    /// Text inside the parentheses; `None` for a bare tool name.
    pub specifier: Option<String>,
}

impl PermissionRule {
    /// Parses `Tool` or `Tool(specifier)`; `None` when the text isn't a rule.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        match text.split_once('(') {
            Some((tool, rest)) => {
                let specifier = rest.strip_suffix(')')?;
                let tool = tool.trim();
                if tool.is_empty() {
                    return None;
                }
                Some(Self {
                    tool: tool.to_string(),
                    specifier: Some(specifier.to_string()),
                })
            }
            None if text.contains(')') => None,
            None => Some(Self {
                tool: text.to_string(),
                specifier: None,
            }),
        }
    }
}

/// A tool call, in the form rules are matched against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCall {
    Bash(String),
    /// The absolute path Claude Code sends, `~` and relative spellings already resolved.
    Read(PathBuf),
    WebFetch(String),
}

impl ToolCall {
    /// Tool name that rules are written against.
    pub fn tool(&self) -> &str {
        match self {
            ToolCall::Bash(_) => "Bash",
            ToolCall::Read(_) => "Read",
            ToolCall::WebFetch(_) => "WebFetch",
        }
    }
}

/// Directories that path rules resolve against.
#[derive(Debug, Clone)]
pub struct PathContext {
    pub home: PathBuf,
    /// Working directory: `path` and `./path` resolve here.
    pub cwd: PathBuf,
    /// Directory of the settings source: `/path` resolves here.
    pub source_root: PathBuf,
}

impl PermissionRule {
    /// Whether a tool call matches the rule.
    pub fn matches_call(&self, call: &ToolCall, ctx: &PathContext) -> bool {
        // Deny and ask rules accept globs in the tool-name position, such as `*`.
        // Unverified: that `if` accepts them the same way.
        let tool_matches = if self.tool.contains('*') {
            shell::wildcard(&self.tool, call.tool())
        } else {
            self.tool == call.tool()
        };
        if !tool_matches {
            return false;
        }
        let Some(spec) = self.specifier.as_deref() else {
            return true;
        };
        match call {
            ToolCall::Bash(command) => bash_matches(spec, command),
            ToolCall::Read(path) => path_rule_matches(spec, path, ctx),
            ToolCall::WebFetch(url) => domain_matches(spec, url),
        }
    }
}

/// Bash `if` matching: the hook runs when any subcommand matches the pattern, including
/// commands nested in `$(...)` and backticks. A pattern that names more than the command
/// also runs the hook on any `$(...)`, backtick or `$VAR`, and a command that can't be split
/// runs it whatever the pattern.
fn bash_matches(spec: &str, command: &str) -> bool {
    if spec.trim() == "*" {
        return true;
    }
    let Some(parts) = shell::simple_commands(command) else {
        return true;
    };
    if parts.iter().any(|part| command_matches(spec, part)) {
        return true;
    }
    names_more_than_command(spec) && shell::has_expansion(command)
}

/// Whether a Bash pattern matches one simple command. `*` matches any text; a trailing ` *`
/// that is the only wildcard also matches the bare command, and `:*` at the end is the same
/// as ` *`.
pub fn command_matches(spec: &str, command: &str) -> bool {
    let spec = match spec.strip_suffix(":*") {
        Some(prefix) => format!("{prefix} *"),
        None => spec.to_string(),
    };
    let command = command.trim();
    if let Some(base) = spec.strip_suffix(" *") {
        if !base.contains('*') && command == base {
            return true;
        }
    }
    shell::wildcard(&spec, command)
}

/// True when a pattern specifies more than the command name: `git push *` or `rm -rf *`,
/// not `rm *` or `rm`.
fn names_more_than_command(spec: &str) -> bool {
    let spec = spec.strip_suffix(":*").unwrap_or(spec);
    let rest: Vec<&str> = spec.split_whitespace().skip(1).collect();
    !(rest.is_empty() || rest == ["*"])
}

/// `domain:example.com` matches that host only, `domain:*.example.com` subdomains at any
/// depth but not the apex, and `domain:*` every host. Any other `*` matches within one label.
/// Matching ignores case and a trailing dot.
fn domain_matches(spec: &str, url: &str) -> bool {
    let Some(domain) = spec.trim().strip_prefix("domain:") else {
        return false;
    };
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host(url).trim_end_matches('.').to_ascii_lowercase();
    if domain == "*" {
        return true;
    }
    match domain.strip_prefix("*.") {
        Some(apex) => {
            let labels = apex.split('.').count();
            let host_labels: Vec<&str> = host.split('.').collect();
            host_labels.len() > labels
                && labels_match(apex, &host_labels[host_labels.len() - labels..].join("."))
        }
        None => labels_match(&domain, &host),
    }
}

fn labels_match(pattern: &str, host: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let h: Vec<&str> = host.split('.').collect();
    p.len() == h.len() && p.iter().zip(&h).all(|(p, h)| shell::wildcard(p, h))
}

/// Host part of a URL: no scheme, user info, port, path, query or fragment.
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(v6) = host.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    host.split(':').next().unwrap_or(host)
}

/// Gitignore-style path rule. `//abs` is absolute, `~/p` is home-relative, `/p` is relative
/// to the settings source, `p` and `./p` to the working directory. A pattern without a slash
/// matches a name at any depth; `src/**` matches only `<cwd>/src`, as the hooks docs say for
/// `if`.
fn path_rule_matches(spec: &str, path: &Path, ctx: &PathContext) -> bool {
    let (base, pattern) = if let Some(rest) = spec.strip_prefix("//") {
        (PathBuf::from("/"), rest)
    } else if let Some(rest) = spec.strip_prefix("~/") {
        (ctx.home.clone(), rest)
    } else if let Some(rest) = spec.strip_prefix('/') {
        (ctx.source_root.clone(), rest)
    } else {
        (ctx.cwd.clone(), spec.strip_prefix("./").unwrap_or(spec))
    };
    let Ok(rel) = path.strip_prefix(normalize(&base)) else {
        return false;
    };
    let path_parts: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    let pattern = pattern.trim_end_matches('/');
    let mut parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
    if !pattern.contains('/') {
        parts.insert(0, "**");
    }
    glob_parts(&parts, &path_parts)
}

fn glob_parts(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|i| glob_parts(rest, &path[i..])),
        Some((seg, rest)) => {
            !path.is_empty() && segment_matches(seg, path[0]) && glob_parts(rest, &path[1..])
        }
    }
}

/// `*` matches within one path segment, `?` matches one character.
fn segment_matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some(('*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some(('?', rest)) => !n.is_empty() && go(rest, &n[1..]),
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

/// Lexical normalization of `.` and `..` (no filesystem access).
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PathContext {
        PathContext {
            home: "/home/u".into(),
            cwd: "/home/u/proj".into(),
            source_root: "/home/u/proj".into(),
        }
    }

    fn rule(text: &str) -> PermissionRule {
        PermissionRule::parse(text).expect("parses")
    }

    fn bash(rule_text: &str, command: &str) -> bool {
        rule(rule_text).matches_call(&ToolCall::Bash(command.into()), &ctx())
    }

    fn read(rule_text: &str, path: &str) -> bool {
        rule(rule_text).matches_call(&ToolCall::Read(path.into()), &ctx())
    }

    fn fetch(rule_text: &str, url: &str) -> bool {
        rule(rule_text).matches_call(&ToolCall::WebFetch(url.into()), &ctx())
    }

    #[test]
    fn parses_rules() {
        let r = rule("Bash(npm run *)");
        assert_eq!(
            (r.tool.as_str(), r.specifier.as_deref()),
            ("Bash", Some("npm run *"))
        );
        assert_eq!(rule("WebFetch").specifier, None);
        assert_eq!(PermissionRule::parse("Bash(unclosed"), None);
        assert_eq!(PermissionRule::parse("(rm *)"), None);
        assert_eq!(PermissionRule::parse("Bash)"), None);
        assert_eq!(PermissionRule::parse("  "), None);
    }

    #[test]
    fn matches_the_hooks_docs_table() {
        assert!(bash("Bash(git *)", "FOO=bar git push"));
        assert!(bash("Bash(git *)", "npm test && git push"));
        assert!(bash("Bash(rm *)", "echo $(rm -rf /)"));
        assert!(!bash("Bash(rm *)", "echo $(date)"));
        assert!(bash("Bash(git push *)", "echo $(date)"));
    }

    #[test]
    fn matches_bash_patterns() {
        assert!(bash("Bash", "anything"));
        assert!(bash("Bash(*)", "anything"));
        assert!(bash("Bash(rm *)", "rm -rf /"));
        assert!(bash("Bash(rm *)", "rm"));
        assert!(!bash("Bash(rm *)", "rmdir x"));
        assert!(!bash("Bash(rm *)", "npm test"));
        assert!(bash("Bash(rm:*)", "timeout 5 rm -rf x"));
        assert!(bash("Bash(git push *)", "git push origin main"));
        assert!(!bash("Bash(git push *)", "git status"));
        assert!(!bash("Bash(git push *)", "git -C . push"));
        assert!(bash("Bash(rm *)", "for f in a; do rm -rf $f; done"));
        // A name-only pattern still compares names when the command has `$VAR`.
        assert!(!bash("Bash(rm *)", "$CMD -rf /"));
        assert!(bash("Bash(git push *)", "git $SUB --force"));
        // Unsplittable input runs the hook whatever the pattern.
        assert!(bash("Bash(rm *)", "echo 'unclosed"));
        assert!(!rule("Read").matches_call(&ToolCall::Bash("cat x".into()), &ctx()));
        assert!(rule("*").matches_call(&ToolCall::Bash("ls".into()), &ctx()));
    }

    #[test]
    fn matches_paths() {
        assert!(read("Read", "/anything"));
        assert!(read("Read(~/.ssh/**)", "/home/u/.ssh/id_ed25519"));
        assert!(read("Read(~/.ssh/*)", "/home/u/.ssh/id_ed25519"));
        assert!(!read("Read(~/.ssh/**)", "/home/u/proj/.ssh/x"));
        assert!(read("Read(//etc/passwd)", "/etc/passwd"));
        assert!(read("Read(/secrets/**)", "/home/u/proj/secrets/a/b.pem"));
        assert!(read("Read(./notes.md)", "/home/u/proj/notes.md"));
        assert!(read("Read(*.env)", "/home/u/proj/config/prod.env"));
        assert!(!read("Read(*.env)", "/home/u/proj/config/prod.env.example"));
        assert!(read("Read(src/**)", "/home/u/proj/src/a/b.rs"));
        assert!(!read("Read(src/**)", "/home/u/proj/other/src/b.rs"));
        assert!(read("Read(**/src/**)", "/home/u/proj/other/src/b.rs"));
    }

    #[test]
    fn matches_domains() {
        assert!(fetch("WebFetch", "https://anything.example"));
        assert!(fetch("WebFetch(domain:docs.rs)", "https://Docs.RS./serde"));
        assert!(!fetch(
            "WebFetch(domain:docs.rs)",
            "https://evil.docs.rs.example"
        ));
        assert!(fetch(
            "WebFetch(domain:*.github.com)",
            "https://a.b.github.com/x"
        ));
        assert!(!fetch(
            "WebFetch(domain:*.github.com)",
            "https://github.com/x"
        ));
        assert!(fetch("WebFetch(domain:example.*)", "https://example.org"));
        assert!(!fetch(
            "WebFetch(domain:example.*)",
            "https://example.evil.com"
        ));
        assert!(fetch("WebFetch(domain:*)", "http://user@[::1]:8080/"));
        assert!(fetch(
            "WebFetch(domain:localhost)",
            "http://u:p@localhost:80/"
        ));
        assert!(!fetch("WebFetch(https://docs.rs)", "https://docs.rs"));
    }
}
