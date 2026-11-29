//! Finds the hooks Claude Code will run for a project, across managed, user, project, local
//! and plugin scopes.

use super::load::{Kind, Scope as SettingsScope};
use super::paths::Paths;
use super::plugins;
use super::resolve::{Origin, Resolved, resolve};
use crate::model::{Handler, Hook, HookStatus, Scope};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Where to look. `None` fields fall back to the environment and platform defaults.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub project: PathBuf,
    /// Home directory (default `$HOME`).
    pub home: Option<PathBuf>,
    /// Claude config directory (default `$CLAUDE_CONFIG_DIR`, else `<home>/.claude`).
    pub config_dir: Option<PathBuf>,
    /// Managed policy directory (default per platform).
    pub managed_dir: Option<PathBuf>,
}

/// The discovered hooks plus notes on anything that changes which hooks run.
#[derive(Debug, Clone, Default)]
pub struct Discovery {
    pub hooks: Vec<Hook>,
    /// For example "disableAllHooks is set in ~/.claude/settings.json".
    pub notes: Vec<String>,
}

/// Events on which Claude Code evaluates a handler's `if` rule. On any other event a handler
/// with `if` set doesn't run.
const IF_EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PermissionRequest",
    "PermissionDenied",
    "PreSkillShellCommand",
];

/// Path placeholders Claude Code substitutes in exec-form hooks and exports to every hook.
const PLACEHOLDERS: &[&str] = &[
    "CLAUDE_PROJECT_DIR",
    "CLAUDE_PLUGIN_ROOT",
    "CLAUDE_PLUGIN_DATA",
];

/// Every hook handler Claude Code sees for `opts.project`, in load order: user, project,
/// local and managed settings, then enabled plugins by id. Identical handlers are listed once.
pub fn discover(opts: &Options) -> anyhow::Result<Discovery> {
    let paths = Paths::new(
        &opts.project,
        opts.home.clone(),
        opts.config_dir.clone(),
        opts.managed_dir.clone(),
    )?;
    let r = resolve(paths);
    let mut notes = Vec::new();
    for ignored in &r.loaded.ignored {
        notes.push(format!(
            "{} is ignored ({})",
            r.paths.display(&ignored.path),
            ignored.reason
        ));
    }
    flag_notes(&r, &mut notes);

    let project_dir = r.paths.project.display().to_string();
    let mut hooks = Vec::new();

    for (_, source, doc) in r.loaded.of_kind(Kind::Settings) {
        let Some(events) = doc.get("hooks") else {
            continue;
        };
        let origin = Origin::Settings(source.scope);
        let ctx = Context {
            scope: settings_scope(source.scope),
            source: &source.path,
            status: r.hook_status(origin),
            env: vec![("CLAUDE_PROJECT_DIR".into(), project_dir.clone())],
        };
        add_hooks(&mut hooks, events, &ctx);
    }

    let display = |p: &Path| r.paths.display(p);
    for plugin in plugins::enabled(&r, &mut notes) {
        let scope = plugin.enabled_scope(&r);
        let origin = Origin::Plugin {
            managed: scope == SettingsScope::Managed,
            repo: scope.is_repo(),
        };
        let env = vec![
            ("CLAUDE_PROJECT_DIR".to_string(), project_dir.clone()),
            (
                "CLAUDE_PLUGIN_ROOT".to_string(),
                plugin.root.display().to_string(),
            ),
            (
                "CLAUDE_PLUGIN_DATA".to_string(),
                plugin.data_dir.display().to_string(),
            ),
        ];
        for file in plugins::hook_files(&plugin, &display, &mut notes) {
            let ctx = Context {
                scope: Scope::Plugin(plugin.id.clone()),
                source: &file.path,
                status: r.hook_status(origin),
                env: env.clone(),
            };
            add_hooks(&mut hooks, &file.events, &ctx);
        }
    }

    frontmatter_note(&r.paths, &mut notes);
    Ok(Discovery {
        hooks: dedupe(hooks),
        notes,
    })
}

fn settings_scope(scope: SettingsScope) -> Scope {
    match scope {
        SettingsScope::User => Scope::User,
        SettingsScope::Project => Scope::Project,
        SettingsScope::Local => Scope::Local,
        SettingsScope::Managed => Scope::Managed,
    }
}

/// What every hook from one file shares.
struct Context<'a> {
    scope: Scope,
    source: &'a Path,
    status: HookStatus,
    env: Vec<(String, String)>,
}

/// Add each handler in an event map: `{event: [{matcher, hooks: [handler, ...]}, ...]}`.
/// Malformed groups and handlers are skipped.
fn add_hooks(out: &mut Vec<Hook>, events: &Value, ctx: &Context) {
    let Value::Object(events) = events else {
        return;
    };
    for (event, groups) in events {
        for group in groups.as_array().into_iter().flatten() {
            let matcher = match group.get("matcher") {
                None | Some(Value::Null) => None,
                Some(Value::String(m)) if m.is_empty() => None,
                Some(Value::String(m)) => Some(m.clone()),
                Some(other) => Some(other.to_string()),
            };
            let handlers = group.get("hooks").and_then(Value::as_array);
            for h in handlers.into_iter().flatten() {
                if h.is_object() {
                    out.push(hook(event, matcher.clone(), h, ctx));
                }
            }
        }
    }
}

fn hook(event: &str, matcher: Option<String>, h: &Value, ctx: &Context) -> Hook {
    let if_rule = h.get("if").and_then(Value::as_str).map(str::to_string);
    let mut status = ctx.status.clone();
    if status.runs() && if_rule.is_some() && !IF_EVENTS.contains(&event) {
        status = HookStatus::Ignored(format!(
            "{event} doesn't evaluate `if`, so a hook that sets it doesn't run"
        ));
    }
    Hook {
        event: event.to_string(),
        matcher,
        if_rule,
        handler: handler(h),
        timeout: timeout(h.get("timeout")),
        on_failure_block: h.get("onFailure").and_then(Value::as_str) == Some("block"),
        scope: ctx.scope.clone(),
        source: ctx.source.to_path_buf(),
        status,
        env: ctx.env.clone(),
    }
}

/// `type: command` becomes a shell command; every other type, and a command hook that is
/// malformed or runs in PowerShell, is listed as `Other`.
fn handler(h: &Value) -> Handler {
    let kind = match h.get("type") {
        None => return Handler::Other("missing type".into()),
        Some(Value::String(kind)) => kind.as_str(),
        Some(other) => return Handler::Other(other.to_string()),
    };
    if kind != "command" {
        return Handler::Other(kind.to_string());
    }
    let Some(command) = h.get("command").and_then(Value::as_str) else {
        return Handler::Other("command without a command".into());
    };
    // An async hook runs in the background and can't block the tool call, so probing it
    // would credit it with blocks the harness never applies.
    let is_async = |key| h.get(key).and_then(Value::as_bool) == Some(true);
    if is_async("async") || is_async("asyncRewake") {
        return Handler::Other("async command, can't block".into());
    }
    match h.get("args") {
        None => {
            if h.get("shell").and_then(Value::as_str) == Some("powershell") {
                return Handler::Other("powershell command".into());
            }
            Handler::Command(command.to_string())
        }
        Some(Value::Array(args)) => {
            let mut words = vec![command];
            for arg in args {
                match arg.as_str() {
                    Some(a) => words.push(a),
                    None => return Handler::Other("command with non-string args".into()),
                }
            }
            Handler::Command(exec_form(&words))
        }
        Some(_) => Handler::Other("command with non-list args".into()),
    }
}

/// A shell command equivalent to an exec-form hook (`command` plus `args`, no shell).
///
/// Each word is quoted so the shell passes it through unchanged, except the path placeholders,
/// which Claude Code substitutes and which stay `"${NAME}"` for the shell to expand from the
/// hook's environment.
fn exec_form(words: &[&str]) -> String {
    words
        .iter()
        .map(|w| quote_word(w))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_word(word: &str) -> String {
    if word.is_empty() {
        return "''".into();
    }
    let mut out = String::new();
    let mut rest = word;
    while !rest.is_empty() {
        let next = PLACEHOLDERS
            .iter()
            .filter_map(|name| {
                let token = format!("${{{name}}}");
                rest.find(&token).map(|at| (at, token))
            })
            .min_by_key(|(at, _)| *at);
        let (literal, token) = match &next {
            Some((at, token)) => (&rest[..*at], Some(token.as_str())),
            None => (rest, None),
        };
        out.push_str(&quote_literal(literal));
        match token {
            Some(token) => {
                out.push('"');
                out.push_str(token);
                out.push('"');
                rest = &rest[literal.len() + token.len()..];
            }
            None => rest = "",
        }
    }
    out
}

fn quote_literal(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c);
    if s.chars().all(plain) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Whole seconds; a fractional timeout rounds up.
fn timeout(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    v.as_u64().or_else(|| {
        v.as_f64()
            .filter(|s| s.is_finite() && *s > 0.0)
            .map(|s| s.ceil() as u64)
    })
}

/// Claude Code runs identical handlers once. Keep the first copy with the best status.
fn dedupe(hooks: Vec<Hook>) -> Vec<Hook> {
    fn rank(s: &HookStatus) -> u8 {
        match s {
            HookStatus::Active => 0,
            HookStatus::AfterTrust => 1,
            HookStatus::Ignored(_) => 2,
        }
    }
    let same = |a: &Hook, b: &Hook| {
        a.event == b.event
            && a.matcher == b.matcher
            && a.if_rule == b.if_rule
            && a.handler == b.handler
            && a.env == b.env
    };
    let mut out: Vec<Hook> = Vec::new();
    for h in hooks {
        match out.iter_mut().find(|o| same(o, &h)) {
            Some(o) if rank(&h.status) < rank(&o.status) => *o = h,
            Some(_) => {}
            None => out.push(h),
        }
    }
    out
}

/// A note for each of `disableAllHooks` and `allowManagedHooksOnly` that is in effect.
fn flag_notes(r: &Resolved, notes: &mut Vec<String>) {
    if let Some(src) = r.flag("disableAllHooks") {
        let path = r.paths.display(&r.loaded.sources[src].path);
        notes.push(if r.scope(src) == SettingsScope::Managed {
            format!("disableAllHooks is set in {path}, so no hooks run")
        } else {
            format!("disableAllHooks is set in {path}, so only managed hooks run")
        });
    }
    if let Some(src) = r.flag("allowManagedHooksOnly") {
        let path = r.paths.display(&r.loaded.sources[src].path);
        notes.push(format!(
            "allowManagedHooksOnly is set in {path}, so only managed hooks and plugins that managed settings enable run"
        ));
    }
}

/// Skill and subagent frontmatter can define hooks; say so when those directories exist.
fn frontmatter_note(paths: &Paths, notes: &mut Vec<String>) {
    let mut found = Vec::new();
    for base in [paths.project.join(".claude"), paths.config_dir.clone()] {
        for dir in ["skills", "agents"] {
            let dir = base.join(dir);
            let shown = paths.display(&dir);
            if dir.is_dir() && !found.contains(&shown) {
                found.push(shown);
            }
        }
    }
    if !found.is_empty() {
        notes.push(format!(
            "Hooks in skill and subagent frontmatter are not read yet (found {})",
            found.join(", ")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exec_form_keeps_placeholders_expandable() {
        assert_eq!(
            exec_form(&["node", "${CLAUDE_PLUGIN_ROOT}/scripts/fmt.js", "--fix"]),
            r#"node "${CLAUDE_PLUGIN_ROOT}"/scripts/fmt.js --fix"#
        );
        assert_eq!(
            exec_form(&["echo", "it's $HOME", ""]),
            r#"echo 'it'\''s $HOME' ''"#
        );
    }

    #[test]
    fn handler_types() {
        let h = |v: Value| handler(&v);
        assert_eq!(
            h(json!({"type": "command", "command": "guard.sh"})),
            Handler::Command("guard.sh".into())
        );
        assert_eq!(
            h(json!({"type": "http", "url": "https://x"})),
            Handler::Other("http".into())
        );
        assert_eq!(
            h(json!({"command": "guard.sh"})),
            Handler::Other("missing type".into())
        );
        assert_eq!(
            h(json!({"type": "command", "command": "g", "shell": "powershell"})),
            Handler::Other("powershell command".into())
        );
        assert_eq!(
            h(json!({"type": "command", "command": "g", "async": true})),
            Handler::Other("async command, can't block".into())
        );
    }

    #[test]
    fn timeout_rounds_up() {
        assert_eq!(timeout(Some(&json!(5))), Some(5));
        assert_eq!(timeout(Some(&json!(1.2))), Some(2));
        assert_eq!(timeout(Some(&json!("5"))), None);
        assert_eq!(timeout(None), None);
    }
}
