//! Every hook Codex loads for a project, and whether it runs.
//!
//! Sources, in Codex's order: managed hooks from `requirements.toml`, then each configuration
//! layer's `hooks.json` and `[hooks]` table (see [`super::layers`]), then plugins (see
//! [`super::plugins`]). A layer with hooks in both its `hooks.json` and its `config.toml`
//! loads both.
//!
//! A hook runs when, in order:
//!
//! - it loads: a matcher that isn't a valid expression drops its group, and an empty command,
//!   `onFailure: block` on an async hook, and prompt or agent handlers are skipped;
//! - the `hooks` feature is on;
//! - it is managed, or `allow_managed_hooks_only` isn't set;
//! - it is managed (requirements, `/etc/codex`, `managed_config.toml`): it then runs without
//!   approval and can't be turned off;
//! - otherwise it isn't turned off (`enabled = false` in its `[hooks.state."<key>"]` entry of
//!   the user config) and its `trusted_hash` there equals the hook's current hash. A hook
//!   without a matching hash runs once the user approves it in `/hooks` or the startup
//!   review, or for one session with `--dangerously-bypass-hook-trust`.
//!
//! A plugin hook with a `trusted_hash` is loaded either way; before each run Codex checks the
//! hash and the plugin's files (`trusted_content_hash`, or a baseline it wrote earlier) and
//! reports a hook failure instead of running it when either changed.
//!
//! Not read: hooks from executor environments, Codex's bundled plugin hooks, the bypass
//! flag, and session `-c` overrides.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/hooks/src/engine/discovery.rs`
//! (`discover_handlers`, `append_managed_requirement_handlers`, `append_matcher_groups`,
//! `hook_trust_status`, `hook_enabled`), `codex-rs/hooks/src/config_rules.rs`
//! (`hook_states_from_stack`), `codex-rs/hooks/src/engine/plugin_trust.rs`
//! (`PluginHookTrust::matches_hash`), `codex-rs/hooks/src/engine/command_runner.rs`,
//! `codex-rs/hooks/src/events/common.rs` (`matcher_pattern_for_event`) and
//! `codex-rs/hooks/src/registry.rs` (`list_hooks`).

use super::config::{
    Event, Events, FailurePolicy, HandlerConfig, HookState, parse_hooks_json, parse_hooks_toml,
};
use super::layers::{Kind, Layer, Paths, Stack};
use super::{matcher, plugins, trust};
use crate::harness::DiscoverOptions;
use crate::model::{Discovery, Handler, Hook, HookStatus, Scope};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use toml::Value as Toml;

/// Every hook Codex sees for `opts.project`.
pub fn discover(opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
    let paths = Paths::new(opts)?;
    let stack = Stack::load(&paths);
    let mut run = Run::new(&paths, &stack);
    run.requirements();
    run.layers();
    run.plugins();
    Ok(run.finish())
}

/// One place hooks come from.
struct Source<'a> {
    /// The file the hooks were read from.
    path: PathBuf,
    /// The prefix of each hook's state key.
    key_source: String,
    scope: Scope,
    managed: bool,
    /// Managed hooks from requirements: Codex won't start if one fails to load.
    required: bool,
    env: Vec<(String, String)>,
    plugin: Option<&'a plugins::Source>,
    /// Why nothing from this source runs.
    off: Option<String>,
    /// Why the source runs only after the user trusts the project.
    pending: Option<String>,
}

/// Per-file counts for the notes.
#[derive(Default)]
struct Tally {
    untrusted: usize,
    modified: usize,
    plugin_changed: usize,
}

struct Run<'a> {
    paths: &'a Paths,
    stack: &'a Stack,
    states: HashMap<String, HookState>,
    hooks_off: Option<String>,
    managed_only: bool,
    hooks: Vec<Hook>,
    notes: Vec<String>,
    tallies: BTreeMap<String, Tally>,
    content_hashes: HashMap<PathBuf, Result<String, String>>,
}

/// The matcher Codex keeps for an event; the others ignore it.
fn matcher_for_event<'m>(event: &str, matcher: Option<&'m str>) -> Option<&'m str> {
    match event {
        "PreModelRequest" | "PostModelRequest" | "UserPromptSubmit" | "Stop" | "Interrupt" => None,
        _ => matcher,
    }
}

/// `[hooks.state]` of the user config; a malformed entry is skipped.
fn hook_states(user: &Layer) -> HashMap<String, HookState> {
    let Some(table) = user
        .config
        .get("hooks")
        .and_then(|h| h.get("state"))
        .and_then(Toml::as_table)
    else {
        return HashMap::new();
    };
    table
        .iter()
        .filter_map(|(key, value)| {
            let state: HookState = value.clone().try_into().ok()?;
            let key = key.trim();
            (!key.is_empty()).then(|| (key.to_string(), state))
        })
        .collect()
}

impl<'a> Run<'a> {
    fn new(paths: &'a Paths, stack: &'a Stack) -> Self {
        let hooks_off = stack
            .feature_off(&["hooks", "codex_hooks"])
            .map(|file| format!("hooks are turned off ([features] hooks = false in {file})"));
        let mut notes = stack.notes.clone();
        if let Some(why) = &hooks_off {
            notes.push(format!("No hooks run: {why}"));
        }
        Run {
            paths,
            stack,
            states: hook_states(stack.user()),
            hooks_off,
            managed_only: stack.managed_hooks_only(),
            hooks: Vec::new(),
            notes,
            tallies: BTreeMap::new(),
            content_hashes: HashMap::new(),
        }
    }

    fn show(&self, path: &Path) -> String {
        self.paths.display(path)
    }

    /// `[hooks]` in `requirements.toml`.
    fn requirements(&mut self) {
        let Some(table) = self.stack.requirements.get("hooks") else {
            return;
        };
        let file = &self.stack.requirements_file;
        let events = match parse_hooks_toml(table) {
            Ok(events) => events,
            Err(why) => {
                self.notes.push(format!(
                    "{}: [hooks] is invalid ({why}); Codex refuses to start until it is fixed",
                    self.show(file)
                ));
                return;
            }
        };
        let path = table
            .get("managed_dir")
            .and_then(Toml::as_str)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| file.clone());
        let source = Source {
            key_source: path.display().to_string(),
            path,
            scope: Scope::Managed,
            managed: true,
            required: true,
            env: Vec::new(),
            plugin: None,
            off: None,
            pending: None,
        };
        self.add(&source, &events);
    }

    fn layers(&mut self) {
        let mut visited = HashSet::new();
        for layer in &self.stack.layers {
            let managed = layer.managed();
            let scope = match layer.kind {
                Kind::System => Scope::System,
                Kind::User => Scope::User,
                Kind::Project => Scope::Project,
                Kind::LegacyManaged => Scope::Managed,
            };
            let off = (self.managed_only && !managed).then(|| {
                format!(
                    "allow_managed_hooks_only = true in {}: only managed hooks run",
                    self.show(&self.stack.requirements_file)
                )
            });
            let pending = layer.disabled.clone();
            let json = layer
                .hooks_folder
                .as_ref()
                .filter(|folder| visited.insert((*folder).clone()))
                .and_then(|folder| self.read_json(&folder.join("hooks.json")));
            let toml = layer
                .config
                .get("hooks")
                .and_then(|table| match parse_hooks_toml(table) {
                    Ok(events) if events.is_empty() => None,
                    Ok(events) => Some(events),
                    Err(why) => {
                        self.notes.push(format!(
                            "{}: [hooks] is ignored ({why})",
                            self.show(&layer.config_file)
                        ));
                        None
                    }
                });
            if let (Some((json_path, _)), Some(_)) = (&json, &toml) {
                self.notes.push(format!(
                    "Codex loads hooks from both {} and {}",
                    self.show(json_path),
                    self.show(&layer.config_file)
                ));
            }
            let sources = json
                .into_iter()
                .chain(toml.map(|events| (layer.config_file.clone(), events)));
            for (path, events) in sources {
                let source = Source {
                    key_source: path.display().to_string(),
                    path,
                    scope: scope.clone(),
                    managed,
                    required: false,
                    env: Vec::new(),
                    plugin: None,
                    off: off.clone(),
                    pending: pending.clone(),
                };
                self.add(&source, &events);
            }
        }
    }

    /// A `hooks.json` file, or `None` when it is missing, empty or unreadable.
    fn read_json(&mut self, path: &Path) -> Option<(PathBuf, Events)> {
        if !path.is_file() {
            return None;
        }
        let parsed = fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| parse_hooks_json(&text));
        match parsed {
            Ok(events) if events.is_empty() => None,
            Ok(events) => Some((path.to_path_buf(), events)),
            Err(why) => {
                self.notes
                    .push(format!("{} is ignored ({why})", self.show(path)));
                None
            }
        }
    }

    fn plugins(&mut self) {
        if let Some(file) = self.stack.feature_off(&["plugins"]) {
            self.notes.push(format!(
                "Plugins are turned off ([features] plugins = false in {file}), so no plugin \
                 hooks load"
            ));
            return;
        }
        let effective = self.stack.effective();
        let sources = plugins::sources(self.paths, &effective, &mut self.notes);
        let off = self.managed_only.then(|| {
            format!(
                "allow_managed_hooks_only = true in {}: only managed hooks run",
                self.show(&self.stack.requirements_file)
            )
        });
        for plugin in &sources {
            let source = Source {
                path: plugin.path.clone(),
                key_source: format!("{}:{}", plugin.id, plugin.relative),
                scope: Scope::Plugin(plugin.id.clone()),
                managed: false,
                required: false,
                env: plugin.env(),
                plugin: Some(plugin),
                off: off.clone(),
                pending: None,
            };
            self.add(&source, &plugin.events);
        }
    }

    fn add(&mut self, source: &Source<'_>, events: &Events) {
        for event in events.events() {
            self.add_event(source, &event);
        }
    }

    fn add_event(&mut self, source: &Source<'_>, event: &Event<'_>) {
        for (gi, group) in event.groups.iter().enumerate() {
            let matcher = matcher_for_event(event.name, group.matcher.as_deref());
            let bad_matcher = matcher.and_then(|m| {
                matcher::check(m)
                    .err()
                    .map(|e| format!("invalid matcher {m:?}: {e}"))
            });
            for (hi, handler) in group.hooks.iter().enumerate() {
                let hook = self.hook(
                    source,
                    event,
                    matcher,
                    (gi, hi),
                    handler,
                    bad_matcher.clone(),
                );
                self.hooks.push(hook);
            }
        }
    }

    fn hook(
        &mut self,
        source: &Source<'_>,
        event: &Event<'_>,
        matcher: Option<&str>,
        (gi, hi): (usize, usize),
        handler: &HandlerConfig,
        bad_matcher: Option<String>,
    ) -> Hook {
        let (kind, timeout, on_failure) = describe(event.name, handler, &source.env);
        let load_error = bad_matcher.or_else(|| load_error(event.name, handler));
        let status = match load_error {
            Some(why) => {
                if source.required {
                    self.notes.push(format!(
                        "A managed hook in {} can't load ({why}); Codex refuses to start",
                        self.show(&source.path)
                    ));
                }
                HookStatus::Ignored(why)
            }
            None => self.status(source, event, matcher, (gi, hi), handler),
        };
        Hook {
            event: event.name.to_string(),
            matcher: matcher.map(str::to_string),
            if_rule: None,
            handler: kind,
            timeout,
            on_failure_block: on_failure == Some(FailurePolicy::Block),
            scope: source.scope.clone(),
            source: source.path.clone(),
            status,
            env: source.env.clone(),
        }
    }

    fn status(
        &mut self,
        source: &Source<'_>,
        event: &Event<'_>,
        matcher: Option<&str>,
        (gi, hi): (usize, usize),
        handler: &HandlerConfig,
    ) -> HookStatus {
        if let Some(why) = &self.hooks_off {
            return HookStatus::Ignored(why.clone());
        }
        if let Some(why) = &source.off {
            return HookStatus::Ignored(why.clone());
        }
        if source.managed {
            return HookStatus::Active;
        }
        let key = trust::hook_key(&source.key_source, event.label, gi, hi);
        let state = self.states.get(&key).cloned().unwrap_or_default();
        if state.enabled == Some(false) {
            return HookStatus::Ignored(format!(
                "turned off in /hooks (enabled = false in {})",
                self.show(&self.paths.user_config())
            ));
        }
        let Some(normalized) = trust::normalized_handler(event.name, handler) else {
            return HookStatus::Ignored("Codex doesn't load this handler type".into());
        };
        let hash = trust::declaration_hash(event.label, matcher, &normalized);
        let shown = self.show(&source.path);
        let status = match (source.plugin, state.trusted_hash.as_deref()) {
            (_, None) => {
                self.tallies.entry(shown).or_default().untrusted += 1;
                HookStatus::AfterTrust
            }
            (None, Some(trusted)) if trusted != hash => {
                self.tallies.entry(shown).or_default().modified += 1;
                HookStatus::AfterTrust
            }
            (Some(_), Some(trusted)) if trusted != hash => {
                self.tallies.entry(shown).or_default().plugin_changed += 1;
                HookStatus::AfterTrust
            }
            (None, Some(_)) => HookStatus::Active,
            (Some(plugin), Some(_)) => {
                if self.plugin_unchanged(plugin, state.trusted_content_hash.as_deref()) {
                    HookStatus::Active
                } else {
                    self.tallies.entry(shown).or_default().plugin_changed += 1;
                    HookStatus::AfterTrust
                }
            }
        };
        match (&source.pending, status) {
            (Some(_), HookStatus::Active) => HookStatus::AfterTrust,
            (_, status) => status,
        }
    }

    /// Whether the plugin's files still match what the user approved.
    fn plugin_unchanged(&mut self, plugin: &plugins::Source, trusted: Option<&str>) -> bool {
        let current = self
            .content_hashes
            .entry(plugin.root.clone())
            .or_insert_with(|| trust::plugin_content_hash(&plugin.root).map_err(|e| e.to_string()))
            .clone();
        let current = match current {
            Ok(hash) => hash,
            Err(why) => {
                let note = format!(
                    "Plugin {}: Codex can't fingerprint its files ({why}) and reports a hook \
                     failure instead of running its hooks",
                    plugin.id
                );
                if !self.notes.contains(&note) {
                    self.notes.push(note);
                }
                return false;
            }
        };
        if let Some(expected) = trusted {
            return expected == current;
        }
        let Some(baseline) = trust::legacy_baseline_path(&self.paths.user_config(), &plugin.id)
        else {
            return false;
        };
        match fs::read_to_string(&baseline) {
            Ok(saved) => saved == current,
            // Codex records the current files as the baseline on the first run.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    fn finish(mut self) -> Discovery {
        for (file, t) in std::mem::take(&mut self.tallies) {
            if t.untrusted > 0 {
                let n = t.untrusted;
                self.notes.push(format!(
                    "{} in {file} {} not approved yet: Codex runs {} once approved in /hooks or \
                     the startup review, or with --dangerously-bypass-hook-trust",
                    hooks(n),
                    if n == 1 { "is" } else { "are" },
                    them(n)
                ));
            }
            if t.modified > 0 {
                self.notes.push(format!(
                    "{} in {file} changed since approved: Codex skips {} until approved again",
                    hooks(t.modified),
                    them(t.modified)
                ));
            }
            if t.plugin_changed > 0 {
                self.notes.push(format!(
                    "{} in {file} changed since approved (the hook or the plugin's files): Codex \
                     reports a hook failure on every call instead of running {} until approved \
                     again",
                    hooks(t.plugin_changed),
                    them(t.plugin_changed)
                ));
            }
        }
        Discovery {
            hooks: self.hooks,
            notes: self.notes,
        }
    }
}

fn hooks(n: usize) -> String {
    if n == 1 {
        "1 hook".into()
    } else {
        format!("{n} hooks")
    }
}

fn them(n: usize) -> &'static str {
    if n == 1 { "it" } else { "them" }
}

/// The handler as the probe sees it, its timeout, and its failure policy.
fn describe(
    event: &str,
    handler: &HandlerConfig,
    env: &[(String, String)],
) -> (Handler, Option<u64>, Option<FailurePolicy>) {
    match handler {
        HandlerConfig::Command {
            command,
            command_windows,
            timeout,
            run_async,
            on_failure,
            ..
        } => {
            let command = match command_windows {
                Some(windows) if cfg!(windows) => windows,
                _ => command,
            };
            let command = env.iter().fold(command.clone(), |c, (key, value)| {
                c.replace(&format!("${{{key}}}"), value)
            });
            // SessionEnd runs async hooks synchronously.
            let kind = if *run_async && event != "SessionEnd" {
                Handler::Other("async command".into())
            } else {
                Handler::Command(command)
            };
            let timeout = timeout.map(|t| trust::effective_timeout(event, Some(t)));
            (kind, timeout, *on_failure)
        }
        HandlerConfig::McpTool {
            timeout,
            on_failure,
            ..
        } => (
            Handler::Other("mcp_tool".into()),
            timeout.map(|t| trust::effective_timeout(event, Some(t))),
            *on_failure,
        ),
        HandlerConfig::Prompt {} => (Handler::Other("prompt".into()), None, None),
        HandlerConfig::Agent {} => (Handler::Other("agent".into()), None, None),
    }
}

/// Why Codex skips this handler when it loads the file.
fn load_error(event: &str, handler: &HandlerConfig) -> Option<String> {
    let (on_failure, run_async) = match handler {
        HandlerConfig::Command {
            on_failure,
            run_async,
            ..
        } => (*on_failure, *run_async),
        HandlerConfig::McpTool { on_failure, .. } => (*on_failure, false),
        HandlerConfig::Prompt {} | HandlerConfig::Agent {} => (None, false),
    };
    let cannot_block =
        matches!(event, "SessionEnd" | "PreModelRequest" | "PostModelRequest") || run_async;
    if on_failure == Some(FailurePolicy::Block) && cannot_block {
        return Some("onFailure: block needs a synchronous hook that can block".into());
    }
    match handler {
        HandlerConfig::Command {
            command,
            command_windows,
            ..
        } => {
            let command = match command_windows {
                Some(windows) if cfg!(windows) => windows,
                _ => command,
            };
            command
                .trim()
                .is_empty()
                .then(|| "empty command".to_string())
        }
        HandlerConfig::McpTool { server, tool, .. } => {
            if event == "SessionEnd" {
                Some("SessionEnd MCP hooks are not supported".into())
            } else if server.trim().is_empty() || tool.trim().is_empty() {
                Some("MCP hook server and tool must not be empty".into())
            } else {
                None
            }
        }
        HandlerConfig::Prompt {} => Some("prompt hooks are not supported yet".into()),
        HandlerConfig::Agent {} => Some("agent hooks are not supported yet".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::config::parse_hooks_json;

    fn handler(json: &str) -> HandlerConfig {
        let text = format!(r#"{{"hooks":{{"PreToolUse":[{{"hooks":[{json}]}}]}}}}"#);
        parse_hooks_json(&text).unwrap().pre_tool_use[0].hooks[0].clone()
    }

    #[test]
    fn load_errors() {
        let h = handler(r#"{"type":"command","command":"  "}"#);
        assert_eq!(
            load_error("PreToolUse", &h).as_deref(),
            Some("empty command")
        );
        let h = handler(r#"{"type":"command","command":"g","async":true,"onFailure":"block"}"#);
        assert!(load_error("PreToolUse", &h).is_some());
        let h = handler(r#"{"type":"command","command":"g","onFailure":"block"}"#);
        assert_eq!(load_error("PreToolUse", &h), None);
        assert!(load_error("SessionEnd", &h).is_some());
        let h = handler(r#"{"type":"prompt"}"#);
        assert!(load_error("PreToolUse", &h).is_some());
        let h = handler(r#"{"type":"mcp_tool","server":"s","tool":" "}"#);
        assert!(load_error("PreToolUse", &h).is_some());
    }

    #[test]
    fn describe_substitutes_plugin_variables() {
        let h = handler(r#"{"type":"command","command":"${PLUGIN_ROOT}/g.sh ${OTHER}"}"#);
        let env = vec![("PLUGIN_ROOT".to_string(), "/p".to_string())];
        let (kind, timeout, policy) = describe("PreToolUse", &h, &env);
        assert_eq!(kind, Handler::Command("/p/g.sh ${OTHER}".into()));
        assert_eq!(timeout, None);
        assert_eq!(policy, None);
        let h = handler(r#"{"type":"command","command":"g","async":true,"timeout":0}"#);
        let (kind, timeout, _) = describe("PreToolUse", &h, &[]);
        assert_eq!(kind, Handler::Other("async command".into()));
        assert_eq!(timeout, Some(1));
    }

    #[test]
    fn events_that_ignore_matchers() {
        assert_eq!(matcher_for_event("PreToolUse", Some("Bash")), Some("Bash"));
        assert_eq!(matcher_for_event("Stop", Some("[")), None);
    }
}
