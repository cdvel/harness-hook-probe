//! Finds the hooks goose will run for a project.
//!
//! goose reads hooks only from plugins: `hooks/hooks.json` in each directory under
//! `<project>/.agents/plugins/` (project plugins) and `~/.agents/plugins/` (user plugins,
//! also where `goose plugins install` puts them). The project is the directory goose starts
//! in. `GOOSE_PATH_ROOT`, when set to an absolute path, replaces the home directory for user
//! plugins and settings and moves the config directory to `$GOOSE_PATH_ROOT/config`.
//!
//! A plugin's hooks run unless:
//!
//! - the `plugins` map in goose's `config.yaml` sets `enabled: false` for the plugin's
//!   directory. goose adds every plugin it finds to that map as enabled, so a new project
//!   plugin runs without a prompt. The map comes from the last of `/etc/goose/config.yaml`,
//!   the files in `GOOSE_ADDITIONAL_CONFIG_FILES` and `<config dir>/config.yaml` that has
//!   one; the `PLUGINS` environment variable, when set, replaces it. The config directory is
//!   `$XDG_CONFIG_HOME/goose`, else `~/.config/goose`, on Linux and macOS.
//! - the nearest settings file that names the plugin in `disabledPlugins` or
//!   `enabledPlugins` puts it in `disabledPlugins`. Nearest first, the files are
//!   `settings.local.json` and `settings.json` in `<project>/.config/goose/`, then
//!   `~/.config/goose/settings.json` (which doesn't follow `XDG_CONFIG_HOME`).
//!   `enabledPlugins` only overrides a farther file; it doesn't turn other plugins off.
//! - an enabled project plugin has the same name. goose keeps the first plugin of each name,
//!   and project plugins come first.
//!
//! goose runs a hook with `PLUGIN_ROOT` set to the plugin directory.
//!
//! Sources, goose v1.62.0: `crates/goose/src/plugins/discovery.rs`,
//! `crates/goose/src/config/paths.rs`, `Config::default`, `Config::load` and
//! `Config::get_param` in `crates/goose/src/config/base.rs`, `HookManager::from_plugins` and
//! `hook_command` in `crates/goose/src/hooks/mod.rs`, and
//! `documentation/docs/guides/context-engineering/hooks.md`.

use super::hooks_file;
use super::yaml::{self, Plugins};
use crate::harness::DiscoverOptions;
use crate::model::{Discovery, Hook, HookStatus, Scope};
use anyhow::Context;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Default system configuration directory, which holds goose's lowest `config.yaml` layer.
pub const SYSTEM_DIR: &str = "/etc/goose";

/// Every hook goose sees for `opts.project`, in the order goose runs them: project plugins
/// by name, then user plugins by name, each in file order. Hooks of plugins that don't run
/// are listed as ignored.
///
/// `opts.home` defaults to `GOOSE_PATH_ROOT`, else `$HOME`; `opts.config_dir` to goose's
/// config directory; `opts.managed_dir` to `/etc/goose`. `GOOSE_ADDITIONAL_CONFIG_FILES` and
/// `PLUGINS` are read only when `opts.config_dir` is not given.
pub fn discover(opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
    let paths = Paths::new(opts)?;
    let mut notes = Vec::new();
    let settings = load_settings(&paths, &mut notes);
    let config = plugins_config(&paths, &mut notes);

    let user_dir = paths.root.join(".agents").join("plugins");
    let project_dir = paths.project.join(".agents").join("plugins");
    let mut found = Vec::new();
    if !equivalent(&project_dir, &user_dir) {
        found.extend(children(&project_dir, true));
    }
    found.extend(children(&user_dir, false));
    found.sort_by(|a, b| {
        b.project
            .cmp(&a.project)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.root.cmp(&b.root))
    });

    let mut hooks = Vec::new();
    let mut seen = HashSet::new();
    let mut project_hooks_run = false;
    for plugin in found {
        let label = plugin.label();
        let key = plugin.root.to_string_lossy().to_string();
        let off = config
            .as_ref()
            .filter(|c| c.off.contains(&key))
            .map(|c| format!("plugin {label} has enabled: false in {}", c.source))
            .or_else(|| {
                disabled_by(&plugin.name, &settings).map(|path| {
                    format!(
                        "plugin {label} is in disabledPlugins in {}",
                        paths.display(path)
                    )
                })
            });
        let plugin_status = match off {
            Some(why) => HookStatus::Ignored(why),
            None if !seen.insert(plugin.name.clone()) => HookStatus::Ignored(format!(
                "plugin {label} has the name of a project plugin, which goose loads instead"
            )),
            None => HookStatus::Active,
        };

        let file = plugin.root.join("hooks").join("hooks.json");
        if !file.is_file() {
            continue;
        }
        let shown = paths.display(&file);
        let text = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) => {
                if plugin_status.runs() {
                    notes.push(format!(
                        "{shown} can't be read ({e}), so goose runs no hooks from plugin {label}"
                    ));
                }
                continue;
            }
        };
        let parsed = hooks_file::parse(&text, &plugin.root);
        let file_status = match (&plugin_status, &parsed.error) {
            (HookStatus::Active, Some(why)) => {
                let why = format!("{shown} is malformed ({why}), so goose skips every hook in it");
                if parsed.actions.is_empty() {
                    notes.push(why.clone());
                }
                HookStatus::Ignored(why)
            }
            (status, _) => status.clone(),
        };
        let env = vec![("PLUGIN_ROOT".to_string(), plugin.root.display().to_string())];
        for action in parsed.actions {
            let status = match (&file_status, action.ignored) {
                (HookStatus::Active, Some(why)) => HookStatus::Ignored(why),
                (status, _) => status.clone(),
            };
            project_hooks_run |= plugin.project && status.runs();
            hooks.push(Hook {
                event: action.event,
                matcher: action.matcher,
                if_rule: None,
                handler: action.handler,
                timeout: action.timeout,
                on_failure_block: action.on_failure_block,
                scope: Scope::Plugin(label.clone()),
                source: file.clone(),
                status,
                env: env.clone(),
            });
        }
    }
    if project_hooks_run {
        notes.push(format!(
            "goose runs plugins in {} without asking for trust",
            paths.display(&project_dir)
        ));
    }
    Ok(Discovery { hooks, notes })
}

/// Where goose looks.
struct Paths {
    project: PathBuf,
    /// Base of the user scope: the home directory or `GOOSE_PATH_ROOT`.
    root: PathBuf,
    /// How `root` is shown.
    root_label: &'static str,
    config_dir: PathBuf,
    system_dir: PathBuf,
    /// `GOOSE_ADDITIONAL_CONFIG_FILES`, layered between the system and user `config.yaml`.
    extra_configs: Vec<PathBuf>,
    /// The `PLUGINS` environment variable.
    plugins_env: Option<String>,
}

impl Paths {
    fn new(opts: &DiscoverOptions) -> anyhow::Result<Self> {
        let path_root = env_path("GOOSE_PATH_ROOT").filter(|p| p.is_absolute());
        let (root, root_label) = match (&opts.home, &path_root) {
            (Some(home), _) => (home.clone(), "~"),
            (None, Some(root)) => (root.clone(), "$GOOSE_PATH_ROOT"),
            (None, None) => (env_path("HOME").context("HOME is not set")?, "~"),
        };
        let from_env = opts.config_dir.is_none();
        let config_dir = match &opts.config_dir {
            Some(dir) => dir.clone(),
            None if opts.home.is_none() && path_root.is_some() => root.join("config"),
            None => env_path("XDG_CONFIG_HOME")
                .filter(|p| p.is_absolute())
                .map_or_else(|| root.join(".config").join("goose"), |x| x.join("goose")),
        };
        let extra_configs = match std::env::var_os("GOOSE_ADDITIONAL_CONFIG_FILES") {
            Some(v) if from_env => std::env::split_paths(&v).collect(),
            _ => Vec::new(),
        };
        let plugins_env = if from_env {
            std::env::var("PLUGINS").ok()
        } else {
            None
        };
        Ok(Paths {
            project: opts.project.clone(),
            root,
            root_label,
            config_dir,
            system_dir: opts
                .managed_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(SYSTEM_DIR)),
            extra_configs,
            plugins_env,
        })
    }

    /// Shorten a path for display: `.` for the project, `~` for the home directory.
    fn display(&self, path: &Path) -> String {
        if let Ok(rel) = path.strip_prefix(&self.project) {
            return format!("./{}", rel.display());
        }
        if let Ok(rel) = path.strip_prefix(&self.root) {
            return format!("{}/{}", self.root_label, rel.display());
        }
        path.display().to_string()
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// A plugin directory.
struct Plugin {
    name: String,
    root: PathBuf,
    project: bool,
}

impl Plugin {
    fn label(&self) -> String {
        let scope = if self.project { "project" } else { "user" };
        format!("{} ({scope})", self.name)
    }
}

/// Every directory (or link to one) in `dir` with a UTF-8 name.
fn children(dir: &Path, project: bool) -> Vec<Plugin> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let root = entry.path();
            if !root.is_dir() {
                return None;
            }
            let name = root.file_name()?.to_str()?.to_string();
            Some(Plugin {
                name,
                root,
                project,
            })
        })
        .collect()
}

fn equivalent(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// The settings fields goose reads, deserialized the way goose does.
#[derive(Debug, Default, Deserialize)]
struct PluginSettings {
    #[serde(default, rename = "enabledPlugins")]
    enabled: Vec<String>,
    #[serde(default, rename = "disabledPlugins")]
    disabled: Vec<String>,
}

/// Settings files that exist and parse, nearest first: local, project, user.
fn load_settings(paths: &Paths, notes: &mut Vec<String>) -> Vec<(PathBuf, PluginSettings)> {
    let project = paths.project.join(".config").join("goose");
    let files = [
        project.join("settings.local.json"),
        project.join("settings.json"),
        paths
            .root
            .join(".config")
            .join("goose")
            .join("settings.json"),
    ];
    let mut out = Vec::new();
    for path in files {
        if !path.exists() {
            continue;
        }
        let parsed = fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()));
        match parsed {
            Ok(settings) => out.push((path, settings)),
            Err(why) => notes.push(format!(
                "{} is ignored ({why}), so its disabledPlugins don't apply",
                paths.display(&path)
            )),
        }
    }
    out
}

/// The settings file whose `disabledPlugins` turns `name` off, if any.
fn disabled_by<'a>(name: &str, settings: &'a [(PathBuf, PluginSettings)]) -> Option<&'a Path> {
    for (path, s) in settings {
        if s.disabled.iter().any(|n| n == name) {
            return Some(path);
        }
        if s.enabled.iter().any(|n| n == name) {
            return None;
        }
    }
    None
}

/// One entry of goose's `plugins` map.
#[derive(Deserialize)]
struct ConfigEntry {
    enabled: bool,
}

/// The plugin directories goose's `plugins` map turns off, and where the map comes from.
struct ConfigMap {
    source: String,
    off: Vec<String>,
}

fn plugins_config(paths: &Paths, notes: &mut Vec<String>) -> Option<ConfigMap> {
    if let Some(value) = &paths.plugins_env {
        return match serde_json::from_str::<HashMap<String, ConfigEntry>>(value) {
            Ok(map) => {
                notes.push(
                    "The PLUGINS environment variable replaces the plugins map in config.yaml"
                        .into(),
                );
                Some(ConfigMap {
                    source: "the PLUGINS environment variable".into(),
                    off: map
                        .into_iter()
                        .filter(|(_, e)| !e.enabled)
                        .map(|(k, _)| k)
                        .collect(),
                })
            }
            Err(e) => {
                notes.push(format!(
                    "The PLUGINS environment variable is not a plugins map ({e}), so goose treats every plugin as enabled"
                ));
                None
            }
        };
    }

    let mut layers = vec![paths.system_dir.join("config.yaml")];
    layers.extend(paths.extra_configs.iter().cloned());
    layers.push(paths.config_dir.join("config.yaml"));
    let mut last = None;
    for path in layers {
        if !path.exists() {
            continue;
        }
        match fs::read_to_string(&path) {
            Ok(text) => {
                if let Some(plugins) = yaml::plugins(&text) {
                    last = Some((path, plugins));
                }
            }
            Err(e) => notes.push(format!("{} is ignored ({e})", paths.display(&path))),
        }
    }
    let (path, plugins) = last?;
    let shown = paths.display(&path);
    match plugins {
        Plugins::Map(entries) => Some(ConfigMap {
            source: shown,
            off: entries
                .into_iter()
                .filter(|(_, enabled)| !enabled)
                .map(|(k, _)| k)
                .collect(),
        }),
        Plugins::Invalid(why) => {
            notes.push(format!(
                "goose can't read the plugins map in {shown} ({why}), so it treats every plugin as enabled"
            ));
            None
        }
        Plugins::Unreadable(why) => {
            notes.push(format!(
                "The plugins map in {shown} could not be read ({why}); a plugin it turns off is listed as active"
            ));
            None
        }
    }
}
