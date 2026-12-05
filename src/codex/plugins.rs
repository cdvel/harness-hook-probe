//! Hooks from Codex plugins.
//!
//! A plugin loads when the merged config has `[plugins."<name>@<marketplace>"]` with
//! `enabled` true or unset (unset falls back to `[plugins._default] enabled`, then true) and
//! it is installed under `$CODEX_HOME/plugins/cache/<marketplace>/<name>/<version>`. The
//! version is `local` when that folder exists, else the highest semver (other names compare
//! as text). The plugin needs a manifest: `plugin.json` with an Agent Plugins `$schema` at the
//! root, else `.codex-plugin/`, `.claude-plugin/` or `.cursor-plugin/plugin.json`. An Agent
//! Plugins manifest carries no hooks. Otherwise the manifest's `hooks` names files
//! (`"./path"` or a list of them) or holds the hook maps inline (an object or a list); with
//! neither, `hooks/hooks.json` is read.
//!
//! Each plugin hook gets `PLUGIN_ROOT`, `CLAUDE_PLUGIN_ROOT`, `PLUGIN_DATA` and
//! `CLAUDE_PLUGIN_DATA` in its environment, and `${NAME}` for each in its command is replaced.
//! The data folder is `$CODEX_HOME/plugins/data/<name>-<marketplace>`.
//!
//! Not read: marketplace policy in `requirements.toml`, which can drop plugins, and plugins
//! installed remotely.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/core-plugins/src/loader.rs`
//! (`load_plugins_from_layer_stack_with_scope`, `load_plugin`, `load_plugin_hooks`),
//! `codex-rs/core-plugins/src/manifest.rs` (`RawPluginManifestHooks`,
//! `resolve_manifest_path`), `codex-rs/core-plugins/src/manifest/manifest_cache.rs`,
//! `codex-rs/utils/plugins/src/plugin_namespace.rs` (`find_plugin_manifest_path`),
//! `codex-rs/exec-server-protocol/src/protocol.rs` (`DISCOVERABLE_PLUGIN_MANIFEST_PATHS`),
//! `codex-rs/core-plugin-common/src/installed.rs` (`active_plugin_version`),
//! `codex-rs/core-plugin-common/src/plugin_id.rs`, `codex-rs/core-plugins/src/store.rs` and
//! `codex-rs/hooks/src/engine/discovery.rs` (`append_plugin_hook_sources`).

use super::config::{Events, HooksFile, parse_hooks_json};
use super::layers::Paths;
use serde_json::Value;
use std::cmp::Ordering;
use std::fs;
use std::path::{Component, Path, PathBuf};
use toml::Value as Toml;

/// One file (or inline block) of hooks from an enabled plugin.
pub struct Source {
    /// `<name>@<marketplace>`.
    pub id: String,
    pub root: PathBuf,
    pub data_root: PathBuf,
    /// The file the hooks were read from.
    pub path: PathBuf,
    /// The path relative to the plugin root (`hooks/hooks.json`, `plugin.json#hooks[0]`);
    /// hook state keys use it.
    pub relative: String,
    pub events: Events,
}

impl Source {
    /// The environment Codex adds for this plugin's hooks.
    pub fn env(&self) -> Vec<(String, String)> {
        let root = self.root.display().to_string();
        let data = self.data_root.display().to_string();
        vec![
            ("PLUGIN_ROOT".into(), root.clone()),
            ("CLAUDE_PLUGIN_ROOT".into(), root),
            ("PLUGIN_DATA".into(), data.clone()),
            ("CLAUDE_PLUGIN_DATA".into(), data),
        ]
    }
}

const AGENT_SCHEMA_PREFIX: &str = "https://agent-plugins.org/schemas/";
const MANIFEST_PATHS: [&str; 3] = [
    ".codex-plugin/plugin.json",
    ".claude-plugin/plugin.json",
    ".cursor-plugin/plugin.json",
];

/// Hook sources of every enabled, installed plugin, in plugin-id order.
pub fn sources(paths: &Paths, effective: &Toml, notes: &mut Vec<String>) -> Vec<Source> {
    let Some(table) = effective.get("plugins").and_then(Toml::as_table) else {
        return Vec::new();
    };
    let default = table
        .get("_default")
        .and_then(|d| d.get("enabled"))
        .and_then(Toml::as_bool);
    let mut ids: Vec<&String> = table.keys().filter(|k| *k != "_default").collect();
    ids.sort();
    let mut out = Vec::new();
    for id in ids {
        let enabled = table[id]
            .get("enabled")
            .and_then(Toml::as_bool)
            .or(default)
            .unwrap_or(true);
        if !enabled {
            continue;
        }
        let Some((name, marketplace)) = parse_id(id) else {
            notes.push(format!(
                "Plugin key {id:?} is not <plugin>@<marketplace>, so Codex skips it"
            ));
            continue;
        };
        let base = paths
            .codex_home
            .join("plugins/cache")
            .join(marketplace)
            .join(name);
        let Some(version) = active_version(&base) else {
            notes.push(format!(
                "Plugin {id} is enabled but not installed under {}, so its hooks don't run",
                paths.display(&base)
            ));
            continue;
        };
        let root = base.join(version);
        let Some((manifest_path, agent)) = find_manifest(&root) else {
            notes.push(format!(
                "Plugin {id} has no plugin.json Codex can use, so its hooks don't run"
            ));
            continue;
        };
        let manifest = fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .filter(Value::is_object);
        let Some(manifest) = manifest else {
            notes.push(format!(
                "Plugin {id}: {} is not a JSON object, so its hooks don't run",
                paths.display(&manifest_path)
            ));
            continue;
        };
        if agent {
            if manifest.get("hooks").is_some() || root.join("hooks/hooks.json").is_file() {
                notes.push(format!(
                    "Plugin {id} has an Agent Plugins manifest, from which Codex loads no hooks"
                ));
            }
            continue;
        }
        let data_root = paths
            .codex_home
            .join("plugins/data")
            .join(format!("{name}-{marketplace}"));
        let source = |path: PathBuf, relative: String, events: Events| Source {
            id: id.clone(),
            root: root.clone(),
            data_root: data_root.clone(),
            path,
            relative,
            events,
        };
        match manifest_hooks(&root, manifest.get("hooks"), id, notes) {
            Some(Declared::Files(files)) => {
                for file in files {
                    if let Some(events) = read_file(&file, id, paths, notes) {
                        out.push(source(file.clone(), relative(&root, &file), events));
                    }
                }
            }
            Some(Declared::Inline(blocks)) => {
                for (i, events) in blocks.into_iter().enumerate() {
                    if !events.is_empty() {
                        out.push(source(
                            manifest_path.clone(),
                            format!("plugin.json#hooks[{i}]"),
                            events,
                        ));
                    }
                }
            }
            None => {
                let file = root.join("hooks/hooks.json");
                if file.is_file() {
                    if let Some(events) = read_file(&file, id, paths, notes) {
                        out.push(source(file.clone(), relative(&root, &file), events));
                    }
                }
            }
        }
    }
    out
}

fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_file(file: &Path, id: &str, paths: &Paths, notes: &mut Vec<String>) -> Option<Events> {
    let parsed = fs::read_to_string(file)
        .map_err(|e| e.to_string())
        .and_then(|t| parse_hooks_json(&t));
    match parsed {
        Ok(events) if events.is_empty() => None,
        Ok(events) => Some(events),
        Err(why) => {
            notes.push(format!(
                "Plugin {id}: {} is ignored ({why})",
                paths.display(file)
            ));
            None
        }
    }
}

enum Declared {
    Files(Vec<PathBuf>),
    Inline(Vec<Events>),
}

/// The manifest's `hooks`, or `None` when Codex falls back to `hooks/hooks.json`.
fn manifest_hooks(
    root: &Path,
    hooks: Option<&Value>,
    id: &str,
    notes: &mut Vec<String>,
) -> Option<Declared> {
    let files = |items: &[Value]| -> Option<Vec<PathBuf>> {
        let strings: Vec<&str> = items.iter().map(Value::as_str).collect::<Option<_>>()?;
        Some(
            strings
                .into_iter()
                .filter_map(|s| resolve(root, s))
                .collect(),
        )
    };
    let inline = |v: &Value| serde_json::from_value::<HooksFile>(v.clone()).ok();
    match hooks? {
        Value::Null => None,
        Value::String(s) => resolve(root, s).map(|p| Declared::Files(vec![p])),
        Value::Array(items) => {
            if let Some(found) = files(items) {
                return (!found.is_empty()).then_some(Declared::Files(found));
            }
            match items.iter().map(inline).collect::<Option<Vec<_>>>() {
                Some(blocks) => Some(Declared::Inline(
                    blocks.into_iter().map(|f| f.hooks).collect(),
                )),
                None => invalid(id, notes),
            }
        }
        v @ Value::Object(_) => match inline(v) {
            Some(f) => Some(Declared::Inline(vec![f.hooks])),
            None => invalid(id, notes),
        },
        _ => invalid(id, notes),
    }
}

fn invalid(id: &str, notes: &mut Vec<String>) -> Option<Declared> {
    notes.push(format!(
        "Plugin {id}: the manifest's hooks is not a path, a list of paths, a hook map or a \
         list of hook maps; Codex reads hooks/hooks.json instead"
    ));
    None
}

/// A manifest path: `./` then a path that stays inside the plugin.
fn resolve(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = path.strip_prefix("./")?;
    if rel.is_empty() || rel.starts_with('/') || rel.split('/').any(|c| c == "..") {
        return None;
    }
    let joined = root.join(rel);
    joined
        .components()
        .all(|c| !matches!(c, Component::ParentDir))
        .then_some(joined)
        .filter(|p| p.starts_with(root))
}

fn find_manifest(root: &Path) -> Option<(PathBuf, bool)> {
    let at_root = root.join("plugin.json");
    match fs::symlink_metadata(&at_root) {
        Ok(m) if !m.is_file() => return None,
        Ok(_) => {
            let agent = fs::read_to_string(&at_root)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| v.get("$schema")?.as_str().map(str::to_string))
                .is_some_and(|s| s.starts_with(AGENT_SCHEMA_PREFIX));
            if agent {
                return Some((at_root, true));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    for rel in MANIFEST_PATHS {
        let path = root.join(rel);
        match fs::symlink_metadata(path.parent()?) {
            Ok(m) if !m.is_dir() => return None,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => return Some((path, false)),
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

/// `<name>@<marketplace>`: the name may hold dots between segments, the marketplace may not;
/// both use ASCII letters, digits, `_` and `-`.
fn parse_id(id: &str) -> Option<(&str, &str)> {
    let (name, marketplace) = id.rsplit_once('@')?;
    let ok = |s: &str, dots: bool| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (dots && c == '.'))
            && (!dots || !(s.starts_with('.') || s.ends_with('.') || s.contains("..")))
    };
    (ok(name, true) && ok(marketplace, false)).then_some((name, marketplace))
}

/// The installed version Codex uses.
fn active_version(base: &Path) -> Option<String> {
    let mut versions: Vec<String> = fs::read_dir(base)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|v| {
            !v.is_empty()
                && v != "."
                && v != ".."
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
        })
        .collect();
    if versions.iter().any(|v| v == "local") {
        return Some("local".into());
    }
    versions.sort_by(|a, b| compare_versions(a, b));
    versions.pop()
}

/// Semver order when both parse, else text order.
fn compare_versions(a: &str, b: &str) -> Ordering {
    match (Semver::parse(a), Semver::parse(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

#[derive(PartialEq, Eq)]
struct Semver<'a> {
    core: [u64; 3],
    pre: Vec<&'a str>,
}

impl<'a> Semver<'a> {
    fn parse(s: &'a str) -> Option<Self> {
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, p.split('.').collect::<Vec<_>>()),
            None => (s, Vec::new()),
        };
        if pre.iter().any(|p| p.is_empty()) {
            return None;
        }
        let mut parts = core.split('.');
        let mut num = || -> Option<u64> {
            let p = parts.next()?;
            let leading_zero = p.len() > 1 && p.starts_with('0');
            if leading_zero || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            p.parse().ok()
        };
        let core = [num()?, num()?, num()?];
        if parts.next().is_some() {
            return None;
        }
        Some(Semver { core, pre })
    }
}

impl Ord for Semver<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Semver<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_ids() {
        assert_eq!(parse_id("guard@local"), Some(("guard", "local")));
        assert_eq!(parse_id("my.guard@team-x"), Some(("my.guard", "team-x")));
        assert_eq!(parse_id("a@b@c"), None, "the marketplace can't hold @");
        assert_eq!(parse_id("guard"), None);
        assert_eq!(parse_id("guard@"), None);
        assert_eq!(parse_id("guard@a.b"), None);
        assert_eq!(parse_id(".guard@m"), None);
    }

    #[test]
    fn version_order() {
        assert_eq!(compare_versions("1.10.0", "1.9.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
        assert_eq!(
            compare_versions("1.0.0-rc.2", "1.0.0-rc.10"),
            Ordering::Less
        );
        assert_eq!(compare_versions("abc", "abd"), Ordering::Less);
    }

    #[test]
    fn active_version_prefers_local_then_highest() {
        let dir = tempfile::tempdir().unwrap();
        for v in ["1.2.0", "1.10.0", "bad name"] {
            fs::create_dir_all(dir.path().join(v)).unwrap();
        }
        assert_eq!(active_version(dir.path()).as_deref(), Some("1.10.0"));
        fs::create_dir_all(dir.path().join("local")).unwrap();
        assert_eq!(active_version(dir.path()).as_deref(), Some("local"));
    }

    #[test]
    fn manifest_paths_stay_inside() {
        let root = Path::new("/p");
        assert_eq!(
            resolve(root, "./hooks/x.json"),
            Some(PathBuf::from("/p/hooks/x.json"))
        );
        assert_eq!(resolve(root, "hooks/x.json"), None);
        assert_eq!(resolve(root, "./"), None);
        assert_eq!(resolve(root, "./../x.json"), None);
        assert_eq!(resolve(root, ".//etc/x.json"), None);
    }
}
