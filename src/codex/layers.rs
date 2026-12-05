//! The configuration layers Codex reads hooks from, and the settings around them.
//!
//! Layers, lowest precedence first:
//!
//! 1. system: `/etc/codex/config.toml`, with `/etc/codex/hooks.json` beside it;
//! 2. user: `$CODEX_HOME/config.toml` and `$CODEX_HOME/hooks.json` (`CODEX_HOME` defaults to
//!    `~/.codex`);
//! 3. project: `.codex/config.toml` and `.codex/hooks.json` in each folder from the project
//!    root (the nearest folder with a `.git`, or with a marker from `project_root_markers`)
//!    down to the working directory. A `.codex` folder that is `CODEX_HOME` is skipped. A
//!    folder the user hasn't trusted (`[projects."<path>"] trust_level = "trusted"`) is not
//!    loaded at all. In a linked git worktree the hooks come from the same folder in the
//!    main checkout;
//! 4. legacy managed: `/etc/codex/managed_config.toml` (no `hooks.json`).
//!
//! `/etc/codex/requirements.toml` adds managed hooks under `[hooks]`, can allow only managed
//! hooks (`allow_managed_hooks_only`) and can pin features. The `hooks` feature (`[features]
//! hooks`, formerly `codex_hooks`) turns every hook off when false.
//!
//! Not read: profiles, cloud and MDM requirements, CLI `-c` overrides, and the
//! `--dangerously-bypass-hook-trust` flag, which are chosen when Codex starts.
//!
//! Source (Codex `rust-v0.174.0`): `codex-rs/config/src/loader/mod.rs`
//! (`load_config_layers_state`, `discover_project_layers`, `discover_project_root`,
//! `ProjectTrustContext`, `normalized_project_trust_keys`), `codex-rs/config/src/state.rs`
//! (`config_folder`, `hooks_config_folder`), `codex-rs/git-utils/src/trust.rs`
//! (`resolve_root`), `codex-rs/utils/home-dir/src/lib.rs` (`find_codex_home`),
//! `codex-rs/config/src/config_requirements.rs` and `codex-rs/features/src/lib.rs`.

use crate::harness::DiscoverOptions;
use std::fs;
use std::path::{Path, PathBuf};
use toml::Value as Toml;

/// Where Codex looks.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The session's working directory.
    pub cwd: PathBuf,
    pub home: PathBuf,
    pub codex_home: PathBuf,
    /// `/etc/codex` unless overridden.
    pub managed_dir: PathBuf,
}

impl Paths {
    pub fn new(opts: &DiscoverOptions) -> anyhow::Result<Self> {
        let cwd = absolute(&opts.project)?;
        // getcwd() hands Codex a resolved path.
        let cwd = cwd.canonicalize().unwrap_or(cwd);
        let home = match &opts.home {
            Some(h) => h.clone(),
            None => std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("HOME is not set"))?,
        };
        let env_home = std::env::var_os("CODEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let codex_home = match opts.config_dir.clone().or(env_home) {
            // Codex canonicalizes a CODEX_HOME it is given.
            Some(dir) => dir.canonicalize().unwrap_or(dir),
            None => home.join(".codex"),
        };
        let managed_dir = opts
            .managed_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("/etc/codex"));
        Ok(Paths {
            cwd,
            home,
            codex_home,
            managed_dir,
        })
    }

    pub fn user_config(&self) -> PathBuf {
        self.codex_home.join("config.toml")
    }

    /// Shorten a path for display: `~` for home, `.` for the working directory.
    pub fn display(&self, path: &Path) -> String {
        if let Ok(rel) = path.strip_prefix(&self.cwd) {
            return format!("./{}", rel.display());
        }
        if let Ok(rel) = path.strip_prefix(&self.home) {
            return format!("~/{}", rel.display());
        }
        path.display().to_string()
    }
}

fn absolute(p: &Path) -> anyhow::Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

/// Which kind of layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    System,
    User,
    Project,
    LegacyManaged,
}

/// One configuration layer.
#[derive(Debug, Clone)]
pub struct Layer {
    pub kind: Kind,
    /// The `config.toml` whose `[hooks]` table this layer contributes; hook state keys use it.
    pub config_file: PathBuf,
    /// Folder whose `hooks.json` this layer contributes.
    pub hooks_folder: Option<PathBuf>,
    /// The parsed config (an empty table when the file is missing).
    pub config: Toml,
    /// Why Codex doesn't load this layer.
    pub disabled: Option<String>,
}

impl Layer {
    pub fn managed(&self) -> bool {
        matches!(self.kind, Kind::System | Kind::LegacyManaged)
    }
}

/// Everything read from the layers.
pub struct Stack {
    pub layers: Vec<Layer>,
    pub requirements: Toml,
    pub requirements_file: PathBuf,
    pub notes: Vec<String>,
}

fn empty() -> Toml {
    Toml::Table(toml::map::Map::new())
}

/// Reads a TOML file. A missing file is `Ok(None)`.
pub fn read_toml(path: &Path) -> Result<Option<Toml>, String> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str::<Toml>(&text)
            .map(Some)
            .map_err(|e| e.message().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Deep merge, `top` over `base`, the way Codex merges layers.
pub fn merge(base: &mut Toml, top: &Toml) {
    match (base, top) {
        (Toml::Table(b), Toml::Table(t)) => {
            for (k, v) in t {
                match b.get_mut(k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (base, top) => *base = top.clone(),
    }
}

impl Stack {
    pub fn load(paths: &Paths) -> Stack {
        let mut notes = Vec::new();
        let read = |path: &Path, notes: &mut Vec<String>| match read_toml(path) {
            Ok(v) => v,
            Err(why) => {
                notes.push(format!(
                    "{} is not valid TOML ({why}); Codex refuses to start until it is fixed",
                    paths.display(path)
                ));
                None
            }
        };

        let requirements_file = paths.managed_dir.join("requirements.toml");
        let requirements = read(&requirements_file, &mut notes).unwrap_or_else(empty);

        let system_file = paths.managed_dir.join("config.toml");
        let system = Layer {
            kind: Kind::System,
            config: read(&system_file, &mut notes).unwrap_or_else(empty),
            config_file: system_file,
            hooks_folder: Some(paths.managed_dir.clone()),
            disabled: None,
        };
        let user_file = paths.user_config();
        let user = Layer {
            kind: Kind::User,
            config: read(&user_file, &mut notes).unwrap_or_else(empty),
            config_file: user_file,
            hooks_folder: Some(paths.codex_home.clone()),
            disabled: None,
        };
        let legacy_file = paths.managed_dir.join("managed_config.toml");
        let legacy = read(&legacy_file, &mut notes).map(|config| Layer {
            kind: Kind::LegacyManaged,
            config,
            config_file: legacy_file,
            hooks_folder: None,
            disabled: None,
        });

        // Project trust and the root markers come from everything but the project layers.
        let mut base = empty();
        merge(&mut base, &system.config);
        merge(&mut base, &user.config);
        if let Some(l) = &legacy {
            merge(&mut base, &l.config);
        }
        let projects = project_layers(paths, &base, &mut notes);

        let mut layers = vec![system, user];
        layers.extend(projects);
        layers.extend(legacy);
        Stack {
            layers,
            requirements,
            requirements_file,
            notes,
        }
    }

    /// The merged config of every layer Codex loads.
    pub fn effective(&self) -> Toml {
        let mut out = empty();
        for layer in self.layers.iter().filter(|l| l.disabled.is_none()) {
            merge(&mut out, &layer.config);
        }
        out
    }

    pub fn user(&self) -> &Layer {
        self.layers
            .iter()
            .find(|l| l.kind == Kind::User)
            .expect("the user layer is always present")
    }

    /// `allow_managed_hooks_only = true` in requirements.
    pub fn managed_hooks_only(&self) -> bool {
        self.requirements
            .get("allow_managed_hooks_only")
            .and_then(Toml::as_bool)
            == Some(true)
    }

    /// `Err(where)` when the feature named by `keys` (its name, then legacy names) is off:
    /// pinned in requirements, else the last loaded layer that sets it. Both features this
    /// adapter checks (`hooks`, `plugins`) are on by default.
    pub fn feature_off(&self, keys: &[&str]) -> Option<String> {
        let flag = |doc: &Toml| -> Option<bool> {
            let features = doc.get("features")?;
            keys.iter()
                .find_map(|k| features.get(*k))
                .and_then(Toml::as_bool)
        };
        if let Some(pinned) = flag(&self.requirements) {
            return (!pinned).then(|| self.requirements_file.display().to_string());
        }
        let mut off = None;
        for layer in self.layers.iter().filter(|l| l.disabled.is_none()) {
            if let Some(v) = flag(&layer.config) {
                off = (!v).then(|| layer.config_file.display().to_string());
            }
        }
        off
    }
}

/// The trust settings Codex reads before loading project layers.
struct Trust {
    projects: Vec<(String, String)>,
    project_root_keys: Vec<String>,
    repo_root_keys: Vec<String>,
    trust_key: String,
    /// The user config, as displayed.
    user_config: String,
}

impl Trust {
    fn level(&self, key: &str) -> Option<&str> {
        self.projects
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// `None` when the folder is trusted, else Codex's reason for not loading it.
    fn disabled_reason(&self, dir: &Path) -> Option<String> {
        let keys = trust_keys(dir);
        let found = keys
            .iter()
            .chain(&self.project_root_keys)
            .chain(&self.repo_root_keys)
            .find_map(|k| self.level(k).map(|level| (k, level)));
        match found {
            Some((_, "trusted")) => None,
            Some((key, "untrusted")) => Some(format!(
                "{key} is marked as untrusted; Codex loads it once its trust_level is \"trusted\""
            )),
            _ => Some(format!(
                "the project isn't trusted; Codex loads it once {} has \
                 [projects.\"{}\"] trust_level = \"trusted\"",
                self.user_config, self.trust_key
            )),
        }
    }
}

/// Canonical path first, then the spelling given if different.
fn trust_keys(path: &Path) -> Vec<String> {
    let given = path.display().to_string();
    let canonical = path
        .canonicalize()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| given.clone());
    if canonical == given {
        vec![canonical]
    } else {
        vec![canonical, given]
    }
}

fn project_layers(paths: &Paths, base: &Toml, notes: &mut Vec<String>) -> Vec<Layer> {
    let cwd = &paths.cwd;
    let markers: Vec<String> = match base.get("project_root_markers").and_then(Toml::as_array) {
        Some(items) => items
            .iter()
            .filter_map(Toml::as_str)
            .map(str::to_string)
            .collect(),
        None => vec![".git".to_string()],
    };
    let project_root = find_project_root(cwd, &markers).unwrap_or_else(|| cwd.clone());
    let checkout_root = find_checkout_root(cwd);
    let repo_root = main_checkout_root(cwd);

    let projects = base
        .get("projects")
        .and_then(Toml::as_table)
        .map(|t| {
            t.iter()
                .filter_map(|(k, v)| {
                    let level = v.get("trust_level")?.as_str()?;
                    Some((k.clone(), level.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    let project_root_keys = trust_keys(&project_root);
    let repo_root_keys = repo_root.as_deref().map(trust_keys).unwrap_or_default();
    let trust = Trust {
        projects,
        trust_key: repo_root_keys
            .first()
            .or(project_root_keys.first())
            .cloned()
            .unwrap_or_default(),
        project_root_keys,
        repo_root_keys,
        user_config: paths.display(&paths.user_config()),
    };

    let mut dirs: Vec<&Path> = Vec::new();
    for dir in cwd.ancestors() {
        dirs.push(dir);
        if dir == project_root {
            break;
        }
    }
    dirs.reverse();

    let codex_home = paths
        .codex_home
        .canonicalize()
        .unwrap_or_else(|_| paths.codex_home.clone());
    let mut layers = Vec::new();
    for dir in dirs {
        let dot = dir.join(".codex");
        if !dot.is_dir() {
            continue;
        }
        if dot == paths.codex_home || dot.canonicalize().is_ok_and(|d| d == codex_home) {
            continue;
        }
        let disabled = trust.disabled_reason(dir);
        // A linked worktree takes its hooks from the main checkout.
        let worktree_hooks = match (&checkout_root, &repo_root) {
            (Some(checkout), Some(repo)) if checkout != repo => dir
                .strip_prefix(checkout)
                .ok()
                .map(|rel| repo.join(rel).join(".codex")),
            _ => None,
        };
        let config_path = dot.join("config.toml");
        let (mut config, parsed) = match read_toml(&config_path) {
            Ok(v) => (v.unwrap_or_else(empty), true),
            Err(why) => {
                if disabled.is_none() {
                    notes.push(format!(
                        "{} is not valid TOML ({why}); Codex refuses to start until it is fixed",
                        paths.display(&config_path)
                    ));
                }
                (empty(), false)
            }
        };
        if let (Some(folder), true) = (&worktree_hooks, parsed) {
            let root = match read_toml(&folder.join("config.toml")) {
                Ok(v) => v.unwrap_or_else(empty),
                Err(why) => {
                    if disabled.is_none() {
                        notes.push(format!(
                            "{} is not valid TOML ({why}); Codex refuses to start until it is fixed",
                            paths.display(&folder.join("config.toml"))
                        ));
                    }
                    empty()
                }
            };
            if let Some(table) = config.as_table_mut() {
                table.remove("hooks");
                if let Some(hooks) = root.get("hooks") {
                    table.insert("hooks".into(), hooks.clone());
                }
            }
        }
        let hooks_folder = worktree_hooks.unwrap_or_else(|| dot.clone());
        if let Some(why) = &disabled {
            notes.push(format!("{} is not loaded: {why}", paths.display(&dot)));
        }
        layers.push(Layer {
            kind: Kind::Project,
            config_file: hooks_folder.join("config.toml"),
            hooks_folder: Some(hooks_folder),
            config,
            disabled,
        });
    }
    layers
}

/// The nearest ancestor holding a marker. A `.git` folder counts only with a `HEAD` in it.
fn find_project_root(cwd: &Path, markers: &[String]) -> Option<PathBuf> {
    if markers.is_empty() {
        return None;
    }
    for dir in cwd.ancestors() {
        for marker in markers {
            let path = dir.join(marker);
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if marker == ".git" && meta.is_dir() && !path.join("HEAD").exists() {
                continue;
            }
            return Some(dir.to_path_buf());
        }
    }
    None
}

/// The nearest ancestor with a `.git` file, or a `.git` folder holding `HEAD`.
fn find_checkout_root(cwd: &Path) -> Option<PathBuf> {
    cwd.ancestors()
        .find(|dir| {
            let git = dir.join(".git");
            match fs::metadata(&git) {
                Ok(m) if m.is_dir() => git.join("HEAD").exists(),
                Ok(_) => true,
                Err(_) => false,
            }
        })
        .map(Path::to_path_buf)
}

const MAX_GIT_FILE: u64 = 64 * 1024;

fn read_git_file(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_GIT_FILE {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn gitdir_target(dot_git_file: &Path) -> Option<PathBuf> {
    let text = read_git_file(dot_git_file)?;
    let target = text.trim().strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    Some(dot_git_file.parent()?.join(target))
}

/// The main checkout of the repository holding `cwd`: the checkout itself for a normal clone,
/// the main one for a linked worktree whose git metadata agrees in both directions.
fn main_checkout_root(cwd: &Path) -> Option<PathBuf> {
    let mut base = cwd.to_path_buf();
    let checkout = loop {
        let candidate = base
            .ancestors()
            .find(|d| fs::symlink_metadata(d.join(".git")).is_ok())?
            .to_path_buf();
        let git = candidate.join(".git");
        if !git.is_dir() || git.join("HEAD").exists() {
            break candidate;
        }
        base = candidate.parent()?.to_path_buf();
    };
    let dot_git = checkout.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(checkout);
    }
    let git_dir = gitdir_target(&dot_git)?;
    let git_meta = fs::symlink_metadata(&git_dir).ok()?;
    if !git_meta.is_dir() {
        return None;
    }
    let canonical = git_dir.canonicalize().ok()?;
    let worktrees = canonical.parent()?;
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    let common = worktrees.parent()?;
    let registered = canonical.join(read_git_file(&canonical.join("gitdir"))?.trim());
    if registered.file_name()? != ".git" {
        return None;
    }
    let linked_common = canonical.join(read_git_file(&canonical.join("commondir"))?.trim());
    if registered.parent()?.canonicalize().ok()? != checkout.canonicalize().ok()?
        || linked_common.canonicalize().ok()? != common
    {
        return None;
    }
    let main = git_dir.parent()?.parent()?.parent()?.to_path_buf();
    let main_git = main.join(".git");
    let main_git_dir = if main_git.is_dir() {
        main_git
    } else {
        gitdir_target(&main_git)?
    };
    (main_git_dir.canonicalize().ok()? == common).then_some(main)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_is_deep() {
        let mut base: Toml = toml::from_str("[a]\nx = 1\ny = 2\n[b]\nz = 3").unwrap();
        let top: Toml = toml::from_str("[a]\ny = 5\n[c]\nw = 1").unwrap();
        merge(&mut base, &top);
        assert_eq!(base["a"]["x"].as_integer(), Some(1));
        assert_eq!(base["a"]["y"].as_integer(), Some(5));
        assert_eq!(base["b"]["z"].as_integer(), Some(3));
        assert_eq!(base["c"]["w"].as_integer(), Some(1));
    }

    #[test]
    fn worktree_resolves_to_the_main_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let main = root.join("main");
        let wt = root.join("wt");
        let meta = main.join(".git/worktrees/wt");
        fs::create_dir_all(&meta).unwrap();
        fs::create_dir_all(&wt).unwrap();
        fs::write(main.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {}\n", meta.display())).unwrap();
        fs::write(
            meta.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        fs::write(meta.join("commondir"), "../..\n").unwrap();
        assert_eq!(main_checkout_root(&wt), Some(main.clone()));
        assert_eq!(find_checkout_root(&wt), Some(wt.clone()));
        assert_eq!(main_checkout_root(&main), Some(main));

        // A worktree the repository doesn't list back is not followed.
        fs::write(meta.join("gitdir"), "/elsewhere/.git\n").unwrap();
        assert_eq!(main_checkout_root(&wt), None);
    }

    #[test]
    fn a_git_folder_without_head_is_not_a_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("a/.git")).unwrap();
        fs::create_dir_all(root.join("a/b")).unwrap();
        assert_eq!(find_project_root(&root.join("a/b"), &[".git".into()]), None);
        fs::write(root.join("a/.git/HEAD"), "x").unwrap();
        assert_eq!(
            find_project_root(&root.join("a/b"), &[".git".into()]),
            Some(root.join("a"))
        );
        assert_eq!(find_project_root(&root.join("a/b"), &[]), None);
    }
}
