// Adapted from harness-blast-radius (MIT), src/claude/paths.rs.
//! Where Claude Code keeps its configuration.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Where the Claude Code adapter looks for configuration.
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    /// `~/.claude`, or `$CLAUDE_CONFIG_DIR` when set.
    pub config_dir: PathBuf,
    /// App state with per-project trust.
    pub claude_json: PathBuf,
    /// Directory holding `managed-settings.json` and `managed-settings.d/`.
    pub managed_dir: PathBuf,
    /// Plugins root: `<config_dir>/plugins`, or `$CLAUDE_CODE_PLUGIN_CACHE_DIR` when set and
    /// the config directory was not given explicitly.
    pub plugins_dir: PathBuf,
    /// The project being probed (the session's working directory).
    pub project: PathBuf,
}

impl Paths {
    /// Resolve every location. `None` falls back to `$HOME`, `$CLAUDE_CONFIG_DIR` (else
    /// `<home>/.claude`) and the platform's managed policy directory.
    pub fn new(
        project: &Path,
        home: Option<PathBuf>,
        config_dir: Option<PathBuf>,
        managed_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let home = match home {
            Some(home) => home,
            None => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?),
        };
        let plugins_env = match config_dir {
            Some(_) => None,
            None => env_dir("CLAUDE_CODE_PLUGIN_CACHE_DIR"),
        };
        let config_dir = config_dir.or_else(|| env_dir("CLAUDE_CONFIG_DIR"));
        let (config_dir, claude_json) = match config_dir {
            None => (home.join(".claude"), home.join(".claude.json")),
            Some(dir) => {
                let state = relocated_claude_json(&home, &dir);
                (dir, state)
            }
        };
        let project = project
            .canonicalize()
            .with_context(|| format!("project path {}", project.display()))?;
        Ok(Self {
            plugins_dir: plugins_env.unwrap_or_else(|| config_dir.join("plugins")),
            home,
            config_dir,
            claude_json,
            managed_dir: managed_dir.unwrap_or_else(default_managed_dir),
            project,
        })
    }

    /// Directory holding `.claude/settings.local.json`.
    ///
    /// Since v2.1.211 this is the git repository root. Outside a repo, or when
    /// the repo root is the home directory, it stays next to the project's
    /// `.claude/settings.json`.
    pub fn local_settings_root(&self) -> PathBuf {
        match self.git_root() {
            Some(root) if root != self.home => root,
            _ => self.project.clone(),
        }
    }

    /// The nearest directory at or above the project that holds `.git`.
    pub fn git_root(&self) -> Option<PathBuf> {
        git_root(&self.project)
    }

    /// Shorten a path for display: `~` for home, `.` for the project.
    pub fn display(&self, path: &Path) -> String {
        if let Ok(rel) = path.strip_prefix(&self.project) {
            return format!("./{}", rel.display());
        }
        if let Ok(rel) = path.strip_prefix(&self.home) {
            return format!("~/{}", rel.display());
        }
        path.display().to_string()
    }
}

/// `.claude.json` for a config directory given explicitly or by `CLAUDE_CONFIG_DIR`.
///
/// Unverified: assumes `.claude.json` moves into `CLAUDE_CONFIG_DIR` too. A directory that is
/// just the default `<home>/.claude` keeps the default `<home>/.claude.json` unless the file
/// exists inside it.
fn relocated_claude_json(home: &Path, dir: &Path) -> PathBuf {
    let inside = dir.join(".claude.json");
    if dir == home.join(".claude") && !inside.exists() {
        home.join(".claude.json")
    } else {
        inside
    }
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

fn default_managed_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode")
    } else if cfg!(windows) {
        PathBuf::from(r"C:\Program Files\ClaudeCode")
    } else {
        PathBuf::from("/etc/claude-code")
    }
}

fn git_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .map(Path::to_path_buf)
}

/// For a linked worktree, the main checkout's root. The worktree's `.git` is a file reading
/// `gitdir: <main>/.git/worktrees/<name>`.
pub fn main_checkout(root: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(root.join(".git")).ok()?;
    let gitdir = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
    let worktrees = root.join(gitdir).parent()?.to_path_buf();
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    let dot_git = worktrees.parent()?;
    if dot_git.file_name()? != ".git" {
        return None;
    }
    dot_git.parent().map(Path::to_path_buf)
}
