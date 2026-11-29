//! Finds the hooks Claude Code will run for a project, across managed, user, project, local
//! and plugin scopes.

use crate::model::Hook;
use std::path::PathBuf;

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

pub fn discover(_opts: &Options) -> anyhow::Result<Discovery> {
    Ok(Discovery::default())
}
