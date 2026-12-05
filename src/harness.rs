//! The harnesses harness-hook-probe tests. Each one has an adapter module that finds the
//! hooks it will run, builds the event it sends a hook, decides which hooks fire for a tool
//! call, and reads a hook's answer by that harness's own rules: the same hook output can
//! block in one harness and let the call through in another.

use crate::model::{Discovery, Hook, Probe, ProbeTool, RunOutput, Verdict};
use crate::{claude, codex, goose};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    ClaudeCode,
    Codex,
    Goose,
}

/// Where to look for hooks. `None` fields fall back to the environment and platform defaults.
#[derive(Debug, Clone, Default)]
pub struct DiscoverOptions {
    pub project: PathBuf,
    /// Home directory (default `$HOME`).
    pub home: Option<PathBuf>,
    /// The harness's own configuration directory (Claude Code `CLAUDE_CONFIG_DIR`, Codex
    /// `CODEX_HOME`); default from the environment, else under the home directory.
    pub config_dir: Option<PathBuf>,
    /// The harness's managed or system configuration directory (default per platform).
    pub managed_dir: Option<PathBuf>,
}

impl Harness {
    pub const ALL: [Harness; 3] = [Harness::ClaudeCode, Harness::Codex, Harness::Goose];

    /// The name used on the command line and in JSON.
    pub fn id(self) -> &'static str {
        match self {
            Harness::ClaudeCode => "claude-code",
            Harness::Codex => "codex",
            Harness::Goose => "goose",
        }
    }

    /// The product name, for text output.
    pub fn label(self) -> &'static str {
        match self {
            Harness::ClaudeCode => "Claude Code",
            Harness::Codex => "Codex",
            Harness::Goose => "goose",
        }
    }

    /// False while the adapter is still being built.
    pub fn ready(self) -> bool {
        match self {
            Harness::ClaudeCode => true,
            Harness::Codex => codex::READY,
            Harness::Goose => goose::READY,
        }
    }

    /// Every hook the harness sees for `opts.project`, with notes on anything that changes
    /// which of them run.
    pub fn discover(self, opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
        match self {
            Harness::ClaudeCode => claude::discover::discover(&claude::discover::Options {
                project: opts.project.clone(),
                home: opts.home.clone(),
                config_dir: opts.config_dir.clone(),
                managed_dir: opts.managed_dir.clone(),
            }),
            Harness::Codex => codex::discover(opts),
            Harness::Goose => goose::discover(opts),
        }
    }

    /// The harness's name for a probe's tool, or `None` when no hook of this harness sees
    /// that kind of call.
    pub fn tool_name(self, tool: ProbeTool) -> Option<&'static str> {
        match self {
            Harness::ClaudeCode => Some(claude::event::tool_name(tool)),
            Harness::Codex => codex::tool_name(tool),
            Harness::Goose => goose::tool_name(tool),
        }
    }

    /// True when `hook` runs for `probe` in a session started in `project`.
    pub fn fires(self, hook: &Hook, probe: &Probe, project: &Path) -> bool {
        match self {
            Harness::ClaudeCode => claude::matcher::fires_at(hook, probe, project),
            Harness::Codex => codex::fires(hook, probe, project),
            Harness::Goose => goose::fires(hook, probe, project),
        }
    }

    /// The JSON the harness writes to a hook's stdin for `probe`.
    pub fn event(self, probe: &Probe, project: &Path, transcript: &Path) -> Value {
        match self {
            Harness::ClaudeCode => claude::event::event(probe, project, transcript),
            Harness::Codex => codex::event(probe, project, transcript),
            Harness::Goose => goose::event(probe, project, transcript),
        }
    }

    /// The harness's reading of one hook run.
    pub fn decide(self, out: &RunOutput, hook: &Hook) -> Verdict {
        match self {
            Harness::ClaudeCode => claude::decision::decide(out, hook.on_failure_block),
            Harness::Codex => codex::decide(out, hook),
            Harness::Goose => goose::decide(out, hook),
        }
    }

    /// Environment the harness gives every hook, for a hook given with `--hook-command`.
    pub fn hook_env(self, project: &Path) -> Vec<(String, String)> {
        match self {
            Harness::ClaudeCode => {
                vec![("CLAUDE_PROJECT_DIR".into(), project.display().to_string())]
            }
            Harness::Codex => codex::hook_env(project),
            Harness::Goose => goose::hook_env(project),
        }
    }
}
