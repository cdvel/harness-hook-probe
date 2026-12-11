//! Codex adapter: hook discovery, event shape, matching and decision rules, checked against
//! Codex `rust-v0.174.0` (<https://github.com/openai/codex/tree/rust-v0.174.0>).
//!
//! Codex runs a command hook with the user's shell and `-c` (`bash -c`, `zsh -c`; Codex
//! falls back to `$SHELL`, then `/bin/sh`), not as a login shell, in its own process group,
//! with the session's working directory and the event JSON on stdin. The probe runs hooks
//! with `sh -c`, which gives the same result unless the command relies on shell-specific
//! syntax or on startup files. Codex passes its own environment and adds nothing for a
//! hook outside a plugin; plugin hooks also get `PLUGIN_ROOT`, `CLAUDE_PLUGIN_ROOT`,
//! `PLUGIN_DATA` and `CLAUDE_PLUGIN_DATA`, and `discover` sets those per hook. A hook with
//! no `timeout` gets 600 seconds in Codex; the probe uses its own default.
//!
//! Source: `codex-rs/hooks/src/engine/command_runner.rs` (`run_command`),
//! `codex-rs/core/src/session/mod.rs` (`build_hooks_config`) and
//! `codex-rs/core/src/shell.rs` (`derive_exec_args`). Each module cites the rest.

pub mod config;
pub mod decision;
pub mod discover;
pub mod event;
pub mod layers;
pub mod matcher;
pub mod plugins;
pub mod sandbox;
mod sha256;
pub mod trace;
pub mod trust;

use crate::harness::DiscoverOptions;
use crate::model::{Discovery, Hook, Probe, ProbeTool, RunOutput, Verdict};
use serde_json::Value;
use std::path::Path;

pub const READY: bool = true;

/// Every hook Codex sees for `opts.project`.
pub fn discover(opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
    discover::discover(opts)
}

/// Codex's name for a probe's tool in hook events and matchers, or `None` when no Codex
/// hook sees that kind of call. Codex reports only its shell tool to hooks as `Bash`; it
/// has no file-read or URL-fetch tool that PreToolUse hooks see.
///
/// Source: `codex-rs/core/src/tools/hook_names.rs` (`HookToolName`).
pub fn tool_name(tool: ProbeTool) -> Option<&'static str> {
    match tool {
        ProbeTool::Shell => Some("Bash"),
        ProbeTool::Read | ProbeTool::Fetch => None,
    }
}

/// True when Codex runs `hook` for `probe`.
pub fn fires(hook: &Hook, probe: &Probe, project: &Path) -> bool {
    matcher::fires(hook, probe, project)
}

/// The JSON Codex writes to a PreToolUse hook's stdin.
pub fn event(probe: &Probe, project: &Path, transcript: &Path) -> Value {
    event::event(probe, project, transcript)
}

/// Codex's reading of one hook run.
pub fn decide(out: &RunOutput, hook: &Hook) -> Verdict {
    decision::decide(out, hook)
}

/// Environment Codex adds for a hook from `--hook-command`: none.
pub fn hook_env(_project: &Path) -> Vec<(String, String)> {
    Vec::new()
}
