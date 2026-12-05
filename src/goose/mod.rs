//! goose adapter: event shape, matching and decision rules, checked against
//! goose v1.62.0 (<https://github.com/aaif-goose/goose/tree/v1.62.0>).
//!
//! goose reads hooks only from plugins (`<plugin>/hooks/hooks.json`). It runs each command
//! hook as `sh -c <command>` after replacing `${PLUGIN_ROOT}` in the command, with the event
//! JSON on stdin, `PLUGIN_ROOT` added to its own environment, and no working directory of its
//! own: the hook inherits goose's, which is the directory goose started in and the project
//! whose plugins it loaded. The probe runs hooks in the project, which matches a `goose`
//! session started there. Each module cites the goose source it follows.

pub mod decision;
pub mod event;
pub mod matcher;

use crate::harness::DiscoverOptions;
use crate::model::{Discovery, Hook, Probe, ProbeTool, RunOutput, Verdict};
use serde_json::Value;
use std::path::Path;

pub const READY: bool = false;

/// Every hook goose sees for `opts.project`. Not built yet.
pub fn discover(_opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
    anyhow::bail!("goose hook discovery is not built yet")
}

/// goose's name for a probe's tool, or `None` when goose has no such tool.
pub fn tool_name(tool: ProbeTool) -> Option<&'static str> {
    event::tool_name(tool)
}

/// True when goose runs `hook` for `probe`. goose matches on the tool name only, so the
/// project doesn't matter.
pub fn fires(hook: &Hook, probe: &Probe, _project: &Path) -> bool {
    matcher::fires(hook, probe)
}

/// The JSON goose writes to a hook's stdin. goose has no transcript path in its events.
pub fn event(probe: &Probe, project: &Path, _transcript: &Path) -> Value {
    event::event(probe, project)
}

/// goose's reading of one hook run.
pub fn decide(out: &RunOutput, hook: &Hook) -> Verdict {
    decision::decide(out, hook.on_failure_block)
}

/// Environment goose gives a hook from `--hook-command`: none. goose's only addition is
/// `PLUGIN_ROOT`, which belongs to a plugin, and `discover` sets it for each plugin's hooks.
pub fn hook_env(_project: &Path) -> Vec<(String, String)> {
    Vec::new()
}
