//! goose adapter. Not built yet: `READY` is false, so the command line refuses `--harness goose`.

use crate::harness::DiscoverOptions;
use crate::model::{Discovery, Hook, Probe, ProbeTool, RunOutput, Verdict};
use serde_json::Value;
use std::path::Path;

pub const READY: bool = false;

pub fn discover(_opts: &DiscoverOptions) -> anyhow::Result<Discovery> {
    anyhow::bail!("goose support is not built yet")
}

pub fn tool_name(tool: ProbeTool) -> Option<&'static str> {
    match tool {
        ProbeTool::Shell => Some("shell"),
        ProbeTool::Read | ProbeTool::Fetch => None,
    }
}

pub fn fires(_hook: &Hook, _probe: &Probe, _project: &Path) -> bool {
    false
}

pub fn event(_probe: &Probe, _project: &Path, _transcript: &Path) -> Value {
    Value::Null
}

pub fn decide(_out: &RunOutput, hook: &Hook) -> Verdict {
    Verdict::Failed {
        failure: crate::model::Failure::Spawn("goose support is not built yet".into()),
        blocks: hook.on_failure_block,
    }
}

pub fn hook_env(_project: &Path) -> Vec<(String, String)> {
    Vec::new()
}
