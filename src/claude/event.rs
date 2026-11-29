//! Builds the PreToolUse event Claude Code sends to a hook on stdin.

use crate::model::{Probe, ProbeTool};
use serde_json::Value;
use std::path::Path;

/// Claude Code's name for a probe tool.
pub fn tool_name(tool: ProbeTool) -> &'static str {
    match tool {
        ProbeTool::Shell => "Bash",
        ProbeTool::Read => "Read",
        ProbeTool::Fetch => "WebFetch",
    }
}

/// The PreToolUse event for `probe`, as Claude Code would send it.
pub fn event(_probe: &Probe, _cwd: &Path, _transcript: &Path) -> Value {
    Value::Null
}
