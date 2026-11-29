//! Reads a hook's exit code and output the way Claude Code does.

use crate::model::{Failure, RunOutput, Verdict};

/// Claude Code's reading of one PreToolUse hook run.
pub fn decide(_out: &RunOutput, on_failure_block: bool) -> Verdict {
    Verdict::Failed {
        failure: Failure::Spawn("decision rules not implemented".into()),
        blocks: on_failure_block,
    }
}
