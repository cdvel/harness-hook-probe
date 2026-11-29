//! Decides whether a hook fires for a probe: the event, the matcher and the `if` rule.

use crate::model::{Hook, Probe};

/// True when Claude Code would run `hook` for this probe's PreToolUse event.
pub fn fires(_hook: &Hook, _probe: &Probe) -> bool {
    false
}
