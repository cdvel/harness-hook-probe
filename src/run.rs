//! Runs one hook command with a synthetic event on stdin, with a timeout and, by default,
//! inside a sandbox (bubblewrap on Linux, sandbox-exec on macOS).

use crate::model::RunOutput;
use std::path::Path;
use std::time::Duration;

/// How to run one hook.
pub struct Spec<'a> {
    /// Shell command, run with `sh -c` as the harness would.
    pub command: &'a str,
    /// Bytes written to the hook's stdin (the event JSON).
    pub stdin: &'a [u8],
    /// Working directory for the hook.
    pub cwd: &'a Path,
    /// Extra environment variables.
    pub env: &'a [(String, String)],
    pub timeout: Duration,
    /// Run inside the sandbox: no network, filesystem read-only except `scratch`.
    pub isolate: bool,
    /// Writable directory for the hook (cache, state, temp files).
    pub scratch: &'a Path,
}

/// Runs the hook and collects its output. Never panics on hook failure.
pub fn run(_spec: &Spec) -> RunOutput {
    RunOutput {
        spawn_error: Some("runner not implemented".into()),
        ..RunOutput::default()
    }
}

/// Checks that the sandbox can start on this machine; the error says why not.
pub fn check_isolation() -> Result<(), String> {
    Err("isolation not implemented".into())
}
