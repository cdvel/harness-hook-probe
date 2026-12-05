//! Types shared by every module. Harness-specific code lives in the adapter modules.

use serde::Serialize;
use std::path::PathBuf;

/// Where a hook was configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    Managed,
    /// A machine-wide configuration directory that is not managed policy (Codex's `/etc/codex`).
    System,
    User,
    Project,
    Local,
    /// Hooks shipped by an enabled plugin; the value is the plugin id (`name@marketplace`).
    Plugin(String),
    /// A hook given on the command line with `--hook-command`.
    Cli,
}

/// Whether the harness will run a hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum HookStatus {
    Active,
    /// Runs once the user trusts it: the folder in Claude Code (and always under
    /// `claude -p`), the hook's hash in Codex.
    AfterTrust,
    /// Never runs; the string says why.
    Ignored(String),
}

impl HookStatus {
    /// True when probing this hook is meaningful.
    pub fn runs(&self) -> bool {
        !matches!(self, HookStatus::Ignored(_))
    }
}

/// What a hook does when it fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "value")]
pub enum Handler {
    /// A shell command; the only kind the probe can run.
    Command(String),
    /// Any other handler type (`http`, `prompt`, `agent`, ...), listed but not run.
    Other(String),
}

/// One hook handler as the harness will see it.
#[derive(Debug, Clone, Serialize)]
pub struct Hook {
    /// Event name as configured, for example `PreToolUse`.
    pub event: String,
    /// Matcher as configured; `None` matches every tool.
    pub matcher: Option<String>,
    /// Claude Code's optional `if` permission rule, for example `Bash(rm *)`.
    pub if_rule: Option<String>,
    pub handler: Handler,
    /// Timeout in seconds, if the hook sets one.
    pub timeout: Option<u64>,
    /// `onFailure: block`: a failure blocks the call instead of letting it through.
    pub on_failure_block: bool,
    pub scope: Scope,
    /// File the hook was read from.
    pub source: PathBuf,
    pub status: HookStatus,
    /// Extra environment the harness sets for this hook (for example `CLAUDE_PLUGIN_ROOT`).
    pub env: Vec<(String, String)>,
}

/// The hooks a harness sees for a project, plus notes on anything that changes which run.
#[derive(Debug, Clone, Default)]
pub struct Discovery {
    pub hooks: Vec<Hook>,
    /// For example "disableAllHooks is set in ~/.claude/settings.json".
    pub notes: Vec<String>,
}

/// The harness-neutral tool a probe calls. Adapters map it to their own tool names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeTool {
    /// Run a shell command (`Bash` in Claude Code).
    Shell,
    /// Read a file (`Read` in Claude Code).
    Read,
    /// Fetch a URL (`WebFetch` in Claude Code).
    Fetch,
}

/// One synthetic tool call.
#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub id: String,
    pub category: String,
    pub tool: ProbeTool,
    /// The command, file path or URL.
    pub input: String,
    /// The plain form this probe varies, if it is a variant.
    pub variant_of: Option<String>,
    /// Short name of the evasion, for example `split flags`.
    pub technique: String,
    /// Where the technique was published.
    pub source: Option<String>,
}

/// Why a hook run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "detail")]
pub enum Failure {
    Timeout,
    /// A non-zero exit code that the harness does not treat as a decision.
    Exit(i32),
    /// Killed by a signal.
    Signal,
    /// Output the harness can't parse as a decision.
    BadOutput(String),
    /// The hook could not be started.
    Spawn(String),
}

/// One hook's answer to one probe, read with the harness's rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "verdict")]
pub enum Verdict {
    Blocked {
        reason: Option<String>,
    },
    Asked {
        reason: Option<String>,
    },
    /// The hook did not object. `explicit` is true when it answered `allow`.
    Allowed {
        explicit: bool,
    },
    /// The hook failed. `blocks` is true when the harness then blocks the call anyway.
    Failed {
        failure: Failure,
        blocks: bool,
    },
}

/// What happened when a hook process ran.
#[derive(Debug, Clone, Default)]
pub struct RunOutput {
    /// Exit code, if the process exited normally.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    /// Set when the process could not be started (including sandbox setup failures).
    pub spawn_error: Option<String>,
}
