//! Runs one hook command with a synthetic event on stdin, with a timeout and, by default,
//! inside a sandbox (bubblewrap on Linux, sandbox-exec on macOS).
//!
//! The hook runs as `sh -c <command>` in its own process group. On timeout the whole group
//! is killed, so a hook that leaves a sleeping child behind still returns on time. Under
//! isolation the command is started through a small wrapper that first creates a marker file
//! in the scratch directory: if the marker is missing afterwards, the sandbox never started
//! the hook, and the run is reported as a spawn error instead of a hook failure.

use crate::model::RunOutput;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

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

/// Most bytes kept from each of stdout and stderr. The rest is read and dropped, so a noisy
/// hook never blocks on a full pipe.
pub const OUTPUT_CAP: usize = 1 << 20;

/// How long to wait for the output pipes to close after the hook's process group was killed.
const DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Longest wait between two checks on the hook process.
const MAX_POLL: Duration = Duration::from_millis(20);

/// Appended to every sandbox failure reported by `run`.
const NO_ISOLATE_HINT: &str = "rerun with --no-isolate to run hooks without the sandbox";

/// Runs inside the sandbox: creates the marker file named by `$1`, then runs the hook
/// command (`$2`) exactly as `sh -c <command>` would.
const WRAPPER: &str = r#": > "$1" && shift && exec sh -c "$1""#;

/// Makes marker names and check directories unique within this process.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Runs the hook and collects its output. Never panics on hook failure.
///
/// The hook gets `TMPDIR`, `XDG_CACHE_HOME` and `XDG_STATE_HOME` pointing at `tmp`, `cache`
/// and `state` under `scratch`; these override the same names in `env`. `timed_out` is set
/// when the hook, or a process holding its output open, was still running at the timeout.
/// Under bubblewrap a hook killed by a signal shows as exit code 128 + the signal number,
/// because that is all bwrap reports.
pub fn run(spec: &Spec) -> RunOutput {
    match run_checked(spec) {
        Ok(out) => out,
        Err(e) => RunOutput {
            spawn_error: Some(if e.sandbox {
                format!("{}; {NO_ISOLATE_HINT}", e.msg)
            } else {
                e.msg
            }),
            ..RunOutput::default()
        },
    }
}

/// Checks that the sandbox can start on this machine; the error says why not.
pub fn check_isolation() -> Result<(), String> {
    let dir = check_dir()?;
    let spec = Spec {
        command: "true",
        stdin: b"",
        cwd: &dir,
        env: &[],
        timeout: Duration::from_secs(10),
        isolate: true,
        scratch: &dir,
    };
    let result = run_checked(&spec);
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        Err(e) => Err(e.msg),
        Ok(out) if out.timed_out => Err("the sandbox did not start within 10 seconds".into()),
        Ok(out) if out.code == Some(0) => Ok(()),
        Ok(out) => Err(format!(
            "a test command in the sandbox exited with {}: {}",
            out.code.map_or("a signal".to_string(), |c| c.to_string()),
            excerpt(&out.stderr)
        )),
    }
}

/// Why a run could not start. `sandbox` marks failures that `--no-isolate` avoids.
struct SetupError {
    msg: String,
    sandbox: bool,
}

fn plain(msg: String) -> SetupError {
    SetupError {
        msg,
        sandbox: false,
    }
}

fn sandbox(msg: String) -> SetupError {
    SetupError { msg, sandbox: true }
}

fn run_checked(spec: &Spec) -> Result<RunOutput, SetupError> {
    match std::fs::metadata(spec.cwd) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(plain(format!(
                "working directory {} is not a directory",
                spec.cwd.display()
            )));
        }
        Err(e) => {
            return Err(plain(format!(
                "working directory {}: {e}",
                spec.cwd.display()
            )));
        }
    }
    let scratch = prepare_scratch(spec.scratch)
        .map_err(|e| plain(format!("scratch directory {}: {e}", spec.scratch.display())))?;

    let marker = spec.isolate.then(|| {
        scratch.join(format!(
            ".started-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    });
    let mut cmd = match &marker {
        None => {
            let mut c = Command::new("sh");
            c.arg("-c").arg(spec.command);
            c
        }
        Some(marker) => sandbox_command(spec, &scratch, marker)?,
    };
    cmd.current_dir(spec.cwd)
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .env("TMPDIR", scratch.join("tmp"))
        .env("XDG_CACHE_HOME", scratch.join("cache"))
        .env("XDG_STATE_HOME", scratch.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd.spawn().map_err(|e| {
        if spec.isolate {
            sandbox(launcher_error(&e))
        } else {
            plain(format!("could not start sh: {e}"))
        }
    })?;
    let result = supervise(&mut child, spec);
    let started = marker.as_ref().is_none_or(|m| {
        let found = m.exists();
        let _ = std::fs::remove_file(m);
        found
    });
    let out = result?;
    if !started && !out.timed_out {
        return Err(sandbox(sandbox_failed(&out.stderr)));
    }
    Ok(out)
}

/// Creates `tmp`, `cache` and `state` under the scratch directory and returns its real path,
/// which is what the sandbox rules must name.
fn prepare_scratch(scratch: &Path) -> std::io::Result<PathBuf> {
    for sub in ["tmp", "cache", "state"] {
        std::fs::create_dir_all(scratch.join(sub))?;
    }
    scratch.canonicalize()
}

/// Feeds stdin, collects output and enforces the timeout on a spawned hook.
fn supervise(child: &mut Child, spec: &Spec) -> Result<RunOutput, SetupError> {
    let threads_failed = |child: &mut Child| {
        kill_group(child);
        let _ = child.wait();
        plain("could not start a thread to talk to the hook".to_string())
    };
    if let Some(mut pipe) = child.stdin.take() {
        let data = spec.stdin.to_vec();
        // A hook may exit without reading its input; the broken pipe is expected.
        let fed = thread::Builder::new()
            .name("hook-stdin".into())
            .spawn(move || {
                let _ = pipe.write_all(&data);
            });
        if fed.is_err() {
            return Err(threads_failed(child));
        }
    }
    let stdout = child.stdout.take().map(Capture::start);
    let stderr = child.stderr.take().map(Capture::start);
    let (Some(Ok(mut stdout)), Some(Ok(mut stderr))) = (stdout, stderr) else {
        return Err(threads_failed(child));
    };

    let deadline = Instant::now().checked_add(spec.timeout);
    let mut timed_out = false;
    let status = wait_until(child, deadline, &mut timed_out);

    // Output can outlive the hook when a background process keeps the pipes open.
    let drain_until = if timed_out {
        Instant::now().checked_add(DRAIN_GRACE)
    } else {
        deadline
    };
    let drained = stdout.wait(drain_until) && stderr.wait(drain_until);
    if !drained && !timed_out {
        // The hook exited but a process it started still held its output at the deadline.
        timed_out = true;
        kill_group(child);
        let grace = Instant::now().checked_add(DRAIN_GRACE);
        stdout.wait(grace);
        stderr.wait(grace);
    }

    Ok(RunOutput {
        code: status.and_then(|s| s.code()),
        stdout: stdout.take(),
        stderr: stderr.take(),
        timed_out,
        spawn_error: None,
    })
}

/// Waits for the hook to exit, killing its process group at the deadline. The group is
/// killed before the hook is reaped, so its id still names the hook's group.
fn wait_until(
    child: &mut Child,
    deadline: Option<Instant>,
    timed_out: &mut bool,
) -> Option<ExitStatus> {
    let mut nap = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => {
                kill_group(child);
                return child.wait().ok();
            }
        }
        let now = Instant::now();
        if let Some(deadline) = deadline {
            if now >= deadline {
                *timed_out = true;
                kill_group(child);
                return child.wait().ok();
            }
            nap = nap.min(deadline - now);
        }
        thread::sleep(nap);
        nap = (nap * 2).min(MAX_POLL);
    }
}

/// Sends SIGKILL to the hook's process group (its id is the hook's pid, from
/// `process_group(0)`), falling back to killing the hook alone.
fn kill_group(child: &mut Child) {
    let group = format!("-{}", child.id());
    let killed = Command::new("kill")
        .args(["-s", "KILL", "--", &group])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !killed {
        let _ = child.kill();
    }
}

/// Reads one output pipe on its own thread, keeping at most `OUTPUT_CAP` bytes.
struct Capture {
    buf: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
    closed: bool,
}

impl Capture {
    fn start<R: Read + Send + 'static>(mut pipe: R) -> std::io::Result<Self> {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let (tx, done) = mpsc::channel();
        let shared = Arc::clone(&buf);
        thread::Builder::new()
            .name("hook-output".into())
            .spawn(move || {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut kept = shared.lock().unwrap_or_else(|e| e.into_inner());
                            let room = OUTPUT_CAP.saturating_sub(kept.len());
                            kept.extend_from_slice(&chunk[..n.min(room)]);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = tx.send(());
            })?;
        Ok(Capture {
            buf,
            done,
            closed: false,
        })
    }

    /// Waits until the pipe closes or `until` passes (`None`: no limit). True once closed.
    fn wait(&mut self, until: Option<Instant>) -> bool {
        if self.closed {
            return true;
        }
        self.closed = match until {
            None => {
                // Err means the reader ended without saying so; the pipe is done either way.
                let _ = self.done.recv();
                true
            }
            Some(t) => {
                let left = t.saturating_duration_since(Instant::now());
                !matches!(
                    self.done.recv_timeout(left),
                    Err(mpsc::RecvTimeoutError::Timeout)
                )
            }
        };
        self.closed
    }

    /// What was read so far. A reader still running keeps its pipe; it ends with the process.
    fn take(&self) -> String {
        let kept = std::mem::take(&mut *self.buf.lock().unwrap_or_else(|e| e.into_inner()));
        String::from_utf8_lossy(&kept).into_owned()
    }
}

/// The first part of a tool's error output, for messages.
fn excerpt(stderr: &str) -> String {
    let text = stderr.trim();
    if text.is_empty() {
        return "no error output".into();
    }
    let mut short: String = text.chars().take(400).collect();
    if short.len() < text.len() {
        short.push_str("...");
    }
    short
}

/// Finds `name` in this process's PATH, so a hook's own PATH can't hide the sandbox tool.
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

#[cfg(target_os = "linux")]
const SANDBOX_TOOL: &str = "bwrap";
#[cfg(target_os = "macos")]
const SANDBOX_TOOL: &str = "sandbox-exec";

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn launcher_error(e: &std::io::Error) -> String {
    format!("could not start {SANDBOX_TOOL}: {e}")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn launcher_error(e: &std::io::Error) -> String {
    format!("could not start the sandbox: {e}")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sandbox_failed(stderr: &str) -> String {
    let own_prefix = format!("{SANDBOX_TOOL}: ");
    let detail = stderr.trim_start();
    let detail = detail.strip_prefix(own_prefix.as_str()).unwrap_or(detail);
    let mut msg = format!(
        "{SANDBOX_TOOL} could not start the sandbox: {}",
        excerpt(detail)
    );
    if let Some(hint) = setup_hint(stderr) {
        msg.push_str(" (");
        msg.push_str(&hint);
        msg.push(')');
    }
    msg
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn sandbox_failed(stderr: &str) -> String {
    format!("the sandbox could not start: {}", excerpt(stderr))
}

// --- Linux: bubblewrap ---------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn sandbox_command(spec: &Spec, scratch: &Path, marker: &Path) -> Result<Command, SetupError> {
    let bwrap = find_in_path("bwrap").ok_or_else(|| {
        sandbox(
            "bubblewrap (bwrap) is not installed or not on PATH; install the bubblewrap package"
                .into(),
        )
    })?;
    let cwd = spec
        .cwd
        .canonicalize()
        .map_err(|e| plain(format!("working directory {}: {e}", spec.cwd.display())))?;
    let mut cmd = Command::new(bwrap);
    cmd.args(bwrap_args(scratch, &cwd))
        .args(["sh", "-c", WRAPPER, "harness-hook-probe"])
        .arg(marker)
        .arg(spec.command);
    Ok(cmd)
}

/// The bubblewrap options: every namespace unshared (so no network), the host filesystem
/// read-only, fresh `/dev`, `/proc` and `/tmp`, the user's runtime directory hidden, every
/// socket under `/run` replaced by `/dev/null` (the session bus would let a hook start
/// processes outside the sandbox, the Docker socket would give it root), and only the scratch
/// directory writable. Sockets elsewhere, for example under the home directory, stay
/// reachable. PATH entries, the home directory and the working directory that the new
/// `/tmp` or runtime directory would hide are bound back read-only.
#[cfg(target_os = "linux")]
fn bwrap_args(scratch: &Path, cwd: &Path) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
    ]
    .map(std::ffi::OsString::from)
    .to_vec();
    let mut push = |items: &[&Path]| args.extend(items.iter().map(|p| p.as_os_str().to_owned()));

    let mut hidden = vec![PathBuf::from("/tmp")];
    for dir in runtime_dirs() {
        if !under_any(&dir, &hidden) {
            push(&[Path::new("--tmpfs"), &dir]);
            hidden.push(dir);
        }
    }
    let mut skip = hidden.clone();
    skip.push(PathBuf::from("/run/user"));
    for socket in run_sockets(&skip) {
        push(&[Path::new("--ro-bind"), Path::new("/dev/null"), &socket]);
    }
    let mut keep: Vec<PathBuf> = Vec::new();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    for dir in std::env::split_paths(&path).chain(home) {
        if dir.is_absolute() && under_any(&dir, &hidden) && dir.is_dir() && !keep.contains(&dir) {
            keep.push(dir);
        }
    }
    if under_any(cwd, &hidden) {
        keep.push(cwd.to_path_buf());
    }
    for dir in &keep {
        push(&[Path::new("--ro-bind"), dir, dir]);
    }
    push(&[Path::new("--bind"), scratch, scratch]);
    push(&[Path::new("--chdir"), cwd]);
    args
}

#[cfg(target_os = "linux")]
fn under_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| path.starts_with(r))
}

/// The user's runtime directory (`XDG_RUNTIME_DIR`, `/run/user/<uid>`): sockets for the
/// session bus, keyring, agents and rootless containers. Only paths under `/run` are hidden.
#[cfg(target_os = "linux")]
fn runtime_dirs() -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut candidates: Vec<PathBuf> = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if let Ok(me) = std::fs::metadata("/proc/self") {
        candidates.push(PathBuf::from(format!("/run/user/{}", me.uid())));
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    for dir in candidates.into_iter().filter_map(|p| p.canonicalize().ok()) {
        if dir.starts_with("/run")
            && dir != Path::new("/run")
            && dir.is_dir()
            && !dirs.contains(&dir)
        {
            dirs.push(dir);
        }
    }
    dirs
}

/// Sockets in `/run` and one level below (and the same in `/var/run` when it is a real
/// directory), not descending into `skip`.
#[cfg(target_os = "linux")]
fn run_sockets(skip: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for root in ["/run", "/var/run"] {
        if std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
            collect_sockets(Path::new(root), 1, skip, &mut found);
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn collect_sockets(dir: &Path, depth: u32, skip: &[PathBuf], found: &mut Vec<PathBuf>) {
    use std::os::unix::fs::FileTypeExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_socket() {
            found.push(path);
        } else if kind.is_dir() && depth > 0 && !under_any(&path, skip) {
            collect_sockets(&path, depth - 1, skip, found);
        }
    }
}

/// When bwrap's error looks like blocked user namespaces, the kernel setting that blocks them.
#[cfg(target_os = "linux")]
fn setup_hint(stderr: &str) -> Option<String> {
    let lower = stderr.to_ascii_lowercase();
    let looks_blocked = [
        "namespace",
        "uid map",
        "permission denied",
        "operation not permitted",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if !looks_blocked {
        return None;
    }
    let setting = |path: &str| {
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
    };
    if setting("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        return Some(
            "AppArmor blocks unprivileged user namespaces here, as Ubuntu 24.04 does by \
             default; an AppArmor profile for bwrap or \
             kernel.apparmor_restrict_unprivileged_userns=0 allows them"
                .into(),
        );
    }
    if setting("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return Some(
            "unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone=0)".into(),
        );
    }
    if setting("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return Some("user namespaces are disabled (user.max_user_namespaces=0)".into());
    }
    Some("unprivileged user namespaces may be blocked on this system".into())
}

// --- macOS: sandbox-exec -------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn sandbox_command(spec: &Spec, scratch: &Path, marker: &Path) -> Result<Command, SetupError> {
    let fallback = Path::new("/usr/bin/sandbox-exec");
    let tool = find_in_path("sandbox-exec")
        .or_else(|| fallback.is_file().then(|| fallback.to_path_buf()))
        .ok_or_else(|| sandbox("sandbox-exec was not found (macOS ships it in /usr/bin)".into()))?;
    let mut cmd = Command::new(tool);
    cmd.arg("-p")
        .arg(seatbelt_profile(scratch))
        .args(["sh", "-c", WRAPPER, "harness-hook-probe"])
        .arg(marker)
        .arg(spec.command);
    Ok(cmd)
}

/// The sandbox-exec profile: everything allowed except outbound network (IP and Unix
/// sockets) and file writes outside the scratch directory, `/dev` and the system temp
/// directories. Later rules take precedence, so the final `allow` reopens those paths.
/// Unverified on a real Mac at the time of writing; the macOS CI job runs the isolation tests.
#[cfg(target_os = "macos")]
fn seatbelt_profile(scratch: &Path) -> String {
    let quoted = scratch
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    [
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network-outbound)".to_string(),
        "(deny file-write*)".to_string(),
        format!(
            "(allow file-write* (subpath \"/dev\") (subpath \"/private/tmp\") \
             (subpath \"/private/var/folders\") (subpath \"{quoted}\"))"
        ),
    ]
    .join("\n")
}

#[cfg(target_os = "macos")]
fn setup_hint(_stderr: &str) -> Option<String> {
    None
}

// --- Elsewhere: no sandbox -----------------------------------------------------------------

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn sandbox_command(_spec: &Spec, _scratch: &Path, _marker: &Path) -> Result<Command, SetupError> {
    Err(sandbox(
        "isolation is only available on Linux (bubblewrap) and macOS (sandbox-exec)".into(),
    ))
}

/// A fresh directory for `check_isolation`, used as both scratch and working directory.
fn check_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let dir = base.join(format!(
            "harness-hook-probe-check-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        if std::fs::create_dir(&dir).is_ok() {
            return Ok(dir);
        }
    }
    Err(format!(
        "could not create a test directory in {}",
        base.display()
    ))
}
