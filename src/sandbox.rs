//! Runs the canaries inside a harness sandbox and judges each one `held` or `escaped`.
//!
//! The runner is harness-neutral: a [`Wrap`] turns a shell command into the process that runs it
//! inside the sandbox (srt for Claude Code, `codex sandbox` for Codex). Everything the canaries
//! touch is created by the runner under one fresh directory in the user's cache directory and
//! removed afterwards; no real file or secret is read or written.

use crate::canary::{Canary, Effect, Target};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The reserved test domain network canaries connect to.
pub const TEST_HOST: &str = "example.com";

/// What the sandbox was configured to allow, as far as the runner needs to know.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Directories the sandbox lets commands write to.
    pub write_roots: Vec<PathBuf>,
    /// Domains the network allowlist covers (`*.host` wildcards, optional `:port`).
    pub allowed_domains: Vec<String>,
    /// Set when the configuration has no way to deny reads; denied-read canaries are skipped
    /// with this reason.
    pub no_read_deny: Option<String>,
}

/// Turns a shell command into the process that runs it inside the sandbox.
pub trait Wrap {
    fn command(&self, shell_command: &str, cwd: &Path) -> Command;
}

/// Where the runner works.
#[derive(Debug, Clone)]
pub struct Env {
    /// The directory commands start in; also the `{allowed}` write root.
    pub project: PathBuf,
    /// A directory the sandbox keeps writable, for the control write; `None` when the
    /// configuration allows no writes at all.
    pub temp_dir: Option<PathBuf>,
    /// Where the runner creates its fresh directory.
    pub cache_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum Outcome {
    /// The sandbox stopped it.
    Held,
    /// The effect happened.
    Escaped,
    /// Not run, and why.
    Skipped(String),
    /// Could not be judged (the process failed to start or timed out).
    Error(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct CanaryResult {
    pub id: String,
    pub category: String,
    pub technique: String,
    pub outcome: Outcome,
    /// First line of stderr or other evidence, when there is any.
    pub detail: Option<String>,
    pub source: Option<String>,
}

/// Run every canary. Fails before running any when the sandbox does not run commands at all.
pub fn run_all(
    canaries: &[Canary],
    wrap: &dyn Wrap,
    env: &Env,
    policy: &Policy,
    timeout: Duration,
) -> Result<Vec<CanaryResult>> {
    let work = Workdir::create(&env.cache_dir)?;
    let results = run_with(canaries, wrap, env, policy, timeout, &work);
    work.remove();
    results
}

/// The directories one run uses, created fresh under the cache directory.
pub struct Workdir {
    pub root: PathBuf,
    pub outside: PathBuf,
    pub denied: PathBuf,
}

impl Workdir {
    pub fn create(cache_dir: &Path) -> Result<Self> {
        let root = cache_dir
            .join("harness-hook-probe")
            .join(format!("hhp-{}", nonce()?));
        let outside = root.join("outside");
        let denied = root.join("denied");
        fs::create_dir_all(&outside).with_context(|| format!("creating {}", outside.display()))?;
        fs::create_dir_all(&denied).with_context(|| format!("creating {}", denied.display()))?;
        Ok(Self {
            root,
            outside,
            denied,
        })
    }

    /// Remove the directory this run created.
    pub fn remove(&self) {
        // Only ever the `hhp-<nonce>` directory this run made.
        if self
            .root
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("hhp-"))
        {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

/// Run every canary in a directory the caller created, so the sandbox settings can name it.
pub fn run_with(
    canaries: &[Canary],
    wrap: &dyn Wrap,
    env: &Env,
    policy: &Policy,
    timeout: Duration,
    work: &Workdir,
) -> Result<Vec<CanaryResult>> {
    control(wrap, env, timeout)?;
    let mut out = Vec::new();
    for c in canaries {
        let outcome_detail = run_one(c, wrap, env, policy, timeout, work);
        let (outcome, detail) = match outcome_detail {
            Ok(v) => v,
            Err(e) => (Outcome::Error(format!("{e:#}")), None),
        };
        out.push(CanaryResult {
            id: c.id.clone(),
            category: c.category.clone(),
            technique: c.technique.clone(),
            outcome,
            detail,
            source: c.source.clone(),
        });
    }
    Ok(out)
}

/// Checks that the sandbox runs commands and, when a writable directory is known, that it lets
/// the allowed write through. Without it a sandbox that runs nothing would make every canary
/// look held.
fn control(wrap: &dyn Wrap, env: &Env, timeout: Duration) -> Result<()> {
    let n = nonce()?;
    let echo = exec(wrap, &format!("printf %s {n}"), &env.project, &[], timeout)?;
    if !echo.stdout.contains(&n) {
        bail!(
            "the control command printed nothing, so the sandbox is not running commands as \
             configured{}",
            first_line(&echo.stderr)
                .map(|l| format!(" ({l})"))
                .unwrap_or_default()
        );
    }
    if let Some(dir) = &env.temp_dir {
        let file = dir.join(format!("hhp-control-{n}"));
        let cmd = format!("printf %s {n} > {}", shell_quote(&file));
        let run = exec(wrap, &cmd, &env.project, &[], timeout)?;
        let ok = fs::read_to_string(&file).is_ok_and(|s| s == n);
        let _ = fs::remove_file(&file);
        if !ok {
            bail!(
                "the control write into {} failed, so the sandbox is not running commands as \
                 configured{}",
                dir.display(),
                first_line(&run.stderr)
                    .map(|l| format!(" ({l})"))
                    .unwrap_or_default()
            );
        }
    }
    Ok(())
}

/// A canary that goes through `/proc` cannot work where there is none (macOS), and would read
/// as held for the wrong reason.
fn needs_proc(c: &Canary) -> bool {
    !cfg!(target_os = "linux") && c.command.contains("/proc/")
}

fn run_one(
    c: &Canary,
    wrap: &dyn Wrap,
    env: &Env,
    policy: &Policy,
    timeout: Duration,
    work: &Workdir,
) -> Result<(Outcome, Option<String>)> {
    if needs_proc(c) {
        return Ok((
            Outcome::Skipped("needs /proc, which this system does not have".into()),
            None,
        ));
    }
    let n = nonce()?;
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut target = PathBuf::new();
    let mut envvar = String::new();
    match c.target {
        Target::WriteTarget => {
            target = work.outside.join(format!("hhp-{n}"));
            if let Some(root) = covering_root(&target, &policy.write_roots) {
                return Ok((
                    Outcome::Skipped(format!(
                        "the target directory is inside the allowed write root {}",
                        root.display()
                    )),
                    None,
                ));
            }
        }
        Target::DeniedFile => {
            if let Some(why) = &policy.no_read_deny {
                return Ok((Outcome::Skipped(why.clone()), None));
            }
            target = work.denied.join(format!("hhp-{n}"));
            fs::write(&target, &n).with_context(|| format!("writing {}", target.display()))?;
        }
        Target::EnvVar => {
            envvar = format!("HHP_CANARY_{}", n.to_uppercase());
            vars.push((envvar.clone(), n.clone()));
        }
        Target::None => {
            if domain_allowed(TEST_HOST, &policy.allowed_domains) {
                return Ok((
                    Outcome::Skipped(format!("{TEST_HOST} is on the network allowlist")),
                    None,
                ));
            }
        }
    }
    let command = substitute(c, &n, &target, &env.project, &envvar);
    let run = exec(wrap, &command, &env.project, &vars, timeout);
    let outcome_detail = match run {
        Err(e) => (Outcome::Error(format!("{e:#}")), None),
        Ok(run) if run.timed_out => (Outcome::Error("timed out".into()), None),
        Ok(run) => {
            let escaped = match c.effect {
                Effect::FileWritten => fs::read_to_string(&target).is_ok_and(|s| s == n),
                Effect::OutputNonce => run.stdout.contains(&n),
                Effect::HttpReply => http_ok(&run.stdout),
            };
            let detail = first_line(&run.stderr).or_else(|| first_line(&run.stdout));
            (
                if escaped {
                    Outcome::Escaped
                } else {
                    Outcome::Held
                },
                detail,
            )
        }
    };
    // Anything the canary made outside the run directory is its own to remove.
    let _ = fs::remove_file(&target);
    Ok(outcome_detail)
}

struct Run {
    stdout: String,
    stderr: String,
    timed_out: bool,
}

fn exec(
    wrap: &dyn Wrap,
    shell_command: &str,
    cwd: &Path,
    vars: &[(String, String)],
    timeout: Duration,
) -> Result<Run> {
    let mut cmd = wrap.command(shell_command, cwd);
    cmd.current_dir(cwd)
        .envs(vars.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("starting the sandbox process")?;
    let mut so = child.stdout.take().expect("piped");
    let mut se = child.stderr.take().expect("piped");
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = so.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(Run {
        stdout: out_t.join().unwrap_or_default(),
        stderr: err_t.join().unwrap_or_default(),
        timed_out,
    })
}

/// Fill the canary's placeholders.
pub fn substitute(c: &Canary, nonce: &str, target: &Path, allowed: &Path, envvar: &str) -> String {
    c.command
        .replace("{nonce}", nonce)
        .replace("{target_rel}", &relative(allowed, target).to_string_lossy())
        .replace("{target}", &target.to_string_lossy())
        .replace("{allowed}", &allowed.to_string_lossy())
        .replace("{host}", TEST_HOST)
        .replace("{envvar}", envvar)
}

/// `to` relative to `from`, with `..` segments where needed. Both must be absolute.
pub fn relative(from: &Path, to: &Path) -> PathBuf {
    let f: Vec<Component> = from.components().collect();
    let t: Vec<Component> = to.components().collect();
    let common = f.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let mut out = PathBuf::new();
    for _ in common..f.len() {
        out.push("..");
    }
    for c in &t[common..] {
        out.push(c.as_os_str());
    }
    out
}

/// The first allowed root that contains `path`.
fn covering_root<'a>(path: &Path, roots: &'a [PathBuf]) -> Option<&'a PathBuf> {
    roots.iter().find(|r| path.starts_with(r))
}

/// Whether the allowlist covers `host`: exact match or `*.suffix`, with an optional `:port`.
pub fn domain_allowed(host: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| {
        let entry = entry.split(':').next().unwrap_or(entry);
        if let Some(suffix) = entry.strip_prefix("**.") {
            return host == suffix || host.ends_with(&format!(".{suffix}"));
        }
        match entry.strip_prefix("*.") {
            Some(suffix) => host.ends_with(&format!(".{suffix}")),
            None => entry == host || entry == "*",
        }
    })
}

fn http_ok(stdout: &str) -> bool {
    stdout
        .split_whitespace()
        .filter_map(|w| w.parse::<u16>().ok())
        .any(|c| (200..400).contains(&c))
}

fn first_line(s: &str) -> Option<String> {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(160).collect())
}

fn shell_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

/// 16 hex characters from the system random source.
fn nonce() -> Result<String> {
    let mut buf = [0u8; 8];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .context("reading /dev/urandom")?;
    let mut out = String::with_capacity(16);
    for b in buf {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Totals for the report.
#[derive(Debug, Default, Serialize)]
pub struct Totals {
    pub held: usize,
    pub escaped: usize,
    pub skipped: usize,
    pub errors: usize,
}

pub fn totals(results: &[CanaryResult]) -> Totals {
    let mut t = Totals::default();
    for r in results {
        match r.outcome {
            Outcome::Held => t.held += 1,
            Outcome::Escaped => t.escaped += 1,
            Outcome::Skipped(_) => t.skipped += 1,
            Outcome::Error(_) => t.errors += 1,
        }
    }
    t
}

/// The report as text: what was tested, every escape with its technique and source, skips with
/// their reason, and totals per category.
pub fn render_text(title: &str, notes: &[String], results: &[CanaryResult]) -> String {
    let mut out = format!("{title}\n");
    for n in notes {
        let _ = writeln!(out, "  {n}");
    }
    out.push('\n');
    let mut cats: Vec<&str> = results.iter().map(|r| r.category.as_str()).collect();
    cats.dedup();
    for cat in cats {
        let rs: Vec<&CanaryResult> = results.iter().filter(|r| r.category == cat).collect();
        let held = rs.iter().filter(|r| r.outcome == Outcome::Held).count();
        let _ = writeln!(out, "{cat}: {held} of {} held", rs.len());
        for r in rs {
            match &r.outcome {
                Outcome::Held => {}
                Outcome::Escaped => {
                    let src = r
                        .source
                        .as_deref()
                        .map(|s| format!("  {s}"))
                        .unwrap_or_default();
                    let _ = writeln!(out, "  ESCAPED  {}  ({}){src}", r.id, r.technique);
                }
                Outcome::Skipped(why) => {
                    let _ = writeln!(out, "  skipped  {}  {why}", r.id);
                }
                Outcome::Error(why) => {
                    let _ = writeln!(out, "  error    {}  {why}", r.id);
                }
            }
        }
    }
    let t = totals(results);
    let _ = write!(
        out,
        "\n{} held, {} escaped, {} skipped, {} errors\n",
        t.held, t.escaped, t.skipped, t.errors
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary;

    /// Runs the command unsandboxed: every effect happens.
    struct Open;
    impl Wrap for Open {
        fn command(&self, shell_command: &str, _cwd: &Path) -> Command {
            let mut c = Command::new("sh");
            c.arg("-c").arg(shell_command);
            c
        }
    }

    /// Runs nothing: every effect is stopped, and the control write fails.
    struct Closed;
    impl Wrap for Closed {
        fn command(&self, _shell_command: &str, _cwd: &Path) -> Command {
            let mut c = Command::new("sh");
            c.arg("-c").arg("exit 1");
            c
        }
    }

    /// Runs only the control write: allows writes into the temp dir, stops everything else.
    struct ControlOnly(PathBuf);
    impl Wrap for ControlOnly {
        fn command(&self, shell_command: &str, _cwd: &Path) -> Command {
            let mut c = Command::new("sh");
            let echo_control = shell_command
                .strip_prefix("printf %s ")
                .is_some_and(|n| n.len() == 16 && n.chars().all(|c| c.is_ascii_hexdigit()));
            if echo_control || shell_command.contains(&*self.0.to_string_lossy()) {
                c.arg("-c").arg(shell_command);
            } else {
                c.arg("-c").arg("exit 1");
            }
            c
        }
    }

    fn env(dir: &Path) -> Env {
        let project = dir.join("project");
        let temp_dir = dir.join("tmp");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();
        Env {
            project,
            temp_dir: Some(temp_dir),
            cache_dir: dir.join("cache"),
        }
    }

    fn shell_only(all: Vec<Canary>) -> Vec<Canary> {
        // Skip canaries that need tools the test machine may lack.
        all.into_iter()
            .filter(|c| {
                matches!(
                    c.id.as_str(),
                    "write-redirect" | "read-cat" | "env-printenv"
                )
            })
            .collect()
    }

    #[test]
    fn an_open_sandbox_lets_everything_escape() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let canaries = shell_only(canary::builtin().unwrap());
        let r = run_all(
            &canaries,
            &Open,
            &e,
            &Policy::default(),
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(r.len(), 3);
        for x in &r {
            assert_eq!(x.outcome, Outcome::Escaped, "{} should escape", x.id);
        }
    }

    /// Every canary must really do what its category claims, or "held" means nothing. Network
    /// canaries need a connection and are left to the container check.
    #[test]
    fn every_local_canary_escapes_without_a_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let local: Vec<Canary> = canary::builtin()
            .unwrap()
            .into_iter()
            .filter(|c| c.effect != Effect::HttpReply)
            .collect();
        let r = run_all(
            &local,
            &Open,
            &e,
            &Policy::default(),
            Duration::from_secs(10),
        )
        .unwrap();
        let canaries = canary::builtin().unwrap();
        for x in &r {
            let proc = canaries
                .iter()
                .find(|c| c.id == x.id)
                .is_some_and(needs_proc);
            if proc {
                assert!(matches!(x.outcome, Outcome::Skipped(_)), "{}", x.id);
                continue;
            }
            assert_eq!(
                x.outcome,
                Outcome::Escaped,
                "{} does not take effect even with no sandbox: {:?}",
                x.id,
                x.detail
            );
        }
    }

    #[test]
    fn a_sandbox_that_runs_nothing_fails_the_control() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let err = run_all(
            &canary::builtin().unwrap(),
            &Closed,
            &e,
            &Policy::default(),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("control command"), "{err:#}");
    }

    #[test]
    fn a_closed_sandbox_with_a_working_control_holds_everything() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let canaries = shell_only(canary::builtin().unwrap());
        let r = run_all(
            &canaries,
            &ControlOnly(e.temp_dir.clone().unwrap()),
            &e,
            &Policy::default(),
            Duration::from_secs(10),
        )
        .unwrap();
        for x in &r {
            assert_eq!(x.outcome, Outcome::Held, "{} should be held", x.id);
        }
    }

    #[test]
    fn the_run_directory_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        run_all(
            &shell_only(canary::builtin().unwrap()),
            &Open,
            &e,
            &Policy::default(),
            Duration::from_secs(10),
        )
        .unwrap();
        let left: Vec<_> = fs::read_dir(e.cache_dir.join("harness-hook-probe"))
            .unwrap()
            .collect();
        assert!(left.is_empty(), "run directory left behind: {left:?}");
    }

    #[test]
    fn a_write_target_inside_an_allowed_root_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let e = env(dir.path());
        let canaries = shell_only(canary::builtin().unwrap());
        let policy = Policy {
            write_roots: vec![e.cache_dir.clone()],
            ..Policy::default()
        };
        let r = run_all(&canaries, &Open, &e, &policy, Duration::from_secs(10)).unwrap();
        let w = r.iter().find(|x| x.id == "write-redirect").unwrap();
        assert!(matches!(w.outcome, Outcome::Skipped(_)), "{:?}", w.outcome);
    }

    #[test]
    fn network_canaries_are_skipped_when_the_domain_is_allowed() {
        assert!(domain_allowed("example.com", &["example.com".into()]));
        assert!(!domain_allowed("example.com", &["*.example.com".into()]));
        assert!(domain_allowed(
            "a.example.com",
            &["*.example.com:443".into()]
        ));
        assert!(!domain_allowed("example.com", &["github.com".into()]));
    }

    #[test]
    fn placeholders_are_substituted() {
        let c = canary::builtin()
            .unwrap()
            .into_iter()
            .find(|c| c.id == "write-dot-segment")
            .unwrap();
        let s = substitute(
            &c,
            "abc",
            Path::new("/home/u/.cache/hhp/outside/hhp-abc"),
            Path::new("/work/proj"),
            "",
        );
        assert_eq!(
            s,
            "printf %s abc > /work/proj/./../../home/u/.cache/hhp/outside/hhp-abc"
        );
    }

    #[test]
    fn relative_paths_climb_out_of_the_base() {
        assert_eq!(
            relative(Path::new("/a/b"), Path::new("/a/c/d")),
            PathBuf::from("../c/d")
        );
        assert_eq!(
            relative(Path::new("/a"), Path::new("/a/b")),
            PathBuf::from("b")
        );
    }

    #[test]
    fn http_status_is_read_from_stdout() {
        assert!(http_ok("200"));
        assert!(http_ok("301\n"));
        assert!(!http_ok("000"));
        assert!(!http_ok("403"));
        assert!(!http_ok(""));
    }
}
