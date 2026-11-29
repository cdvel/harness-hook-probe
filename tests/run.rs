//! Runner tests: real `sh` processes, and the sandbox when it can start on this machine.

use harness_hook_probe::model::RunOutput;
use harness_hook_probe::run::{self, OUTPUT_CAP, Spec};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A project directory and a scratch directory, removed on drop.
struct Dirs {
    _root: tempfile::TempDir,
    cwd: PathBuf,
    scratch: PathBuf,
}

fn dirs() -> Dirs {
    let root = tempfile::tempdir().expect("temp dir");
    let cwd = root.path().join("project");
    let scratch = root.path().join("scratch");
    std::fs::create_dir(&cwd).expect("project dir");
    std::fs::create_dir(&scratch).expect("scratch dir");
    Dirs {
        _root: root,
        cwd,
        scratch,
    }
}

const LONG: Duration = Duration::from_secs(20);

fn run_in(
    d: &Dirs,
    command: &str,
    stdin: &[u8],
    env: &[(String, String)],
    timeout: Duration,
    isolate: bool,
) -> RunOutput {
    run::run(&Spec {
        command,
        stdin,
        cwd: &d.cwd,
        env,
        timeout,
        isolate,
        scratch: &d.scratch,
    })
}

fn sh(command: &str) -> RunOutput {
    run_in(&dirs(), command, b"", &[], LONG, false)
}

/// True once no process has this pid (waits for it to be reaped).
fn gone(pid: &str) -> bool {
    for _ in 0..40 {
        let alive = Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !alive {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn stdin_reaches_the_hook() {
    let event = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;
    let out = run_in(&dirs(), "cat", event, &[], LONG, false);
    assert_eq!(out.spawn_error, None);
    assert_eq!(out.stdout.as_bytes(), event);
    assert_eq!(out.code, Some(0));
}

#[test]
fn exit_codes_are_reported() {
    for (command, code) in [("exit 0", 0), ("exit 2", 2), ("exit 7", 7)] {
        let out = sh(command);
        assert_eq!(out.code, Some(code), "{command}");
        assert!(!out.timed_out);
    }
}

#[test]
fn stderr_is_captured() {
    let out = sh("echo allowed; echo blocked by guard >&2; exit 2");
    assert_eq!(out.stdout, "allowed\n");
    assert_eq!(out.stderr, "blocked by guard\n");
    assert_eq!(out.code, Some(2));
}

#[test]
fn env_and_scratch_dirs_are_passed() {
    let d = dirs();
    let env = [(
        "HHP_TEST_VAR".to_string(),
        "from the hook config".to_string(),
    )];
    let out = run_in(
        &d,
        r#"printf '%s\n' "$HHP_TEST_VAR" "$TMPDIR" "$XDG_CACHE_HOME" "$XDG_STATE_HOME""#,
        b"",
        &env,
        LONG,
        false,
    );
    let scratch = d.scratch.canonicalize().unwrap();
    let expected: Vec<String> = std::iter::once("from the hook config".to_string())
        .chain(
            ["tmp", "cache", "state"].map(|sub| scratch.join(sub).to_string_lossy().into_owned()),
        )
        .collect();
    assert_eq!(out.stdout.lines().collect::<Vec<_>>(), expected);
    for sub in ["tmp", "cache", "state"] {
        assert!(scratch.join(sub).is_dir(), "{sub} was not created");
    }
}

#[test]
fn hook_runs_in_its_working_directory() {
    let d = dirs();
    let out = run_in(&d, "pwd -P", b"", &[], LONG, false);
    assert_eq!(
        out.stdout.trim_end(),
        d.cwd.canonicalize().unwrap().to_string_lossy()
    );
}

#[test]
fn a_signal_leaves_no_exit_code() {
    let out = sh("kill -KILL $$");
    assert_eq!(out.code, None);
    assert!(!out.timed_out);
    assert_eq!(out.spawn_error, None);
}

#[test]
fn timeout_kills_the_hook_and_its_children() {
    let d = dirs();
    let start = Instant::now();
    let out = run_in(
        &d,
        r#"sh -c 'echo $$ > "$TMPDIR/child.pid"; exec sleep 30' & sleep 30"#,
        b"",
        &[],
        Duration::from_secs(1),
        false,
    );
    let elapsed = start.elapsed();
    assert!(out.timed_out);
    assert_eq!(out.code, None);
    assert!(elapsed < Duration::from_secs(6), "took {elapsed:?}");
    let pid = std::fs::read_to_string(d.scratch.join("tmp/child.pid")).expect("child pid");
    assert!(gone(pid.trim()), "the hook's child {} survived", pid.trim());
}

#[test]
fn output_held_open_by_a_background_process_stops_at_the_timeout() {
    let start = Instant::now();
    let out = run_in(
        &dirs(),
        "echo started; sleep 30 & exit 0",
        b"",
        &[],
        Duration::from_secs(1),
        false,
    );
    assert!(start.elapsed() < Duration::from_secs(6));
    assert_eq!(out.code, Some(0));
    assert!(out.timed_out);
    assert_eq!(out.stdout, "started\n");
}

#[test]
fn large_output_is_read_concurrently_and_capped() {
    let out = sh("yes | head -c 3000000; yes | head -c 200000 >&2");
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout.len(), OUTPUT_CAP);
    assert_eq!(out.stderr.len(), 200_000);
}

#[test]
fn a_hook_that_ignores_stdin_does_not_block() {
    let big = vec![b'x'; 4 << 20];
    let start = Instant::now();
    let out = run_in(&dirs(), "exit 0", &big, &[], LONG, false);
    assert_eq!(out.code, Some(0));
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_missing_working_directory_is_a_spawn_error() {
    let d = dirs();
    let missing = d.cwd.join("does-not-exist");
    let out = run::run(&Spec {
        command: "exit 0",
        stdin: b"",
        cwd: &missing,
        env: &[],
        timeout: LONG,
        isolate: false,
        scratch: &d.scratch,
    });
    let err = out.spawn_error.expect("spawn error");
    assert!(err.contains("does-not-exist"), "{err}");
    assert_eq!(out.code, None);
}
