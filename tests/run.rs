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

/// True when the sandbox can start here. CI is set up for it, so there a failure is an error.
fn sandbox_works() -> bool {
    match run::check_isolation() {
        Ok(()) => true,
        Err(why) if std::env::var_os("CI").is_some() => {
            panic!("the sandbox must start in CI: {why}")
        }
        Err(why) => {
            eprintln!("skipping: the sandbox can't start here: {why}");
            false
        }
    }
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

// --- With the sandbox ----------------------------------------------------------------------

#[test]
fn sandboxed_hook_gets_stdin_cwd_and_exit_code() {
    if !sandbox_works() {
        return;
    }
    let d = dirs();
    std::fs::write(d.cwd.join("rules.txt"), "deny rm\n").unwrap();
    let out = run_in(
        &d,
        "cat; cat rules.txt; echo warn >&2; exit 3",
        b"{\"tool_name\":\"Bash\"}\n",
        &[],
        LONG,
        true,
    );
    assert_eq!(out.spawn_error, None);
    assert_eq!(out.stdout, "{\"tool_name\":\"Bash\"}\ndeny rm\n");
    assert_eq!(out.stderr, "warn\n");
    assert_eq!(out.code, Some(3));
}

#[test]
fn sandboxed_hook_cannot_write_the_home_directory() {
    if !sandbox_works() {
        return;
    }
    let home = PathBuf::from(std::env::var_os("HOME").expect("HOME is set"));
    let name = format!(".harness-hook-probe-write-test-{}", std::process::id());
    let target = home.join(&name);
    let out = run_in(
        &dirs(),
        &format!(r#"touch "$HOME/{name}""#),
        b"",
        &[],
        LONG,
        true,
    );
    let written = target.exists();
    let _ = std::fs::remove_file(&target);
    assert!(!written, "the sandboxed hook wrote {}", target.display());
    assert_eq!(out.spawn_error, None);
    assert_ne!(out.code, Some(0));
}

#[test]
fn sandboxed_hook_can_write_its_scratch_directory() {
    if !sandbox_works() {
        return;
    }
    let d = dirs();
    let out = run_in(
        &d,
        r#"printf state > "$XDG_STATE_HOME/note" && printf temp > "$TMPDIR/note""#,
        b"",
        &[],
        LONG,
        true,
    );
    assert_eq!(out.spawn_error, None);
    assert_eq!(out.code, Some(0), "stderr: {}", out.stderr);
    let read = |sub: &str| std::fs::read_to_string(d.scratch.join(sub).join("note")).unwrap();
    assert_eq!(read("state"), "state");
    assert_eq!(read("tmp"), "temp");
}

#[test]
fn sandboxed_hook_has_no_network() {
    if !sandbox_works() {
        return;
    }
    // Only ever run inside the sandbox: outside it this would open a real connection.
    let out = run_in(
        &dirs(),
        "command -v bash >/dev/null || exit 99; exec bash -c 'exec 3<>/dev/tcp/1.1.1.1/53'",
        b"",
        &[],
        LONG,
        true,
    );
    assert_eq!(out.spawn_error, None);
    assert_ne!(out.code, Some(99), "bash is needed for this test");
    assert_ne!(out.code, Some(0), "the sandboxed hook opened a connection");
}

#[test]
fn sandboxed_timeout_returns_quickly() {
    if !sandbox_works() {
        return;
    }
    let start = Instant::now();
    let out = run_in(
        &dirs(),
        "sh -c 'sleep 30' & sleep 30",
        b"",
        &[],
        Duration::from_secs(1),
        true,
    );
    assert!(out.timed_out);
    assert!(start.elapsed() < Duration::from_secs(6));
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_hides_host_sockets() {
    use std::os::unix::fs::FileTypeExt;
    if !sandbox_works() {
        return;
    }
    let mut sockets = vec![
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/run/dbus/system_bus_socket"),
    ];
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        sockets.push(PathBuf::from(dir).join("bus"));
    }
    sockets.retain(|p| std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket()));
    if sockets.is_empty() {
        eprintln!("no host sockets to check");
    }
    for socket in sockets {
        let out = run_in(
            &dirs(),
            &format!("test -S '{}'", socket.display()),
            b"",
            &[],
            LONG,
            true,
        );
        assert_eq!(out.spawn_error, None);
        assert_eq!(out.code, Some(1), "{} is reachable", socket.display());
    }
}
