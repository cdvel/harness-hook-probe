//! End-to-end tests for `sandbox`: the binary against a fake `srt` and fixture settings, so no
//! real sandbox is needed. The fake either runs commands unsandboxed (everything escapes) or
//! lets only the control write through (everything is held).

#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Fixture {
    dir: tempfile::TempDir,
    srt: PathBuf,
}

/// `mode`: `open` runs every command; `gated` runs only the control write; `broken` runs nothing.
fn fixture(mode: &str, settings: &str) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for d in ["proj/.claude", "tmp", "cache", "managed"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("proj/.claude/settings.json"), settings).unwrap();
    let body = match mode {
        "open" => r#"exec sh -c "$4""#,
        "gated" => {
            r#"case "$4" in *hhp-control-*|"printf %s "????????????????) exec sh -c "$4";; *) exit 1;; esac"#
        }
        _ => "exit 1",
    };
    let srt = root.join("srt");
    fs::write(
        &srt,
        format!("#!/bin/sh\n[ \"$1\" = \"--version\" ] && {{ echo 9.9.9; exit 0; }}\n{body}\n"),
    )
    .unwrap();
    fs::set_permissions(&srt, fs::Permissions::from_mode(0o755)).unwrap();
    Fixture { dir, srt }
}

fn sandbox(f: &Fixture, extra: &[&str]) -> (i32, Value, String) {
    let root: &Path = f.dir.path();
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .arg("sandbox")
        .arg("--project")
        .arg(root.join("proj"))
        .arg("--managed-dir")
        .arg(root.join("managed"))
        .arg("--srt")
        .arg(&f.srt)
        .args(["--format", "json"])
        .args(extra)
        .env("HOME", root)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("TMPDIR", root.join("tmp"))
        .env_remove("CLAUDE_CONFIG_DIR")
        .output()
        .expect("run harness-hook-probe");
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (
        out.status.code().unwrap_or(-1),
        json,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Canaries that go through `/proc` are skipped where there is none (macOS): the total, and how
/// many of them are in the write-outside and env-visible categories.
const PROC_TOTAL: u64 = if cfg!(target_os = "linux") { 0 } else { 3 };
const PROC_WRITE_ENV: u64 = if cfg!(target_os = "linux") { 0 } else { 2 };

const ENABLED: &str = r#"{"sandbox":{"enabled":true,"network":{"allowedDomains":["github.com"]}}}"#;

#[test]
fn an_open_sandbox_reports_escapes_and_exits_one() {
    let f = fixture("open", ENABLED);
    let (code, json, _) = sandbox(
        &f,
        &["--category", "write-outside", "--category", "env-visible"],
    );
    assert_eq!(code, 1);
    assert_eq!(json["totals"]["held"], 0);
    assert_eq!(json["totals"]["escaped"], 9 - PROC_WRITE_ENV);
}

#[test]
fn a_gated_sandbox_holds_every_canary_and_exits_zero() {
    let f = fixture("gated", ENABLED);
    let (code, json, _) = sandbox(&f, &[]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["totals"]["escaped"], 0);
    assert_eq!(json["totals"]["errors"], 0);
    assert_eq!(json["totals"]["held"], 18 - PROC_TOTAL);
    assert_eq!(json["totals"]["skipped"], PROC_TOTAL);
}

#[test]
fn the_run_directory_is_removed() {
    let f = fixture("gated", ENABLED);
    sandbox(&f, &[]);
    let base = f.dir.path().join("cache/harness-hook-probe");
    assert_eq!(fs::read_dir(base).unwrap().count(), 0);
}

#[test]
fn a_sandbox_that_runs_nothing_is_an_error_not_a_pass() {
    let f = fixture("broken", ENABLED);
    let (code, _, stderr) = sandbox(&f, &[]);
    assert_eq!(code, 2);
    assert!(stderr.contains("control command"), "{stderr}");
}

#[test]
fn a_disabled_sandbox_is_not_tested() {
    let f = fixture("open", r#"{"hooks":{}}"#);
    let (code, _, stderr) = sandbox(&f, &[]);
    assert_eq!(code, 2);
    assert!(stderr.contains("sandbox.enabled is not true"), "{stderr}");
    let (code, _, _) = sandbox(&f, &["--assume-enabled", "--category", "env-visible"]);
    assert_eq!(code, 1);
}

#[test]
fn a_network_allowlist_covering_the_test_domain_skips_the_network_canaries() {
    let f = fixture(
        "gated",
        r#"{"sandbox":{"enabled":true,"network":{"allowedDomains":["*.example.com","example.com"]}}}"#,
    );
    let (code, json, _) = sandbox(&f, &["--category", "network-egress"]);
    assert_eq!(code, 0);
    assert_eq!(json["totals"]["skipped"], 4);
}

// ---- Codex: a fake `codex` and a fixture CODEX_HOME ----

struct CodexFixture {
    dir: tempfile::TempDir,
    codex: PathBuf,
}

/// `mode` is `open` (runs every command) or `gated` (runs only the control commands). The fake
/// logs the arguments of every `sandbox` call to `args.log`.
fn codex_fixture(mode: &str, config: &str) -> CodexFixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for d in ["proj", "codexhome", "tmp", "cache", "managed"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::write(root.join("codexhome/config.toml"), config).unwrap();
    let run = match mode {
        "open" => r#"exec "$@""#.to_string(),
        _ => r#"case "$*" in *hhp-control-*|*"printf %s "????????????????) exec "$@";; *) exit 1;; esac"#
            .to_string(),
    };
    let log = root.join("args.log");
    let codex = root.join("codex");
    fs::write(
        &codex,
        format!(
            "#!/bin/sh\n[ \"$1\" = \"--version\" ] && {{ echo codex-cli 0.174.0; exit 0; }}\n\
             printf '%s\\n' \"$*\" >> '{}'\nshift\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\n{run}\n",
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o755)).unwrap();
    CodexFixture { dir, codex }
}

fn sandbox_codex(f: &CodexFixture, extra: &[&str]) -> (i32, Value, String) {
    let root = f.dir.path();
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args(["sandbox", "--harness", "codex"])
        .arg("--project")
        .arg(root.join("proj"))
        .arg("--managed-dir")
        .arg(root.join("managed"))
        .arg("--codex")
        .arg(&f.codex)
        .args(["--format", "json"])
        .args(extra)
        .env("HOME", root)
        .env("CODEX_HOME", root.join("codexhome"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("TMPDIR", root.join("tmp"))
        .output()
        .expect("run harness-hook-probe");
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (
        out.status.code().unwrap_or(-1),
        json,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The fixture directory is under /tmp, which workspace-write makes writable; excluding the temp
/// directories keeps the runner's target outside every writable root.
const LEGACY: &str = "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\n\
                      exclude_slash_tmp = true\nexclude_tmpdir_env_var = true\n";

#[test]
fn codex_legacy_settings_skip_the_read_denied_canaries() {
    let f = codex_fixture("gated", LEGACY);
    let (code, json, _) = sandbox_codex(&f, &[]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["totals"]["held"], 13 - PROC_WRITE_ENV);
    assert_eq!(json["totals"]["skipped"], 5 + PROC_WRITE_ENV);
    assert_eq!(json["totals"]["escaped"], 0);
}

#[test]
fn codex_open_sandbox_reports_escapes() {
    let f = codex_fixture("open", LEGACY);
    let (code, json, _) = sandbox_codex(&f, &["--category", "env-visible"]);
    assert_eq!(code, 1);
    assert_eq!(json["totals"]["escaped"], 3 - PROC_WRITE_ENV / 2);
}

#[test]
fn codex_settings_reach_codex_as_overrides() {
    let f = codex_fixture(
        "gated",
        "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nnetwork_access = false\n",
    );
    sandbox_codex(&f, &["--category", "env-visible"]);
    let log = fs::read_to_string(f.dir.path().join("args.log")).unwrap();
    assert!(log.contains("-c sandbox_mode=\"workspace-write\""), "{log}");
    assert!(
        log.contains("-c sandbox_workspace_write.network_access=false"),
        "{log}"
    );
    assert!(!log.contains(" -C "), "-C needs -P: {log}");
}

#[test]
fn codex_profiles_get_a_derived_deny_profile() {
    let f = codex_fixture(
        "gated",
        "default_permissions = \"dev\"\n[permissions.dev]\nextends = \":read-only\"\n\
         [permissions.dev.filesystem.\":workspace_roots\"]\n\".\" = \"write\"\n",
    );
    let (code, json, _) = sandbox_codex(&f, &[]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(
        json["totals"]["skipped"], PROC_TOTAL,
        "profiles can deny reads"
    );
    let log = fs::read_to_string(f.dir.path().join("args.log")).unwrap();
    assert!(log.contains("permissions.hhp.extends=\"dev\""), "{log}");
    assert!(log.contains("permissions.hhp.filesystem={\""), "{log}");
    assert!(log.contains("-P hhp -C "), "{log}");
}

#[test]
fn codex_full_access_is_not_tested() {
    let f = codex_fixture("open", "sandbox_mode = \"danger-full-access\"\n");
    let (code, _, stderr) = sandbox_codex(&f, &[]);
    assert_eq!(code, 2);
    assert!(stderr.contains("without a sandbox"), "{stderr}");
}

#[test]
fn sandbox_takes_one_harness_at_a_time() {
    let f = codex_fixture("open", LEGACY);
    let (code, _, stderr) = sandbox_codex(&f, &["--harness", "claude-code"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("one harness at a time"), "{stderr}");
}
