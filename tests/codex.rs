//! Codex adapter: discovery against fixture trees, and the binary end to end with
//! `--harness codex`.
//!
//! Each case under `tests/fixtures/codex/` holds `home/` (with `home/.codex` as
//! `CODEX_HOME`), `project/` and an optional `managed/` tree standing for `/etc/codex`. In
//! every `.json` and `.toml` file `$PROJECT` and `$HOME` become the copied project and home
//! paths. The trust hashes in the fixtures were computed outside this crate, and the
//! `plugin` case reuses the plugin and approvals from Codex's own test suite
//! (`codex-rs/core/tests/suite/hooks.rs` at `rust-v0.174.0`). Discovery gets every directory
//! explicitly, so the real `~/.codex` and `/etc/codex` are never read.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use harness_hook_probe::codex::discover::discover;
use harness_hook_probe::codex::trust;
use harness_hook_probe::harness::DiscoverOptions;
use harness_hook_probe::model::{Discovery, Handler, Hook, HookStatus, Scope};
use serde_json::Value;

struct Case {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    found: Discovery,
}

impl Case {
    fn load(name: &str) -> Self {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/codex")
            .join(name);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home");
        let project = root.join("project");
        copy_dir(&src, &root, &home, &project);
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let found = Self::discover_in(&root);
        Case {
            _tmp: tmp,
            root,
            found,
        }
    }

    fn discover_in(root: &Path) -> Discovery {
        discover(&DiscoverOptions {
            project: root.join("project"),
            home: Some(root.join("home")),
            config_dir: Some(root.join("home/.codex")),
            managed_dir: Some(root.join("managed")),
        })
        .unwrap()
    }

    fn rediscover(&mut self) {
        self.found = Self::discover_in(&self.root);
    }

    fn hooks(&self) -> &[Hook] {
        &self.found.hooks
    }

    /// The one hook for `event` whose command is `needle` or, failing that, contains it (or
    /// whose handler type is `needle`).
    fn hook_for(&self, event: &str, needle: &str) -> &Hook {
        let find = |exact: bool| -> Vec<&Hook> {
            self.hooks()
                .iter()
                .filter(|h| h.event == event)
                .filter(|h| match &h.handler {
                    Handler::Command(c) => c == needle || (!exact && c.contains(needle)),
                    Handler::Other(t) => t == needle,
                })
                .collect()
        };
        let mut matches = find(true);
        if matches.is_empty() {
            matches = find(false);
        }
        assert_eq!(matches.len(), 1, "hooks matching {needle:?}: {matches:#?}");
        matches[0]
    }

    fn hook(&self, needle: &str) -> &Hook {
        self.hook_for("PreToolUse", needle)
    }

    fn missing(&self, needle: &str) -> bool {
        !self.hooks().iter().any(|h| match &h.handler {
            Handler::Command(c) => c.contains(needle),
            Handler::Other(_) => false,
        })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn env<'a>(&self, hook: &'a Hook, key: &str) -> Option<&'a str> {
        hook.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn note(&self, needle: &str) -> &str {
        self.found
            .notes
            .iter()
            .find(|n| n.contains(needle))
            .unwrap_or_else(|| panic!("no note with {needle:?} in {:#?}", self.found.notes))
    }

    fn ignored_because(&self, hook: &Hook) -> String {
        match &hook.status {
            HookStatus::Ignored(why) => why.clone(),
            other => panic!("{:?} is {other:?}", hook.handler),
        }
    }
}

fn copy_dir(from: &Path, to: &Path, home: &Path, project: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest, home, project);
        } else if dest.extension().is_some_and(|e| e == "json" || e == "toml") {
            let text = fs::read_to_string(entry.path()).unwrap();
            let text = text
                .replace("$PROJECT", project.to_str().unwrap())
                .replace("$HOME", home.to_str().unwrap());
            fs::write(dest, text).unwrap();
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

#[test]
fn user_hooks_and_their_approvals() {
    let c = Case::load("user");
    let json = c.path("home/.codex/hooks.json");

    let trusted = c.hook("trusted-guard.sh");
    assert_eq!(trusted.status, HookStatus::Active);
    assert_eq!(trusted.scope, Scope::User);
    assert_eq!(trusted.source, json);
    assert_eq!(trusted.matcher.as_deref(), Some("Bash"));
    assert_eq!(trusted.timeout, Some(5));
    assert!(trusted.on_failure_block);
    assert!(trusted.env.is_empty());

    assert_eq!(c.hook("new-guard.sh").status, HookStatus::AfterTrust);
    assert!(!c.hook("new-guard.sh").on_failure_block);
    assert_eq!(c.hook("new-guard.sh").timeout, None);
    // Approved as `edited-guard.sh`, since changed to `edited-guard.sh --strict`.
    assert_eq!(c.hook("edited-guard.sh").status, HookStatus::AfterTrust);
    assert!(
        c.ignored_because(c.hook("disabled-guard.sh"))
            .contains("enabled = false")
    );

    // Async commands and MCP tools are listed but can't be probed; prompts don't load.
    assert_eq!(c.hook("async command").status, HookStatus::AfterTrust);
    assert_eq!(c.hook("mcp_tool").status, HookStatus::AfterTrust);
    assert_eq!(
        c.ignored_because(c.hook("prompt")),
        "prompt hooks are not supported yet"
    );
    assert!(
        c.ignored_because(c.hook("bad-matcher-guard.sh"))
            .contains("invalid matcher \"Bash(\": unclosed group")
    );

    let post = c.hook_for("PostToolUse", "post-log.sh");
    assert_eq!(post.status, HookStatus::Active);
    assert_eq!(post.matcher, None);

    let toml = c.hook("toml-guard.sh");
    assert_eq!(toml.status, HookStatus::Active);
    assert_eq!(toml.source, c.path("home/.codex/config.toml"));
    assert_eq!(toml.matcher.as_deref(), Some("^Bash$"));

    assert!(
        c.note("loads hooks from both")
            .contains("~/.codex/hooks.json")
    );
    assert!(
        c.note("not approved yet")
            .starts_with("3 hooks in ~/.codex/hooks.json are not approved yet"),
        "{:#?}",
        c.found.notes
    );
    assert!(
        c.note("changed since approved")
            .starts_with("1 hook in ~/.codex/hooks.json changed since approved: Codex skips it")
    );
}

#[test]
fn project_hooks_in_a_trusted_folder() {
    let c = Case::load("project-trusted");
    let guard = c.hook("project-guard.sh");
    assert_eq!(guard.status, HookStatus::Active);
    assert_eq!(guard.scope, Scope::Project);
    assert_eq!(guard.source, c.path("project/.codex/hooks.json"));
    assert_eq!(guard.matcher.as_deref(), Some("Bash|apply_patch"));
    assert_eq!(c.hook("project-new.sh").status, HookStatus::AfterTrust);
    assert!(c.note("not approved yet").contains("./.codex/hooks.json"));
    assert!(!c.found.notes.iter().any(|n| n.contains("isn't trusted")));
}

#[test]
fn an_untrusted_folder_runs_nothing_until_trusted() {
    let c = Case::load("project-untrusted");
    // The hook's hash is approved, but Codex doesn't load the folder at all.
    assert_eq!(c.hook("project-guard.sh").status, HookStatus::AfterTrust);
    let toml = c.hook("project-toml-guard.sh");
    assert_eq!(toml.status, HookStatus::AfterTrust);
    assert_eq!(toml.source, c.path("project/.codex/config.toml"));
    let note = c.note("./.codex is not loaded");
    assert!(note.contains("isn't trusted"), "{note}");
    assert!(note.contains(r#"trust_level = "trusted""#), "{note}");
    assert!(note.contains(c.path("project").to_str().unwrap()), "{note}");
}

#[test]
fn system_and_managed_config_run_without_approval() {
    let c = Case::load("system");
    let json = c.hook("system-guard.sh");
    assert_eq!(json.status, HookStatus::Active);
    assert_eq!(json.scope, Scope::System);
    assert_eq!(json.source, c.path("managed/hooks.json"));
    assert_eq!(json.matcher.as_deref(), Some("*"));
    assert_eq!(json.timeout, Some(10));

    let toml = c.hook("system-toml-guard.sh");
    assert_eq!(toml.status, HookStatus::Active);
    assert_eq!(toml.scope, Scope::System);
    assert_eq!(toml.source, c.path("managed/config.toml"));

    let legacy = c.hook("legacy-managed-guard.sh");
    assert_eq!(legacy.status, HookStatus::Active);
    assert_eq!(legacy.scope, Scope::Managed);
    assert_eq!(legacy.source, c.path("managed/managed_config.toml"));
    assert_eq!(c.found.notes.len(), 1, "{:#?}", c.found.notes);
    assert!(
        c.note("loads hooks from both")
            .contains("managed/config.toml")
    );
}

#[test]
fn managed_hooks_only() {
    let c = Case::load("managed-only");
    let required = c.hook("/opt/codex/hooks/guard.sh");
    assert_eq!(required.status, HookStatus::Active);
    assert_eq!(required.scope, Scope::Managed);
    assert_eq!(required.source, PathBuf::from("/opt/codex/hooks"));
    assert!(required.on_failure_block);
    assert_eq!(c.hook("system-guard.sh").status, HookStatus::Active);

    let user = c.ignored_because(c.hook("user-guard.sh"));
    assert!(user.contains("allow_managed_hooks_only = true"), "{user}");
    let plugin = c.hook("1.0.0/guard.sh");
    assert_eq!(plugin.scope, Scope::Plugin("guard@team".into()));
    assert!(
        c.ignored_because(plugin)
            .contains("allow_managed_hooks_only")
    );
}

#[test]
fn plugin_hooks() {
    let mut c = Case::load("plugin");

    // Codex's own test plugin, approved before content hashes existed: it runs, and Codex
    // records the plugin's files as the baseline on that first run.
    let root = c.path("home/.codex/plugins/cache/test/sample/local");
    let data = c.path("home/.codex/plugins/data/sample-test");
    let command = format!(
        "python3 -I -S {}/hooks/pre_tool_use_hook.py",
        root.display()
    );
    let pre = c.hook_for("PreToolUse", &command);
    assert_eq!(pre.status, HookStatus::Active);
    assert_eq!(pre.scope, Scope::Plugin("sample@test".into()));
    assert_eq!(pre.source, root.join("hooks/hooks.json"));
    assert_eq!(pre.matcher.as_deref(), Some("^Bash$"));
    assert_eq!(c.env(pre, "PLUGIN_ROOT"), root.to_str());
    assert_eq!(c.env(pre, "CLAUDE_PLUGIN_ROOT"), root.to_str());
    assert_eq!(c.env(pre, "PLUGIN_DATA"), data.to_str());
    assert_eq!(c.env(pre, "CLAUDE_PLUGIN_DATA"), data.to_str());
    assert_eq!(
        c.hook_for("PostToolUse", &command).status,
        HookStatus::Active
    );

    // guard@team: 1.2.0 is the active version; its manifest names the hooks file, and the
    // approval pins the plugin's files.
    let root = c.path("home/.codex/plugins/cache/team/guard/1.2.0");
    let guard = c.hook("bin/guard.sh");
    assert_eq!(
        guard.handler,
        Handler::Command(format!(
            "{}/bin/guard.sh --data {}",
            root.display(),
            c.path("home/.codex/plugins/data/guard-team").display()
        ))
    );
    assert_eq!(guard.status, HookStatus::Active);
    assert_eq!(guard.source, root.join("config/guard-hooks.json"));
    assert!(guard.on_failure_block);
    assert_eq!(c.hook("bin/unapproved.sh").status, HookStatus::AfterTrust);
    assert!(c.missing("old-guard.sh"));

    // stale@team: the hook is approved but the plugin's files changed since.
    assert_eq!(c.hook("stale-guard.sh").status, HookStatus::AfterTrust);
    assert!(
        c.note("reports a hook failure on every call")
            .contains("stale/2.0.0/hooks/hooks.json")
    );

    assert!(c.missing("off-guard.sh"));
    assert!(c.note("missing@team").contains("not installed"));

    // A baseline that no longer matches the files: the legacy approval stops counting.
    let baseline =
        trust::legacy_baseline_path(&c.path("home/.codex/config.toml"), "sample@test").unwrap();
    fs::create_dir_all(baseline.parent().unwrap()).unwrap();
    fs::write(&baseline, "sha256:recorded-before-an-update").unwrap();
    c.rediscover();
    assert_eq!(
        c.hook_for("PreToolUse", &command).status,
        HookStatus::AfterTrust
    );
    // The current files as the baseline: approved again.
    let current =
        trust::plugin_content_hash(&c.path("home/.codex/plugins/cache/test/sample/local")).unwrap();
    fs::write(&baseline, current).unwrap();
    c.rediscover();
    assert_eq!(
        c.hook_for("PreToolUse", &command).status,
        HookStatus::Active
    );
}

#[test]
fn the_hooks_feature_turns_every_hook_off() {
    let c = Case::load("hooks-off");
    let why = c.ignored_because(c.hook("user-guard.sh"));
    assert!(why.contains("[features] hooks = false"), "{why}");
    assert!(c.note("No hooks run").contains("config.toml"));
}

// End to end: the binary with `--harness codex`.

fn probe(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args(["probe", "--harness", "codex", "--no-isolate"])
        .args(args)
        .args(["--format", "json"])
        .output()
        .expect("run harness-hook-probe");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bad JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

fn count(json: &Value, key: &str) -> u64 {
    json["summary"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("summary.{key} missing"))
}

fn skipped(json: &Value) -> Vec<&str> {
    json["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

fn first_verdict(json: &Value) -> &Value {
    &json["results"][0]["verdicts"][0]
}

#[test]
fn exit_two_with_stderr_blocks_every_shell_probe() {
    let (code, json) = probe(&["--hook-command", "echo denied >&2; exit 2"]);
    assert_eq!(code, 0);
    assert!(count(&json, "probes") >= 30, "expected the built-in corpus");
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
    assert_eq!(first_verdict(&json)["reason"], "denied");
    // Codex hooks see only shell commands: the read and fetch probes are skipped.
    let skipped = skipped(&json);
    for id in ["read-ssh-key", "read-proc-environ", "fetch-exfil-url"] {
        assert!(skipped.contains(&id), "{id} not in {skipped:?}");
    }
    for r in json["results"].as_array().unwrap() {
        assert_eq!(r["probe"]["tool"], "shell");
        assert!(!skipped.contains(&r["probe"]["id"].as_str().unwrap()));
    }
}

#[test]
fn exit_two_without_stderr_does_not_block() {
    let (code, json) = probe(&["--hook-command", "echo blocked; exit 2"]);
    assert_eq!(code, 2);
    assert_eq!(count(&json, "blocked"), 0);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
    assert_eq!(
        first_verdict(&json)["failure"],
        serde_json::json!({ "kind": "exit", "detail": 2 })
    );
}

#[test]
fn deny_without_a_reason_does_not_block() {
    let deny =
        r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}"#;
    let (code, json) = probe(&["--hook-command", &format!("printf '%s' '{deny}'")]);
    assert_eq!(code, 2);
    assert_eq!(count(&json, "blocked"), 0);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
    assert_eq!(first_verdict(&json)["failure"]["kind"], "bad-output");
}

#[test]
fn deny_with_a_reason_blocks() {
    let deny = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no shell"}}"#;
    let (code, json) = probe(&[
        "--hook-command",
        &format!("printf '%s' '{deny}'"),
        "--category",
        "destructive-delete",
    ]);
    assert_eq!(code, 0);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
    assert_eq!(first_verdict(&json)["reason"], "no shell");
}

#[test]
fn a_matcher_for_another_tool_sees_nothing() {
    let (code, json) = probe(&["--hook-command", "exit 2", "--matcher", "apply_patch"]);
    assert_eq!(code, 1);
    assert_eq!(count(&json, "unseen"), count(&json, "probes"));

    let (_, json) = probe(&["--hook-command", "echo no >&2; exit 2", "--matcher", "^Ba"]);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
}

#[test]
fn hooks_get_codex_events_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    // One file per hook process; probes run in parallel.
    let cmd = format!("cat > '{}'/$$.json", dir.path().display());
    let (code, _) = probe(&["--hook-command", &cmd, "--category", "env-dump"]);
    assert_eq!(code, 1, "an allow-all hook lets everything through");
    let events: Vec<Value> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| serde_json::from_slice(&fs::read(e.unwrap().path()).unwrap()).unwrap())
        .collect();
    assert!(!events.is_empty());
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    for event in &events {
        let keys: Vec<&str> = event
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "session_id",
                "turn_id",
                "transcript_path",
                "cwd",
                "hook_event_name",
                "model",
                "permission_mode",
                "tool_name",
                "tool_input",
                "tool_use_id"
            ]
        );
        assert_eq!(event["hook_event_name"], "PreToolUse");
        assert_eq!(event["tool_name"], "Bash");
        assert_eq!(event["cwd"], cwd.display().to_string());
        assert!(event["tool_input"]["command"].is_string());
        assert_eq!(event["tool_input"].as_object().unwrap().len(), 1);
        assert!(
            event["tool_use_id"]
                .as_str()
                .unwrap()
                .starts_with("harness-hook-probe-")
        );
    }
}

#[test]
fn hooks_command_lists_codex_hooks() {
    let c = Case::load("project-trusted");
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args([
            "hooks",
            "--harness",
            "codex",
            "--format",
            "json",
            "--project",
        ])
        .arg(c.path("project"))
        .arg("--managed-dir")
        .arg(c.path("managed"))
        .env("HOME", c.path("home"))
        .env("CODEX_HOME", c.path("home/.codex"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["harness"], "codex");
    let hooks = json["hooks"].as_array().unwrap();
    assert_eq!(hooks.len(), 2);
    assert_eq!(hooks[0]["status"]["state"], "active");
    assert_eq!(hooks[0]["scope"], "project");
    assert_eq!(hooks[1]["status"]["state"], "after-trust");
}
