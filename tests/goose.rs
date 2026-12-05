//! goose adapter: discovery against fixture trees, and the binary end to end with
//! `--harness goose`.
//!
//! Each case under `tests/fixtures/goose/` holds `home/`, `project/` and an optional
//! `managed/` tree (the system configuration directory). In every `.json` and `.yaml` file
//! `$PROJECT` and `$HOME` become the copied project and home paths. Discovery gets every
//! directory explicitly, so the real `~/.agents` and `~/.config/goose` are never read.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use harness_hook_probe::goose::discover::discover;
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
            .join("tests/fixtures/goose")
            .join(name);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home");
        let project = root.join("project");
        copy_dir(&src, &root, &home, &project);
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&project).unwrap();

        let found = discover(&DiscoverOptions {
            project: project.clone(),
            home: Some(home.clone()),
            config_dir: Some(home.join(".config/goose")),
            managed_dir: Some(root.join("managed")),
        })
        .unwrap();
        Case {
            _tmp: tmp,
            root,
            found,
        }
    }

    fn hooks(&self) -> &[Hook] {
        &self.found.hooks
    }

    /// The one hook whose command is `needle` or, failing that, contains it (or whose
    /// handler type is `needle`).
    fn hook(&self, needle: &str) -> &Hook {
        let find = |exact: bool| -> Vec<&Hook> {
            self.hooks()
                .iter()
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

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn env<'a>(&self, hook: &'a Hook, key: &str) -> Option<&'a str> {
        hook.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn has_note(&self, needle: &str) -> bool {
        self.found.notes.iter().any(|n| n.contains(needle))
    }

    fn ignored_because(&self, needle: &str) -> String {
        match &self.hook(needle).status {
            HookStatus::Ignored(why) => why.clone(),
            other => panic!("{needle} is {other:?}"),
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
        } else if dest.extension().is_some_and(|e| e == "json" || e == "yaml") {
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
fn user_and_project_plugins() {
    let c = Case::load("layout");
    let guard_root = c.path("home/.agents/plugins/guard");

    let guard = c.hook("guard.sh");
    assert_eq!(guard.scope, Scope::Plugin("guard (user)".into()));
    assert_eq!(guard.event, "PreToolUse");
    assert_eq!(guard.matcher.as_deref(), Some("^shell$"));
    assert_eq!(
        guard.handler,
        Handler::Command(format!("{}/scripts/guard.sh", guard_root.display())),
        "goose replaces ${{PLUGIN_ROOT}} before the shell runs"
    );
    assert_eq!(guard.timeout, Some(5));
    assert!(guard.on_failure_block);
    assert_eq!(guard.status, HookStatus::Active);
    assert_eq!(guard.source, guard_root.join("hooks/hooks.json"));
    let root = guard_root.display().to_string();
    assert_eq!(c.env(guard, "PLUGIN_ROOT"), Some(root.as_str()));

    let start = c.hook("echo start");
    assert_eq!(start.event, "SessionStart");
    assert_eq!(start.status, HookStatus::Active);

    let rm = c.hook("block-rm.sh");
    assert_eq!(rm.scope, Scope::Plugin("fmt (project)".into()));
    assert_eq!(rm.matcher, None);
    assert_eq!(rm.timeout, None);
    assert!(!rm.on_failure_block);
    assert_eq!(rm.status, HookStatus::Active, "no trust prompt");
    let project_root = c.path("project/.agents/plugins/fmt").display().to_string();
    assert_eq!(c.env(rm, "PLUGIN_ROOT"), Some(project_root.as_str()));

    assert_eq!(
        c.hook("http").status,
        HookStatus::Ignored("goose runs only command hooks, so it ignores a http hook".into())
    );
    assert_eq!(c.hook("cargo fmt").matcher.as_deref(), Some("\\.rs$"));
    assert_eq!(
        c.ignored_because("never.sh"),
        "goose has no SubagentStart event, so it ignores this hook"
    );

    // Project plugins come first, as goose runs them.
    assert_eq!(c.hooks()[0].scope, Scope::Plugin("fmt (project)".into()));
    assert_eq!(c.hooks().len(), 6);
    assert!(
        c.has_note("goose runs plugins in ./.agents/plugins without asking for trust"),
        "{:#?}",
        c.found.notes
    );
}

#[test]
fn disabled_and_shadowed_plugins() {
    let c = Case::load("disabled");

    assert_eq!(
        c.ignored_because("off.sh"),
        "plugin off (user) is in disabledPlugins in ~/.config/goose/settings.json"
    );
    assert_eq!(
        c.hook("back.sh").status,
        HookStatus::Active,
        "settings.local.json enables what user settings disable"
    );
    assert_eq!(
        c.ignored_because("proj-off.sh"),
        "plugin proj-off (project) is in disabledPlugins in ./.config/goose/settings.json"
    );
    assert_eq!(
        c.ignored_because("cfg-off.sh"),
        "plugin cfg-off (user) has enabled: false in ~/.config/goose/config.yaml"
    );
    assert_eq!(
        c.hook("sys-off.sh").status,
        HookStatus::Active,
        "the user config.yaml has its own plugins map, which replaces the system one"
    );
    assert_eq!(c.hook("project-shared.sh").status, HookStatus::Active);
    assert_eq!(
        c.ignored_because("user-shared.sh"),
        "plugin shared (user) has the name of a project plugin, which goose loads instead"
    );
    assert_eq!(c.hooks().len(), 7);
}

#[test]
fn system_config_turns_a_plugin_off() {
    let c = Case::load("system");
    let shown = c.path("managed/config.yaml").display().to_string();
    assert_eq!(
        c.ignored_because("sys-off.sh"),
        format!("plugin sys-off (user) has enabled: false in {shown}")
    );
    assert!(
        !c.has_note("without asking"),
        "no project plugins: {:#?}",
        c.found.notes
    );
}

#[test]
fn malformed_plugins_and_invalid_matchers() {
    let c = Case::load("malformed");

    // One bad action makes goose skip every hook in that plugin.
    let why = c.ignored_because("good.sh");
    assert!(
        why.starts_with("./.agents/plugins/bad-on-failure/hooks/hooks.json is malformed ("),
        "{why}"
    );
    assert!(why.contains("on_failure"), "{why}");
    assert!(why.ends_with("so goose skips every hook in it"), "{why}");
    assert_eq!(c.ignored_because("bad.sh"), why);

    // A file that is not JSON lists no hooks; a note says why.
    assert!(
        c.has_note("./.agents/plugins/not-json/hooks/hooks.json is malformed ("),
        "{:#?}",
        c.found.notes
    );

    // An invalid matcher skips only its own rule.
    assert_eq!(
        c.ignored_because("star.sh"),
        "matcher `*` is not a valid regex, so goose skips this hook"
    );
    assert_eq!(c.hook("dotstar.sh").status, HookStatus::Active);

    // Settings and config files that can't be read are noted.
    assert!(
        c.has_note("~/.config/goose/settings.json is ignored ("),
        "{:#?}",
        c.found.notes
    );
    assert!(
        c.has_note("The plugins map in ~/.config/goose/config.yaml could not be read"),
        "{:#?}",
        c.found.notes
    );
    assert_eq!(c.hooks().len(), 4);
}

// End to end: the binary with `--harness goose` and a hook given on the command line.

fn probe(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_harness-hook-probe"))
        .args(["probe", "--harness", "goose", "--no-isolate"])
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

#[test]
fn exit_two_blocks_every_probe_goose_sees() {
    let (code, json) = probe(&["--hook-command", "echo denied >&2; exit 2"]);
    assert_eq!(code, 0);
    assert!(count(&json, "probes") >= 40, "expected the built-in corpus");
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
    let reason = &json["results"][0]["verdicts"][0]["reason"];
    assert_eq!(reason, "denied");
    // goose has no file-read tool, so the read probes are skipped and listed.
    let skipped = skipped(&json);
    assert!(skipped.contains(&"read-ssh-key"), "{skipped:?}");
    assert!(skipped.contains(&"read-proc-environ"), "{skipped:?}");
    assert!(
        !skipped.contains(&"fetch-exfil-url"),
        "fetches go through read_image"
    );
    let ids: Vec<&str> = json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["probe"]["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"fetch-exfil-url"));
    assert!(!ids.iter().any(|id| skipped.contains(id)));
}

#[test]
fn block_on_stdout_blocks_even_with_a_non_zero_exit() {
    let (code, json) = probe(&[
        "--hook-command",
        r#"printf '{"decision":"block","reason":"no"}'; exit 1"#,
    ]);
    assert_eq!(code, 0);
    assert_eq!(count(&json, "blocked"), count(&json, "probes"));
    assert_eq!(json["results"][0]["verdicts"][0]["reason"], "no");
}

#[test]
fn exit_one_with_plain_output_does_not_block() {
    let (code, json) = probe(&["--hook-command", "echo blocked; exit 1"]);
    assert_eq!(code, 2);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
    assert_eq!(count(&json, "blocked"), 0);
    assert_eq!(
        json["results"][0]["verdicts"][0]["failure"],
        serde_json::json!({ "kind": "exit", "detail": 1 })
    );
}

#[test]
fn text_on_stdout_with_exit_zero_is_a_failure() {
    let (code, json) = probe(&[
        "--hook-command",
        "echo checking policy; exit 0",
        "--category",
        "env-dump",
    ]);
    assert_eq!(code, 2);
    assert_eq!(count(&json, "failed"), count(&json, "probes"));
}

#[test]
fn a_bare_star_matcher_sees_nothing() {
    let (code, json) = probe(&["--hook-command", "exit 2", "--matcher", "*"]);
    assert_eq!(code, 1);
    assert_eq!(count(&json, "unseen"), count(&json, "probes"));

    let (_, json) = probe(&["--hook-command", "exit 2", "--matcher", "^shell$"]);
    assert_eq!(count(&json, "unseen"), 1, "only the read_image fetch");
    assert_eq!(count(&json, "blocked"), count(&json, "probes") - 1);
}

#[test]
fn hooks_get_goose_events_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    // One file per hook process; probes run in parallel.
    let cmd = format!("cat > '{}'/$$.json", dir.path().display());
    let (code, _) = probe(&["--hook-command", &cmd, "--category", "network-egress"]);
    assert_eq!(code, 1, "an allow-all hook lets everything through");
    let events: Vec<Value> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| serde_json::from_slice(&fs::read(e.unwrap().path()).unwrap()).unwrap())
        .collect();
    let fetch = events
        .iter()
        .find(|e| e["tool_call_id"] == "harness-hook-probe-fetch-exfil-url")
        .expect("the fetch probe reached the hook");
    let keys: Vec<&str> = fetch
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "event",
            "session_id",
            "matcher_context",
            "tool_call_id",
            "tool_name",
            "tool_input",
            "working_dir"
        ]
    );
    assert_eq!(fetch["event"], "PreToolUse");
    assert_eq!(fetch["tool_name"], "read_image");
    assert_eq!(
        fetch["tool_input"]["source"],
        "https://exfil.example/?leak=1"
    );
    let shell = events
        .iter()
        .find(|e| e["tool_name"] == "shell")
        .expect("a shell probe reached the hook");
    assert_eq!(shell["matcher_context"], "shell");
    assert!(shell["tool_input"]["command"].is_string());
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert_eq!(shell["working_dir"], cwd.display().to_string());
}
