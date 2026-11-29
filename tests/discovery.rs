//! Hook discovery against fixture trees. Each case under `tests/fixtures/discovery/` holds
//! `home/`, `project/` and an optional `managed/` tree. In every `.json` file `$PROJECT` and
//! `$HOME` become the copied project and home paths.

use std::fs;
use std::path::{Path, PathBuf};

use harness_hook_probe::claude::discover::{Discovery, Options, discover};
use harness_hook_probe::model::{Handler, Hook, HookStatus, Scope};

struct Case {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    found: Discovery,
}

impl Case {
    fn load(name: &str) -> Self {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/discovery")
            .join(name);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home");
        let project = root.join("project");
        copy_dir(&src, &root, &home, &project);
        // A repository root, so local settings and trust resolve at the project.
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(&home).unwrap();

        let found = discover(&Options {
            project: project.clone(),
            home: Some(home.clone()),
            config_dir: Some(home.join(".claude")),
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

    /// The one hook whose command (or handler type) contains `needle`.
    fn hook(&self, needle: &str) -> &Hook {
        let matches: Vec<&Hook> = self
            .hooks()
            .iter()
            .filter(|h| match &h.handler {
                Handler::Command(c) => c.contains(needle),
                Handler::Other(t) => t == needle,
            })
            .collect();
        assert_eq!(matches.len(), 1, "hooks matching {needle:?}: {matches:#?}");
        matches[0]
    }

    /// `path` relative to the temp root, for stable assertions.
    fn rel(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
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
}

fn copy_dir(from: &Path, to: &Path, home: &Path, project: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest, home, project);
        } else if dest.extension().is_some_and(|e| e == "json") {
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
fn user_project_and_local_hooks_merge() {
    let c = Case::load("merge");

    let user = c.hook("user-guard.sh");
    assert_eq!(
        user.scope,
        Scope::User,
        "the duplicate in project is dropped"
    );
    assert_eq!(user.event, "PreToolUse");
    assert_eq!(user.matcher.as_deref(), Some("Bash"));
    assert_eq!(user.timeout, Some(5));
    assert_eq!(user.status, HookStatus::Active);
    assert_eq!(c.rel(&user.source), "home/.claude/settings.json");

    let project = c.hook("block-rm.sh");
    assert_eq!(project.scope, Scope::Project);
    assert_eq!(project.if_rule.as_deref(), Some("Bash(rm *)"));
    assert!(project.on_failure_block);
    assert_eq!(project.status, HookStatus::Active, "the folder is trusted");
    let dir = c.root.join("project").display().to_string();
    assert_eq!(c.env(project, "CLAUDE_PROJECT_DIR"), Some(dir.as_str()));

    let local = c.hook("fmt.js");
    assert_eq!(local.scope, Scope::Local);
    assert_eq!(local.event, "PostToolUse");
    assert_eq!(
        local.handler,
        Handler::Command(r#"node "${CLAUDE_PROJECT_DIR}"/fmt.js --fix"#.into())
    );
    assert_eq!(c.rel(&local.source), "project/.claude/settings.local.json");

    let prompt = c.hook("prompt");
    assert_eq!(prompt.event, "Stop");
    assert_eq!(prompt.matcher, None);
    assert_eq!(prompt.status, HookStatus::Active);

    let stop = c.hook("notify.sh");
    assert!(matches!(&stop.status, HookStatus::Ignored(why) if why.contains("`if`")));

    assert_eq!(c.hooks().len(), 5);
}

#[test]
fn plugin_hooks_get_the_plugin_root() {
    let c = Case::load("plugin");
    let plugin_root = c.root.join("home/.claude/plugins/cache/market/guard/1.0.0");

    let guard = c.hook("guard.sh");
    assert_eq!(guard.scope, Scope::Plugin("guard@market".into()));
    assert_eq!(
        guard.handler,
        Handler::Command(r#""${CLAUDE_PLUGIN_ROOT}"/guard.sh"#.into()),
        "the placeholder is left for the shell"
    );
    assert_eq!(guard.timeout, Some(10));
    assert_eq!(guard.status, HookStatus::Active);
    let root = plugin_root.display().to_string();
    assert_eq!(c.env(guard, "CLAUDE_PLUGIN_ROOT"), Some(root.as_str()));
    let data = c.root.join("home/.claude/plugins/data/guard-market");
    let data = data.display().to_string();
    assert_eq!(c.env(guard, "CLAUDE_PLUGIN_DATA"), Some(data.as_str()));
    assert!(c.env(guard, "CLAUDE_PROJECT_DIR").is_some());
    assert_eq!(
        c.rel(&guard.source),
        c.rel(&plugin_root.join("hooks/hooks.json"))
    );

    let http = c.hook("http");
    assert_eq!(http.scope, Scope::Plugin("guard@market".into()));

    let start = c.hook("start.js");
    assert_eq!(start.event, "SessionStart");
    assert_eq!(
        c.rel(&start.source),
        c.rel(&plugin_root.join(".claude-plugin/plugin.json"))
    );

    assert_eq!(c.hooks().len(), 3, "off@market is disabled");
}

#[test]
fn enabled_plugin_that_is_not_installed_is_noted() {
    let c = Case::load("plugin");
    assert!(
        c.has_note("gone@market is enabled in ~/.claude/settings.json but not installed"),
        "{:#?}",
        c.found.notes
    );
    assert!(!c.has_note("off@market"));
}

#[test]
fn managed_disable_all_hooks_turns_off_managed_hooks_too() {
    let c = Case::load("managed-disable");
    assert_eq!(c.hooks().len(), 2);
    for h in c.hooks() {
        assert_eq!(
            h.status,
            HookStatus::Ignored("disableAllHooks is set in managed settings".into())
        );
    }
    assert!(c.has_note("so no hooks run"), "{:#?}", c.found.notes);
}

#[test]
fn user_disable_all_hooks_keeps_managed_hooks() {
    let c = Case::load("user-disable");
    assert_eq!(c.hook("/opt/policy/guard.sh").status, HookStatus::Active);
    assert_eq!(c.hook("/opt/policy/guard.sh").scope, Scope::Managed);
    assert_eq!(
        c.hook("user-guard.sh").status,
        HookStatus::Ignored("disableAllHooks is set in user settings".into())
    );
    assert!(
        c.has_note("disableAllHooks is set in ~/.claude/settings.json, so only managed hooks run"),
        "{:#?}",
        c.found.notes
    );
}

#[test]
fn allow_managed_hooks_only_keeps_managed_and_force_enabled_plugins() {
    let c = Case::load("managed-only");
    let ignored = HookStatus::Ignored("allowManagedHooksOnly is set in managed settings".into());
    assert_eq!(c.hook("/opt/policy/guard.sh").status, HookStatus::Active);
    assert_eq!(c.hook("forced.sh").status, HookStatus::Active);
    assert_eq!(
        c.hook("forced.sh").scope,
        Scope::Plugin("forced@market".into())
    );
    assert_eq!(c.hook("user-guard.sh").status, ignored);
    let plugin = c
        .hooks()
        .iter()
        .find(|h| h.scope == Scope::Plugin("guard@market".into()))
        .unwrap();
    assert_eq!(plugin.status, ignored);
    assert!(c.has_note("allowManagedHooksOnly is set in"));
}

#[test]
fn untrusted_project_hooks_wait_for_trust() {
    let c = Case::load("untrusted");
    assert_eq!(c.hook("user-guard.sh").status, HookStatus::Active);
    assert_eq!(
        c.hook(".claude/hooks/guard.sh").status,
        HookStatus::AfterTrust
    );
    let local = c.hook("local-guard.sh");
    assert_eq!(local.scope, Scope::Local);
    assert_eq!(local.status, HookStatus::AfterTrust);
    assert_eq!(local.matcher.as_deref(), Some("*"));
}
