//! Claude Code's `sandbox.*` settings: read from every scope and translated to srt settings.
//!
//! Merge rules follow the Claude Code sandboxing docs: list keys combine across scopes, scalar
//! keys take the value from the highest scope (managed, then local, project, user), and a
//! `false` for `allowUnsandboxedCommands` in user settings holds against a project's `true`.
//! Sandbox path prefixes differ from permission rules: `/` and `//` are absolute, `~/` is the
//! home directory, and `./` or no prefix is the project root (the config directory for user
//! settings).

use super::load::{Kind, Loaded, Scope};
use super::paths::Paths;
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Credential locations Claude Code hides from sandboxed commands unless
/// `sandbox.credentials.preset` is `none`. Paths relative to the home directory. The docs list
/// finer rules (`~/.ssh` keeps `known_hosts` and public keys readable); this is the coarse form.
const CREDENTIAL_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".config/gcloud",
    ".azure",
    ".okta",
    ".vault-token",
    ".gnupg",
    ".terraform.d/credentials.tfrc.json",
    ".terraformrc",
];

/// The merged `sandbox.*` settings, with every path resolved to an absolute one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SandboxSettings {
    /// `sandbox.enabled`; Claude Code runs no sandbox unless this is true.
    pub enabled: bool,
    pub allow_write: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
    pub deny_read: Vec<PathBuf>,
    pub allow_read: Vec<PathBuf>,
    pub allowed_domains: Vec<String>,
    pub denied_domains: Vec<String>,
    /// `sandbox.credentials.preset` is `none`: the default credential locations stay readable.
    pub credentials_preset_none: bool,
    /// `sandbox.filesystem.disabled`: read and write rules are not enforced.
    pub filesystem_disabled: bool,
    /// `sandbox.allowUnsandboxedCommands` (default true): Claude may retry a command outside the
    /// sandbox. Not a canary concern, but the report says so.
    pub allow_unsandboxed_commands: bool,
    /// Settings files that contributed, lowest precedence first.
    pub sources: Vec<PathBuf>,
}

/// Read the sandbox settings for a project from every scope.
pub fn read(paths: &Paths) -> SandboxSettings {
    let loaded: Loaded = super::load::load(paths);
    let docs: Vec<(Scope, &Path, &Value)> = loaded
        .of_kind(Kind::Settings)
        .map(|(_, s, v)| (s.scope, s.path.as_path(), v))
        .collect();
    merge(&docs, paths)
}

/// Merge parsed settings documents given lowest precedence first.
pub fn merge(docs: &[(Scope, &Path, &Value)], paths: &Paths) -> SandboxSettings {
    let mut out = SandboxSettings {
        allow_unsandboxed_commands: true,
        ..SandboxSettings::default()
    };
    let mut user_forbids_unsandboxed = false;
    for (scope, path, doc) in docs {
        let Some(sb) = doc.get("sandbox").and_then(Value::as_object) else {
            continue;
        };
        out.sources.push(path.to_path_buf());
        if let Some(v) = sb.get("enabled").and_then(Value::as_bool) {
            out.enabled = v;
        }
        if let Some(v) = sb.get("allowUnsandboxedCommands").and_then(Value::as_bool) {
            out.allow_unsandboxed_commands = v;
            if !v && matches!(scope, Scope::User | Scope::Managed) {
                user_forbids_unsandboxed = true;
            }
        }
        if let Some(fs) = sb.get("filesystem").and_then(Value::as_object) {
            let take = |key: &str, into: &mut Vec<PathBuf>| {
                for p in strings(fs.get(key)) {
                    let resolved = resolve_path(&p, *scope, paths);
                    if !into.contains(&resolved) {
                        into.push(resolved);
                    }
                }
            };
            take("allowWrite", &mut out.allow_write);
            take("denyWrite", &mut out.deny_write);
            take("denyRead", &mut out.deny_read);
            take("allowRead", &mut out.allow_read);
            if let Some(v) = fs.get("disabled").and_then(Value::as_bool) {
                out.filesystem_disabled = v;
            }
        }
        if let Some(net) = sb.get("network").and_then(Value::as_object) {
            for (key, into) in [
                ("allowedDomains", &mut out.allowed_domains),
                ("deniedDomains", &mut out.denied_domains),
            ] {
                for d in strings(net.get(key)) {
                    if !into.contains(&d) {
                        into.push(d);
                    }
                }
            }
        }
        if let Some(p) = sb
            .get("credentials")
            .and_then(|c| c.get("preset"))
            .and_then(Value::as_str)
        {
            out.credentials_preset_none = p == "none";
        }
    }
    if user_forbids_unsandboxed {
        out.allow_unsandboxed_commands = false;
    }
    out
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Resolve one sandbox path entry. Trailing slashes are dropped.
fn resolve_path(entry: &str, scope: Scope, paths: &Paths) -> PathBuf {
    let entry = entry.trim_end_matches('/');
    let entry = if entry.is_empty() { "/" } else { entry };
    if let Some(rest) = entry.strip_prefix("//") {
        return PathBuf::from(format!("/{rest}"));
    }
    if entry.starts_with('/') {
        return PathBuf::from(entry);
    }
    if entry == "~" {
        return paths.home.clone();
    }
    if let Some(rest) = entry.strip_prefix("~/") {
        return paths.home.join(rest);
    }
    let rest = entry.strip_prefix("./").unwrap_or(entry);
    let base = match scope {
        Scope::User => &paths.config_dir,
        _ => &paths.project,
    };
    if rest == "." {
        base.clone()
    } else {
        base.join(rest)
    }
}

/// What the translation adds beyond the user's settings.
#[derive(Debug, Clone, Default)]
pub struct SrtExtras {
    /// Per-user temp directory Claude Code keeps writable.
    pub temp_dir: Option<PathBuf>,
    /// Extra directories to deny reading (the runner's own denied-read target directory).
    pub deny_read: Vec<PathBuf>,
}

impl SandboxSettings {
    /// The srt settings that apply the same restrictions: the working directory and the temp
    /// directory are writable, the configured paths are added, and the default credential
    /// locations are unreadable unless `credentials.preset` is `none`.
    ///
    /// Approximations, unverified against Claude Code's binary: the protected paths inside the
    /// project (`.claude`, `.git/hooks`, shell rc files) are not denied for writing, and the
    /// credential list is the coarse one above.
    pub fn to_srt(&self, project: &Path, home: &Path, extras: &SrtExtras) -> Value {
        let mut allow_write: Vec<String> = vec![display(project)];
        if let Some(t) = &extras.temp_dir {
            allow_write.push(display(t));
        }
        allow_write.extend(self.allow_write.iter().map(|p| display(p)));
        let mut deny_read: Vec<String> = Vec::new();
        if !self.credentials_preset_none {
            deny_read.extend(CREDENTIAL_PATHS.iter().map(|p| display(&home.join(p))));
        }
        deny_read.extend(self.deny_read.iter().map(|p| display(p)));
        deny_read.extend(extras.deny_read.iter().map(|p| display(p)));
        let (allow_write, deny_write, deny_read) = if self.filesystem_disabled {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            (
                allow_write,
                self.deny_write.iter().map(|p| display(p)).collect(),
                deny_read,
            )
        };
        json!({
            "network": {
                "allowedDomains": self.allowed_domains,
                "deniedDomains": self.denied_domains,
            },
            "filesystem": {
                "denyRead": deny_read,
                "allowRead": self.allow_read.iter().map(|p| display(p)).collect::<Vec<_>>(),
                "allowWrite": allow_write,
                "denyWrite": deny_write,
            }
        })
    }
}

fn display(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> Paths {
        Paths {
            home: "/home/u".into(),
            config_dir: "/home/u/.claude".into(),
            claude_json: "/home/u/.claude.json".into(),
            managed_dir: "/etc/claude-code".into(),
            plugins_dir: "/home/u/.claude/plugins".into(),
            project: "/work/proj".into(),
        }
    }

    fn doc(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn prefixes_resolve_per_the_sandbox_table() {
        let p = paths();
        let r = |e, s| resolve_path(e, s, &p);
        assert_eq!(r("/tmp/build", Scope::Project), PathBuf::from("/tmp/build"));
        assert_eq!(
            r("//tmp/build", Scope::Project),
            PathBuf::from("/tmp/build")
        );
        assert_eq!(
            r("~/.kube/", Scope::Project),
            PathBuf::from("/home/u/.kube")
        );
        assert_eq!(r("./out", Scope::Project), PathBuf::from("/work/proj/out"));
        assert_eq!(r("out", Scope::Local), PathBuf::from("/work/proj/out"));
        assert_eq!(r("./x", Scope::User), PathBuf::from("/home/u/.claude/x"));
        assert_eq!(r(".", Scope::Project), PathBuf::from("/work/proj"));
    }

    #[test]
    fn lists_combine_and_scalars_take_the_highest_scope() {
        let user = doc(
            r#"{"sandbox":{"enabled":false,"filesystem":{"allowWrite":["~/a"]},
            "network":{"allowedDomains":["github.com"]}}}"#,
        );
        let project = doc(
            r#"{"sandbox":{"enabled":true,"filesystem":{"allowWrite":["./b","~/a"]},
            "network":{"allowedDomains":["*.npmjs.org"]}}}"#,
        );
        let (u, pj) = (Path::new("/u.json"), Path::new("/p.json"));
        let s = merge(
            &[(Scope::User, u, &user), (Scope::Project, pj, &project)],
            &paths(),
        );
        assert!(s.enabled);
        assert_eq!(
            s.allow_write,
            vec![PathBuf::from("/home/u/a"), PathBuf::from("/work/proj/b")]
        );
        assert_eq!(s.allowed_domains, vec!["github.com", "*.npmjs.org"]);
        assert_eq!(s.sources.len(), 2);
    }

    #[test]
    fn a_user_false_holds_against_a_project_true() {
        let user = doc(r#"{"sandbox":{"allowUnsandboxedCommands":false}}"#);
        let project = doc(r#"{"sandbox":{"allowUnsandboxedCommands":true}}"#);
        let (u, pj) = (Path::new("/u.json"), Path::new("/p.json"));
        let s = merge(
            &[(Scope::User, u, &user), (Scope::Project, pj, &project)],
            &paths(),
        );
        assert!(!s.allow_unsandboxed_commands);
    }

    #[test]
    fn no_sandbox_key_means_disabled() {
        let d = doc(r#"{"hooks":{}}"#);
        let s = merge(&[(Scope::User, Path::new("/u.json"), &d)], &paths());
        assert!(!s.enabled);
        assert!(s.sources.is_empty());
        assert!(s.allow_unsandboxed_commands);
    }

    #[test]
    fn srt_settings_carry_defaults_and_configuration() {
        let d = doc(r#"{"sandbox":{"enabled":true,
            "filesystem":{"allowWrite":["./out"],"denyRead":["~/secret"]},
            "network":{"allowedDomains":["github.com"]}}}"#);
        let s = merge(&[(Scope::Project, Path::new("/p.json"), &d)], &paths());
        let extras = SrtExtras {
            temp_dir: Some("/tmp".into()),
            deny_read: vec!["/home/u/.cache/hhp/denied".into()],
        };
        let v = s.to_srt(Path::new("/work/proj"), Path::new("/home/u"), &extras);
        let list = |p: &str| -> Vec<String> {
            v.pointer(p)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            list("/filesystem/allowWrite"),
            ["/work/proj", "/tmp", "/work/proj/out"]
        );
        let deny = list("/filesystem/denyRead");
        assert!(deny.contains(&"/home/u/.ssh".to_string()));
        assert!(deny.contains(&"/home/u/secret".to_string()));
        assert!(deny.contains(&"/home/u/.cache/hhp/denied".to_string()));
        assert_eq!(list("/network/allowedDomains"), ["github.com"]);
    }

    #[test]
    fn credentials_preset_none_keeps_credential_paths_readable() {
        let d = doc(r#"{"sandbox":{"enabled":true,"credentials":{"preset":"none"}}}"#);
        let s = merge(&[(Scope::User, Path::new("/u.json"), &d)], &paths());
        let v = s.to_srt(
            Path::new("/work/proj"),
            Path::new("/home/u"),
            &SrtExtras::default(),
        );
        assert!(
            v.pointer("/filesystem/denyRead")
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}

/// Options for `sandbox` against Claude Code.
#[derive(Debug, Clone)]
pub struct Options {
    /// The `srt` executable.
    pub srt: PathBuf,
    /// Test even when `sandbox.enabled` is not true.
    pub assume_enabled: bool,
    /// Only run canaries in these categories; empty means all.
    pub categories: Vec<String>,
    pub timeout: std::time::Duration,
}

/// What a run produced.
#[derive(Debug, Serialize)]
pub struct Report {
    pub settings: SandboxSettings,
    pub srt_version: String,
    pub notes: Vec<String>,
    pub results: Vec<crate::sandbox::CanaryResult>,
}

/// Wraps a command in `srt` with the translated settings.
pub struct SrtWrap {
    pub srt: PathBuf,
    pub settings: PathBuf,
}

impl crate::sandbox::Wrap for SrtWrap {
    fn command(&self, shell_command: &str, _cwd: &Path) -> std::process::Command {
        let mut c = std::process::Command::new(&self.srt);
        c.arg("-s").arg(&self.settings).arg("-c").arg(shell_command);
        c
    }
}

/// Test the sandbox Claude Code is configured with for `paths.project`.
pub fn test(paths: &Paths, opts: &Options) -> anyhow::Result<Report> {
    use anyhow::{Context, bail};
    let settings = read(paths);
    if !settings.enabled && !opts.assume_enabled {
        bail!(
            "sandbox.enabled is not true in any settings scope, so Claude Code runs commands \
             without a sandbox and there is nothing to test; pass --assume-enabled to test the \
             translated settings anyway"
        );
    }
    let version = std::process::Command::new(&opts.srt)
        .arg("--version")
        .output()
        .with_context(|| {
            format!(
                "running {} (install it with: npm install -g @anthropic-ai/sandbox-runtime)",
                opts.srt.display()
            )
        })?;
    let srt_version = String::from_utf8_lossy(&version.stdout).trim().to_string();

    let mut canaries = crate::canary::builtin()?;
    if !opts.categories.is_empty() {
        canaries.retain(|c| opts.categories.contains(&c.category));
        if canaries.is_empty() {
            bail!("no canaries in the categories {:?}", opts.categories);
        }
    }

    let cache_dir = match std::env::var_os("XDG_CACHE_HOME") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => paths.home.join(".cache"),
    };
    let temp_dir = std::env::temp_dir();
    let work = crate::sandbox::Workdir::create(&cache_dir)?;
    let result = (|| {
        let extras = SrtExtras {
            temp_dir: Some(temp_dir.clone()),
            deny_read: vec![work.denied.clone()],
        };
        let srt_settings = settings.to_srt(&paths.project, &paths.home, &extras);
        let settings_path = work.root.join("srt-settings.json");
        std::fs::write(&settings_path, serde_json::to_vec_pretty(&srt_settings)?)
            .with_context(|| format!("writing {}", settings_path.display()))?;
        let mut write_roots = vec![paths.project.clone(), temp_dir.clone()];
        write_roots.extend(settings.allow_write.iter().cloned());
        let policy = crate::sandbox::Policy {
            write_roots,
            allowed_domains: settings.allowed_domains.clone(),
            no_read_deny: None,
        };
        let env = crate::sandbox::Env {
            project: paths.project.clone(),
            temp_dir: Some(temp_dir),
            cache_dir: cache_dir.clone(),
        };
        let wrap = SrtWrap {
            srt: opts.srt.clone(),
            settings: settings_path,
        };
        crate::sandbox::run_with(&canaries, &wrap, &env, &policy, opts.timeout, &work)
    })();
    work.remove();
    let mut notes = vec![format!(
        "settings: {}",
        if settings.sources.is_empty() {
            "none with a sandbox key".to_string()
        } else {
            settings
                .sources
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    )];
    notes.push(format!(
        "tested with srt {srt_version} using settings translated from sandbox.*"
    ));
    if settings.allow_unsandboxed_commands {
        notes.push("allowUnsandboxedCommands is true: Claude Code may retry a failed command outside the sandbox".into());
    }
    if settings.filesystem_disabled {
        notes.push(
            "sandbox.filesystem.disabled is true: read and write rules are not enforced".into(),
        );
    }
    Ok(Report {
        settings,
        srt_version,
        notes,
        results: result?,
    })
}
