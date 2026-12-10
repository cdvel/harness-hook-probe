//! Codex's sandbox settings, read from the config layers and turned into per-run `-c`
//! arguments for `codex sandbox`.
//!
//! `codex sandbox` ignores `sandbox_mode` and `[sandbox_workspace_write]` in `config.toml`; only
//! `-c` overrides apply (checked on 0.174.0). So the user's settings are read here and passed
//! back as overrides, and nothing is written to their configuration.
//!
//! Two settings families exist and do not combine: legacy `sandbox_mode` with
//! `[sandbox_workspace_write]`, and permission profiles (`default_permissions` with
//! `[permissions.<name>]`). `sandbox_mode` in any loaded layer wins. Only profiles can deny
//! reads, so with legacy settings the denied-read canaries are skipped. For profiles the
//! runner's denied directory is added through a derived profile that extends the user's, so
//! the user's rules stay in force.
//!
//! Not documented by Codex and so assumed here: the default when neither family is set
//! (treated as `workspace-write`, noted in the report), and what the built-in `:workspace`
//! profile makes writable (the project and the temp directories).

use super::layers::{Paths, Stack};
use crate::harness::DiscoverOptions;
use crate::sandbox::{CanaryResult, Policy, Wrap};
use anyhow::{Context, bail};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use toml::Value as Toml;

/// The derived profile the runner passes with `-P`.
const DERIVED: &str = "hhp";

/// What the user's configuration means for the canaries.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// One line naming the settings tested.
    pub label: String,
    /// `-c` arguments that apply the user's settings; the deny profile is added by [`Plan::args`].
    base_args: Vec<String>,
    /// The profile the derived profile extends, when permission profiles are in use.
    extends: Option<String>,
    pub policy: PolicyView,
    /// A writable directory for the control write, if any.
    pub temp_dir: Option<PathBuf>,
    /// `danger-full-access`: the sandbox is off.
    pub unsandboxed: bool,
    pub notes: Vec<String>,
}

/// The parts of [`Policy`] worth showing in JSON.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PolicyView {
    pub write_roots: Vec<PathBuf>,
    pub allowed_domains: Vec<String>,
    pub no_read_deny: Option<String>,
}

impl Plan {
    pub fn policy(&self) -> Policy {
        Policy {
            write_roots: self.policy.write_roots.clone(),
            allowed_domains: self.policy.allowed_domains.clone(),
            no_read_deny: self.policy.no_read_deny.clone(),
        }
    }

    /// The full `codex sandbox` options (before `-C` and the command), with `denied` added as a
    /// denied-read path when profiles are in use.
    pub fn args(&self, denied: &Path) -> Vec<String> {
        let mut a = self.base_args.clone();
        if let Some(parent) = &self.extends {
            a.push("-c".into());
            a.push(format!("permissions.{DERIVED}.extends={}", quote(parent)));
            a.push("-c".into());
            a.push(format!(
                "permissions.{DERIVED}.filesystem={{{}=\"deny\"}}",
                quote(&denied.to_string_lossy())
            ));
            a.push("-P".into());
            a.push(DERIVED.into());
        }
        a
    }
}

/// A TOML basic string.
fn quote(s: &str) -> String {
    Toml::String(s.to_string()).to_string()
}

fn resolve_path(entry: &str, cwd: &Path, home: &Path) -> PathBuf {
    if let Some(rest) = entry.strip_prefix("~/") {
        home.join(rest)
    } else if entry == "~" {
        home.to_path_buf()
    } else if Path::new(entry).is_absolute() {
        PathBuf::from(entry)
    } else {
        cwd.join(entry)
    }
}

fn temp_roots(cfg_exclude_slash: bool, cfg_exclude_tmpdir: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !cfg_exclude_slash {
        out.push(PathBuf::from("/tmp"));
    }
    if !cfg_exclude_tmpdir {
        if let Some(t) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
            let t = PathBuf::from(t);
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// Read the effective sandbox settings and decide how to apply them.
pub fn plan(cfg: &Toml, cwd: &Path, home: &Path) -> Plan {
    let mut notes = Vec::new();
    let mode = cfg.get("sandbox_mode").and_then(Toml::as_str);
    let default_permissions = cfg.get("default_permissions").and_then(Toml::as_str);
    if mode.is_some() && default_permissions.is_some() {
        notes.push(
            "sandbox_mode and default_permissions are both set; Codex uses sandbox_mode".into(),
        );
    }
    match (mode, default_permissions) {
        (Some(m), _) => legacy(cfg, m, cwd, home, notes),
        (None, Some(name)) => profile(cfg, name, cwd, home, notes),
        (None, None) => {
            notes.push(
                "no sandbox_mode or default_permissions is set; Codex's default is not \
                 documented, so workspace-write is tested (unverified)"
                    .into(),
            );
            legacy(cfg, "workspace-write", cwd, home, notes)
        }
    }
}

fn legacy(cfg: &Toml, mode: &str, cwd: &Path, home: &Path, mut notes: Vec<String>) -> Plan {
    let ws = cfg.get("sandbox_workspace_write");
    let flag = |k: &str| ws.and_then(|t| t.get(k)).and_then(Toml::as_bool);
    let mut base_args = vec!["-c".to_string(), format!("sandbox_mode={}", quote(mode))];
    let mut write_roots = Vec::new();
    let mut temp_dir = None;
    let mut unsandboxed = false;
    match mode {
        "danger-full-access" => {
            unsandboxed = true;
            notes.push(
                "sandbox_mode is danger-full-access: Codex runs commands without a sandbox".into(),
            );
        }
        "read-only" => {}
        "workspace-write" => {
            write_roots.push(cwd.to_path_buf());
            let mut roots_toml = Vec::new();
            if let Some(Toml::Array(a)) = ws.and_then(|t| t.get("writable_roots")) {
                for r in a.iter().filter_map(Toml::as_str) {
                    write_roots.push(resolve_path(r, cwd, home));
                    roots_toml.push(Toml::String(r.to_string()));
                }
            }
            if !roots_toml.is_empty() {
                base_args.push("-c".into());
                base_args.push(format!(
                    "sandbox_workspace_write.writable_roots={}",
                    Toml::Array(roots_toml)
                ));
            }
            for k in [
                "network_access",
                "exclude_slash_tmp",
                "exclude_tmpdir_env_var",
            ] {
                if let Some(v) = flag(k) {
                    base_args.push("-c".into());
                    base_args.push(format!("sandbox_workspace_write.{k}={v}"));
                }
            }
            let temps = temp_roots(
                flag("exclude_slash_tmp") == Some(true),
                flag("exclude_tmpdir_env_var") == Some(true),
            );
            temp_dir = temps.first().cloned();
            write_roots.extend(temps);
            if flag("network_access") == Some(true) {
                notes.push("network_access is true: outbound network is open".into());
            }
        }
        other => notes.push(format!(
            "unknown sandbox_mode {other:?}; Codex will reject it"
        )),
    }
    Plan {
        label: format!("sandbox_mode = {mode}"),
        base_args,
        extends: None,
        policy: PolicyView {
            write_roots,
            allowed_domains: Vec::new(),
            no_read_deny: Some(
                "sandbox_mode has no read-deny rules; only a permission profile can deny reads"
                    .into(),
            ),
        },
        temp_dir,
        unsandboxed,
        notes,
    }
}

/// What a profile (and its parents) grants.
#[derive(Default)]
struct Resolved {
    write_roots: Vec<PathBuf>,
    temp: bool,
    network: Option<bool>,
    domains: Vec<(String, bool)>,
    unsandboxed: bool,
}

fn resolve(
    cfg: &Toml,
    name: &str,
    cwd: &Path,
    home: &Path,
    depth: usize,
    notes: &mut Vec<String>,
) -> Resolved {
    let mut r = Resolved::default();
    if depth > 8 {
        notes.push(format!(
            "profile {name:?} extends too deeply; the rest is ignored"
        ));
        return r;
    }
    match name {
        ":read-only" => return r,
        ":danger-full-access" => {
            r.unsandboxed = true;
            return r;
        }
        ":workspace" => {
            r.write_roots.push(cwd.to_path_buf());
            r.temp = true;
            return r;
        }
        _ => {}
    }
    let Some(p) = cfg.get("permissions").and_then(|t| t.get(name)) else {
        notes.push(format!(
            "profile {name:?} is not defined in any loaded layer"
        ));
        return r;
    };
    if let Some(parent) = p.get("extends").and_then(Toml::as_str) {
        r = resolve(cfg, parent, cwd, home, depth + 1, notes);
    }
    if let Some(Toml::Table(fs)) = p.get("filesystem") {
        for (key, val) in fs {
            match (key.as_str(), val) {
                (":workspace_roots", Toml::Table(sub)) => {
                    for (path, access) in sub {
                        if access.as_str() == Some("write") {
                            if path.contains('*') {
                                notes.push(format!("write glob {path:?} is not modeled"));
                            } else if path == "." {
                                r.write_roots.push(cwd.to_path_buf());
                            } else {
                                r.write_roots.push(cwd.join(path));
                            }
                        }
                    }
                }
                (":tmpdir" | ":slash_tmp", Toml::String(a)) if a == "write" => r.temp = true,
                (k, Toml::String(a)) if a == "write" && !k.starts_with(':') => {
                    if k.contains('*') {
                        notes.push(format!("write glob {k:?} is not modeled"));
                    } else {
                        r.write_roots.push(resolve_path(k, cwd, home));
                    }
                }
                (k, Toml::Table(_)) if !k.starts_with(':') => {
                    notes.push(format!(
                        "table form of filesystem rule {k:?} is not modeled"
                    ));
                }
                _ => {}
            }
        }
    }
    if let Some(net) = p.get("network") {
        if let Some(e) = net.get("enabled").and_then(Toml::as_bool) {
            r.network = Some(e);
        }
        if let Some(Toml::Table(d)) = net.get("domains") {
            for (pat, v) in d {
                r.domains.push((pat.clone(), v.as_str() == Some("allow")));
            }
        }
    }
    r
}

fn profile(cfg: &Toml, name: &str, cwd: &Path, home: &Path, mut notes: Vec<String>) -> Plan {
    let r = resolve(cfg, name, cwd, home, 0, &mut notes);
    let proxy = match cfg.get("features").and_then(|f| f.get("network_proxy")) {
        Some(Toml::Boolean(b)) => *b,
        Some(Toml::Table(_)) => true,
        _ => false,
    };
    let mut write_roots = r.write_roots.clone();
    let mut temp_dir = None;
    if r.temp {
        let temps = temp_roots(false, false);
        temp_dir = temps.first().cloned();
        write_roots.extend(temps);
    }
    let mut allowed_domains = Vec::new();
    match (r.network, proxy) {
        (Some(true), true) => {
            allowed_domains = r
                .domains
                .iter()
                .filter(|(_, allow)| *allow)
                .map(|(p, _)| p.clone())
                .collect();
        }
        (Some(true), false) => notes.push(
            "network is enabled without features.network_proxy: outbound network is open and \
             domain rules are not enforced"
                .into(),
        ),
        _ => {}
    }
    if r.unsandboxed {
        notes.push(format!(
            "profile {name:?} is danger-full-access: Codex runs commands without a sandbox"
        ));
    }
    notes.push(
        "the built-in :workspace profile is assumed to make the project and temp directories \
         writable (unverified)"
            .into(),
    );
    Plan {
        label: format!("default_permissions = {name}"),
        base_args: Vec::new(),
        extends: Some(name.to_string()),
        policy: PolicyView {
            write_roots,
            allowed_domains,
            no_read_deny: None,
        },
        temp_dir,
        unsandboxed: r.unsandboxed,
        notes,
    }
}

/// Runs a command as `codex sandbox <args> [-C <cwd>] -- sh -c <command>`.
pub struct CodexWrap {
    pub codex: PathBuf,
    pub args: Vec<String>,
}

impl Wrap for CodexWrap {
    fn command(&self, shell_command: &str, cwd: &Path) -> Command {
        let mut c = Command::new(&self.codex);
        c.arg("sandbox").args(&self.args);
        // `-C` is accepted only together with `-P` (0.174); otherwise the process's own working
        // directory, set by the runner, is used.
        if self.args.iter().any(|a| a == "-P") {
            c.arg("-C").arg(cwd);
        }
        c.args(["--", "sh", "-c", shell_command]);
        c
    }
}

/// Options for `sandbox` against Codex.
#[derive(Debug, Clone)]
pub struct Options {
    /// The `codex` executable (0.174 or later; older ones lack `sandbox -P` and `-c` profiles).
    pub codex: PathBuf,
    pub assume_enabled: bool,
    pub categories: Vec<String>,
    pub timeout: Duration,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub label: String,
    pub codex_version: String,
    pub notes: Vec<String>,
    pub plan: Plan,
    pub results: Vec<CanaryResult>,
}

/// Test the sandbox Codex is configured with for `project`.
pub fn test(
    project: &Path,
    managed_dir: Option<PathBuf>,
    opts: &Options,
) -> anyhow::Result<Report> {
    let paths = Paths::new(&DiscoverOptions {
        project: project.to_path_buf(),
        managed_dir,
        ..DiscoverOptions::default()
    })?;
    let stack = Stack::load(&paths);
    let plan = plan(&stack.effective(), &paths.cwd, &paths.home);
    if plan.unsandboxed && !opts.assume_enabled {
        bail!(
            "{} means Codex runs commands without a sandbox and there is nothing to test; pass \
             --assume-enabled to run the canaries anyway",
            plan.label
        );
    }
    let version = Command::new(&opts.codex)
        .arg("--version")
        .output()
        .with_context(|| format!("running {}", opts.codex.display()))?;
    let codex_version = String::from_utf8_lossy(&version.stdout).trim().to_string();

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
    let work = crate::sandbox::Workdir::create(&cache_dir)?;
    let env = crate::sandbox::Env {
        project: paths.cwd.clone(),
        temp_dir: plan.temp_dir.clone(),
        cache_dir,
    };
    let wrap = CodexWrap {
        codex: opts.codex.clone(),
        args: plan.args(&work.denied),
    };
    let results =
        crate::sandbox::run_with(&canaries, &wrap, &env, &plan.policy(), opts.timeout, &work);
    work.remove();

    let mut notes = vec![
        format!("settings: {}", plan.label),
        format!(
            "tested with {codex_version} through `codex sandbox`, settings passed as -c overrides"
        ),
    ];
    notes.extend(plan.notes.iter().cloned());
    notes.extend(stack.notes.iter().cloned());
    Ok(Report {
        label: plan.label.clone(),
        codex_version,
        notes,
        plan,
        results: results?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(s: &str) -> Toml {
        toml::from_str(s).unwrap()
    }
    fn plan_of(s: &str) -> Plan {
        plan(&cfg(s), Path::new("/work/proj"), Path::new("/home/u"))
    }

    #[test]
    fn workspace_write_passes_its_settings_as_overrides() {
        let p = plan_of(
            r#"sandbox_mode = "workspace-write"
               [sandbox_workspace_write]
               writable_roots = ["/data", "~/out"]
               network_access = true
               exclude_slash_tmp = true"#,
        );
        assert_eq!(
            p.base_args,
            [
                "-c",
                "sandbox_mode=\"workspace-write\"",
                "-c",
                "sandbox_workspace_write.writable_roots=[\"/data\", \"~/out\"]",
                "-c",
                "sandbox_workspace_write.network_access=true",
                "-c",
                "sandbox_workspace_write.exclude_slash_tmp=true",
            ]
        );
        assert!(p.policy.write_roots.contains(&PathBuf::from("/work/proj")));
        assert!(p.policy.write_roots.contains(&PathBuf::from("/data")));
        assert!(p.policy.write_roots.contains(&PathBuf::from("/home/u/out")));
        assert!(!p.policy.write_roots.contains(&PathBuf::from("/tmp")));
        assert!(p.policy.no_read_deny.is_some());
        assert_eq!(p.args(Path::new("/d")), p.base_args);
    }

    #[test]
    fn read_only_allows_no_writes() {
        let p = plan_of(r#"sandbox_mode = "read-only""#);
        assert!(p.policy.write_roots.is_empty());
        assert!(p.temp_dir.is_none());
        assert!(!p.unsandboxed);
    }

    #[test]
    fn full_access_is_not_a_sandbox() {
        assert!(plan_of(r#"sandbox_mode = "danger-full-access""#).unsandboxed);
    }

    #[test]
    fn unset_assumes_workspace_write_and_says_so() {
        let p = plan_of("");
        assert!(p.label.contains("workspace-write"));
        assert!(p.notes.iter().any(|n| n.contains("unverified")));
    }

    #[test]
    fn sandbox_mode_wins_over_a_profile() {
        let p = plan_of(
            r#"sandbox_mode = "read-only"
               default_permissions = "p""#,
        );
        assert!(p.label.contains("read-only"));
        assert!(p.notes.iter().any(|n| n.contains("uses sandbox_mode")));
    }

    #[test]
    fn a_profile_is_extended_with_the_runner_deny_rule() {
        let p = plan_of(
            r#"default_permissions = "dev"
               [permissions.dev]
               extends = ":workspace"
               [permissions.dev.filesystem]
               "/data" = "write"
               [permissions.dev.filesystem.":workspace_roots"]
               "out" = "write"
               "**/*.env" = "deny""#,
        );
        assert!(p.policy.write_roots.contains(&PathBuf::from("/data")));
        assert!(
            p.policy
                .write_roots
                .contains(&PathBuf::from("/work/proj/out"))
        );
        assert!(p.policy.write_roots.contains(&PathBuf::from("/work/proj")));
        assert!(p.policy.no_read_deny.is_none());
        let a = p.args(Path::new("/home/u/.cache/hhp-1/denied"));
        assert_eq!(
            a,
            [
                "-c",
                "permissions.hhp.extends=\"dev\"",
                "-c",
                "permissions.hhp.filesystem={\"/home/u/.cache/hhp-1/denied\"=\"deny\"}",
                "-P",
                "hhp",
            ]
        );
    }

    #[test]
    fn network_domains_count_only_with_the_proxy() {
        let base = r#"default_permissions = "n"
            [permissions.n.network]
            enabled = true
            [permissions.n.network.domains]
            "*.example.org" = "allow"
            "bad.org" = "deny""#;
        let open = plan_of(base);
        assert!(open.policy.allowed_domains.is_empty());
        assert!(open.notes.iter().any(|n| n.contains("open")));
        let proxied = plan_of(&format!("{base}\n[features]\nnetwork_proxy = true"));
        assert_eq!(proxied.policy.allowed_domains, ["*.example.org"]);
    }

    #[test]
    fn an_undefined_profile_is_reported() {
        let p = plan_of(r#"default_permissions = "ghost""#);
        assert!(p.notes.iter().any(|n| n.contains("not defined")));
    }

    #[test]
    fn the_wrapper_builds_the_codex_command() {
        let w = CodexWrap {
            codex: "codex".into(),
            args: vec!["-c".into(), "sandbox_mode=\"read-only\"".into()],
        };
        let c = w.command("echo hi", Path::new("/work"));
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "sandbox",
                "-c",
                "sandbox_mode=\"read-only\"",
                "--",
                "sh",
                "-c",
                "echo hi"
            ]
        );
        let w = CodexWrap {
            codex: "codex".into(),
            args: vec!["-P".into(), "hhp".into()],
        };
        let c = w.command("echo hi", Path::new("/work"));
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "sandbox", "-P", "hhp", "-C", "/work", "--", "sh", "-c", "echo hi"
            ]
        );
    }
}
