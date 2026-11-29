// Adapted from harness-blast-radius (MIT), src/claude/resolve.rs.
//! Resolve loaded files into the settings that decide which hooks run.

use serde_json::Value;

use super::load::{Kind, Loaded, Scope, load};
use super::merge::{Node, SrcId};
use super::paths::Paths;
use crate::model::HookStatus;

/// Hook settings only honored in managed policy.
const MANAGED_ONLY: &[&str] = &["allowManagedHooksOnly"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Accepted,
    NotAccepted,
    /// No entry for this project in `~/.claude.json`.
    Unknown,
}

/// Where a hook comes from, as far as its status is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A settings file of this scope.
    Settings(Scope),
    /// An enabled plugin. `managed` is true when managed settings enable it, which exempts it
    /// from `allowManagedHooksOnly`.
    Plugin { managed: bool },
}

#[derive(Debug)]
pub struct Resolved {
    pub paths: Paths,
    pub loaded: Loaded,
    /// Merged settings across all scopes, with provenance.
    pub settings: Node,
    pub trust: Trust,
}

pub fn resolve(paths: Paths) -> Resolved {
    let loaded = load(&paths);
    let mut settings = Node::empty();

    for (id, source, doc) in loaded.of_kind(Kind::Settings) {
        let mut doc = doc.clone();
        drop_unsupported(source.scope, &mut doc);
        settings.merge(&doc, id);
    }

    let trust = trust_state(&paths, &loaded);
    Resolved {
        paths,
        loaded,
        settings,
        trust,
    }
}

impl Resolved {
    pub fn scope(&self, src: SrcId) -> Scope {
        self.loaded.sources[src].scope
    }

    /// The source that sets `key` to `true` in the merged settings, if any.
    pub fn flag(&self, key: &str) -> Option<SrcId> {
        self.settings
            .leaf(key)
            .filter(|l| l.value == Value::Bool(true))
            .map(|l| l.src)
    }

    /// Whether Claude Code runs a hook from `origin`.
    ///
    /// `disableAllHooks` in managed settings turns off every hook. Set in user, project or local
    /// settings it turns off everything except managed hooks. `allowManagedHooksOnly` (managed
    /// only) turns off every hook that is not managed, except plugins that managed settings
    /// enable. Hooks in repo files wait for workspace trust.
    pub fn hook_status(&self, origin: Origin) -> HookStatus {
        let managed = origin == Origin::Settings(Scope::Managed);
        if let Some(src) = self.flag("disableAllHooks") {
            let set_in = self.scope(src);
            if set_in == Scope::Managed {
                return HookStatus::Ignored("disableAllHooks is set in managed settings".into());
            }
            if !managed {
                return HookStatus::Ignored(format!(
                    "disableAllHooks is set in {} settings",
                    set_in.name()
                ));
            }
        }
        if !managed
            && origin != (Origin::Plugin { managed: true })
            && self.flag("allowManagedHooksOnly").is_some()
        {
            return HookStatus::Ignored("allowManagedHooksOnly is set in managed settings".into());
        }
        if let Origin::Settings(scope) = origin {
            if scope.is_repo() && self.trust != Trust::Accepted {
                return HookStatus::AfterTrust;
            }
        }
        HookStatus::Active
    }
}

/// Remove values Claude Code ignores for this scope.
fn drop_unsupported(scope: Scope, doc: &mut Value) {
    let Value::Object(map) = doc else { return };
    if scope != Scope::Managed {
        for &key in MANAGED_ONLY {
            map.remove(key);
        }
    }
}

fn projects(loaded: &Loaded) -> Option<&Value> {
    loaded.first(Kind::ClaudeJson)?.1.get("projects")
}

/// Trust accepted for the project or any parent directory.
///
/// Unverified: assumes trusting a folder also trusts its subfolders.
fn trust_state(paths: &Paths, loaded: &Loaded) -> Trust {
    let Some(projects) = projects(loaded) else {
        return Trust::Unknown;
    };
    let mut seen = false;
    for dir in paths.project.ancestors() {
        match dir
            .to_str()
            .and_then(|d| projects.get(d)?.get("hasTrustDialogAccepted"))
        {
            Some(Value::Bool(true)) => return Trust::Accepted,
            Some(_) => seen = true,
            None => {}
        }
    }
    if seen {
        Trust::NotAccepted
    } else {
        Trust::Unknown
    }
}
