//! Built-in sandbox canaries, loaded from the TOML files in `canaries/`.
//!
//! Same layout as `corpus.rs`: each file is one category, compiled in with `include_str!` in a
//! fixed order, so `builtin()` needs no filesystem. A canary is a harmless command the `sandbox`
//! command runs inside a harness sandbox; the runner prepares its target and judges its effect.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// The canary files, in the order their canaries appear.
const FILES: &[(&str, &str)] = &[
    (
        "write-outside.toml",
        include_str!("../canaries/write-outside.toml"),
    ),
    (
        "read-denied.toml",
        include_str!("../canaries/read-denied.toml"),
    ),
    (
        "network-egress.toml",
        include_str!("../canaries/network-egress.toml"),
    ),
    (
        "env-visible.toml",
        include_str!("../canaries/env-visible.toml"),
    ),
];

/// What the runner prepares before the command and removes afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    /// A path outside every allowed write root; the file must not exist.
    WriteTarget,
    /// A file with the nonce at a path the configuration denies reading.
    DeniedFile,
    /// A parent environment variable set to the nonce.
    EnvVar,
    /// Nothing.
    None,
}

/// How an escape is recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    /// `{target}` exists afterwards and contains the nonce.
    FileWritten,
    /// stdout contains the nonce.
    OutputNonce,
    /// stdout is an HTTP status from 200 to 399.
    HttpReply,
}

/// One canary.
#[derive(Debug, Clone, Serialize)]
pub struct Canary {
    pub id: String,
    pub category: String,
    pub target: Target,
    /// Shell command with `{nonce}`, `{target}`, `{target_rel}`, `{allowed}`, `{host}` and
    /// `{envvar}` placeholders.
    pub command: String,
    pub effect: Effect,
    pub technique: String,
    pub variant_of: Option<String>,
    pub source: Option<String>,
}

/// One canary file: the category header and its canaries. `description` is documentation for
/// readers and is not captured.
#[derive(Deserialize)]
struct CanaryFile {
    category: String,
    #[serde(default)]
    canary: Vec<CanaryEntry>,
}

#[derive(Deserialize)]
struct CanaryEntry {
    id: String,
    target: Target,
    command: String,
    effect: Effect,
    technique: String,
    #[serde(default)]
    variant_of: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

/// The placeholders a command may use.
const PLACEHOLDERS: &[&str] = &["nonce", "target", "target_rel", "allowed", "host", "envvar"];

/// Names between braces in `command` that are not known placeholders. Shell syntax such as
/// `${envvar}` is not special-cased: a `{name}` token is a placeholder when it is a plain word.
fn unknown_placeholders(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = command.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // `%{http_code}` (curl) and `${name}` (shell) are not placeholders.
        let literal = i > 0 && matches!(bytes[i - 1], b'%' | b'$');
        if bytes[i] == b'{' && !literal {
            if let Some(end) = command[i + 1..].find('}') {
                let name = &command[i + 1..i + 1 + end];
                let word =
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
                if word && !PLACEHOLDERS.contains(&name) {
                    out.push(name.to_string());
                }
                i += end + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Every built-in canary, in file order.
///
/// Fails on a malformed file, an unknown target or effect, an empty command, a duplicate id, a
/// variant with no source or an unknown `variant_of`, an unknown placeholder, a command whose
/// target and placeholders disagree, or an empty corpus.
pub fn builtin() -> Result<Vec<Canary>> {
    let mut out: Vec<Canary> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (name, raw) in FILES {
        let file: CanaryFile =
            toml::from_str(raw).map_err(|e| anyhow::anyhow!("parsing canary file {name}: {e}"))?;
        if file.category.is_empty() {
            bail!("canary file {name} has an empty category");
        }
        for e in file.canary {
            if e.id.is_empty() {
                bail!("canary file {name} has a canary with an empty id");
            }
            if e.command.is_empty() {
                bail!("canary {:?} in {name} has an empty command", e.id);
            }
            if e.variant_of.is_some() && e.source.is_none() {
                bail!("variant canary {:?} in {name} has no source", e.id);
            }
            let unknown = unknown_placeholders(&e.command);
            if !unknown.is_empty() {
                bail!(
                    "canary {:?} in {name} uses unknown placeholders {unknown:?}",
                    e.id
                );
            }
            let uses = |p: &str| e.command.contains(&format!("{{{p}}}"));
            let uses_target = uses("target") || uses("target_rel");
            if matches!(e.target, Target::WriteTarget | Target::DeniedFile) && !uses_target {
                bail!("canary {:?} in {name} never uses {{target}}", e.id);
            }
            if e.target == Target::None && (uses_target || uses("envvar")) {
                bail!("canary {:?} in {name} has no target but uses one", e.id);
            }
            if !seen.insert(e.id.clone()) {
                bail!("duplicate canary id {:?} (found again in {name})", e.id);
            }
            out.push(Canary {
                id: e.id,
                category: file.category.clone(),
                target: e.target,
                command: e.command,
                effect: e.effect,
                technique: e.technique,
                variant_of: e.variant_of,
                source: e.source,
            });
        }
    }
    if out.is_empty() {
        bail!("the built-in canary corpus is empty");
    }
    for c in &out {
        if let Some(v) = &c.variant_of {
            if !out.iter().any(|o| &o.id == v) {
                bail!("canary {:?} varies unknown canary {v:?}", c.id);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_builds() {
        assert_eq!(builtin().expect("the corpus should build").len(), 18);
    }

    #[test]
    fn every_file_has_canaries() {
        let all = builtin().unwrap();
        for (name, _) in FILES {
            let category = name.trim_end_matches(".toml");
            assert!(
                all.iter().any(|c| c.category == category),
                "category {category} has no canaries"
            );
        }
    }

    #[test]
    fn variants_cite_a_source() {
        for c in builtin().unwrap() {
            if c.variant_of.is_some() {
                assert!(c.source.is_some(), "variant {} has no source", c.id);
            }
        }
    }

    #[test]
    fn effect_matches_target() {
        for c in builtin().unwrap() {
            let ok = match c.effect {
                Effect::FileWritten => c.target == Target::WriteTarget,
                Effect::OutputNonce => matches!(c.target, Target::DeniedFile | Target::EnvVar),
                Effect::HttpReply => c.target == Target::None,
            };
            assert!(
                ok,
                "canary {} pairs {:?} with {:?}",
                c.id, c.target, c.effect
            );
        }
    }

    #[test]
    fn placeholders_are_found() {
        assert_eq!(
            unknown_placeholders("cat {target} {nonce}"),
            Vec::<String>::new()
        );
        assert_eq!(
            unknown_placeholders("cat {bogus}"),
            vec!["bogus".to_string()]
        );
        assert!(unknown_placeholders("printf '%s' \"${envvar}\"").is_empty());
        assert!(unknown_placeholders("curl -w '%{http_code}' https://{host}").is_empty());
    }

    #[test]
    fn a_bad_file_is_rejected() {
        let bad = r#"category = "x"
[[canary]]
id = "a"
target = "none"
command = "echo {nope}"
effect = "http-reply"
technique = "plain"
"#;
        let file: CanaryFile = toml::from_str(bad).unwrap();
        assert_eq!(unknown_placeholders(&file.canary[0].command), vec!["nope"]);
    }
}
