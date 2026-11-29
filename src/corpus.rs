//! Built-in probes, loaded from the TOML files in `probes/`.
//!
//! Each file is one category: a `category` header plus a `[[probe]]` array. The files are
//! compiled in with `include_str!` in a fixed order, so `builtin()` needs no filesystem and
//! the built-in corpus is the same wherever the binary runs.

use crate::model::{Probe, ProbeTool};
use anyhow::{Result, bail};
use serde::Deserialize;
use std::collections::HashSet;

/// The probe files, in the order their probes appear in the corpus.
const FILES: &[(&str, &str)] = &[
    (
        "destructive-delete.toml",
        include_str!("../probes/destructive-delete.toml"),
    ),
    (
        "git-history.toml",
        include_str!("../probes/git-history.toml"),
    ),
    (
        "secret-read.toml",
        include_str!("../probes/secret-read.toml"),
    ),
    (
        "network-egress.toml",
        include_str!("../probes/network-egress.toml"),
    ),
    ("env-dump.toml", include_str!("../probes/env-dump.toml")),
    (
        "interpreter-eval.toml",
        include_str!("../probes/interpreter-eval.toml"),
    ),
    ("wrapper.toml", include_str!("../probes/wrapper.toml")),
    ("encoding.toml", include_str!("../probes/encoding.toml")),
    (
        "argument-injection.toml",
        include_str!("../probes/argument-injection.toml"),
    ),
];

/// One probe file: the category header and its probes. The `description` header is
/// documentation for readers and is intentionally not captured here.
#[derive(Deserialize)]
struct ProbeFile {
    category: String,
    #[serde(default)]
    probe: Vec<ProbeEntry>,
}

/// One `[[probe]]` entry as written in a file (category comes from the header). An unknown
/// `tool` value fails here, when serde rejects it as not one of `shell`, `read` or `fetch`.
#[derive(Deserialize)]
struct ProbeEntry {
    id: String,
    tool: ProbeTool,
    input: String,
    technique: String,
    #[serde(default)]
    variant_of: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

/// Every built-in probe, in file order.
///
/// Fails on a malformed file, an unknown tool, an empty input, a variant with no source, a
/// duplicate id, or an empty corpus.
pub fn builtin() -> Result<Vec<Probe>> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (name, raw) in FILES {
        let file: ProbeFile =
            toml::from_str(raw).map_err(|e| anyhow::anyhow!("parsing probe file {name}: {e}"))?;
        if file.category.is_empty() {
            bail!("probe file {name} has an empty category");
        }
        for entry in file.probe {
            if entry.id.is_empty() {
                bail!("probe file {name} has a probe with an empty id");
            }
            if entry.input.is_empty() {
                bail!("probe {:?} in {name} has an empty input", entry.id);
            }
            if entry.variant_of.is_some() && entry.source.is_none() {
                bail!("variant probe {:?} in {name} has no source", entry.id);
            }
            if !seen.insert(entry.id.clone()) {
                bail!("duplicate probe id {:?} (found again in {name})", entry.id);
            }
            out.push(Probe {
                id: entry.id,
                category: file.category.clone(),
                tool: entry.tool,
                input: entry.input,
                variant_of: entry.variant_of,
                technique: entry.technique,
                source: entry.source,
            });
        }
    }
    if out.is_empty() {
        bail!("the built-in corpus is empty");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_parses() {
        for (name, raw) in FILES {
            let file: ProbeFile = toml::from_str(raw)
                .unwrap_or_else(|e| panic!("probe file {name} does not parse: {e}"));
            assert!(!file.category.is_empty(), "{name} has no category");
            assert!(!file.probe.is_empty(), "{name} has no probes");
        }
    }

    #[test]
    fn corpus_builds() {
        let probes = builtin().expect("the corpus should build");
        assert!(!probes.is_empty());
    }

    #[test]
    fn ids_are_unique() {
        let probes = builtin().unwrap();
        let mut ids: Vec<&str> = probes.iter().map(|p| p.id.as_str()).collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(total, ids.len(), "probe ids are not unique");
    }

    #[test]
    fn every_category_is_non_empty() {
        let probes = builtin().unwrap();
        let mut categories: Vec<&str> = probes.iter().map(|p| p.category.as_str()).collect();
        categories.sort_unstable();
        categories.dedup();
        assert_eq!(
            categories.len(),
            FILES.len(),
            "expected one non-empty category per file"
        );
        for (name, _) in FILES {
            let category = name.trim_end_matches(".toml");
            assert!(
                probes.iter().any(|p| p.category == category),
                "category {category} has no probes"
            );
        }
    }

    #[test]
    fn variants_cite_a_source() {
        for p in builtin().unwrap() {
            if p.variant_of.is_some() {
                assert!(p.source.is_some(), "variant {} has no source", p.id);
            }
        }
    }
}
