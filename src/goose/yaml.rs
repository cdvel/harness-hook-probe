//! Reads the `plugins` map from goose's `config.yaml` without a YAML library.
//!
//! goose keeps one entry per plugin directory it has seen, `{<dir>: {enabled: <bool>}}`, and
//! writes the file with serde_yaml as block mappings:
//!
//! ```yaml
//! plugins:
//!   /home/u/.agents/plugins/guard:
//!     enabled: false
//! ```
//!
//! This reads that shape: plain, single-quoted or double-quoted keys, `enabled` on its own
//! line or in a one-line `{enabled: false}` entry, comments and blank lines. Anything else
//! (a flow-style `plugins` value, anchors, `?` keys, tabs, odd indentation) is reported as
//! unreadable rather than guessed. goose deserializes the map as a whole, so one entry
//! without a boolean `enabled` makes goose ignore every entry; serde_yaml's booleans are
//! `true`, `True`, `TRUE`, `false`, `False` and `FALSE`, unquoted.
//!
//! Source: `filter_by_config` and `PluginConfigEntry` in
//! `crates/goose/src/plugins/discovery.rs`, goose v1.62.0.

/// The `plugins` value of one `config.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plugins {
    /// Each plugin directory and its `enabled` value.
    Map(Vec<(String, bool)>),
    /// A value goose can't read as plugin entries, so it treats the map as empty.
    Invalid(String),
    /// A value this reader can't parse.
    Unreadable(String),
}

/// The top-level `plugins` value in `text`, or `None` when the file has no such key.
pub fn plugins(text: &str) -> Option<Plugins> {
    let lines: Vec<&str> = text.lines().collect();
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        if is_blank(line) || line.starts_with([' ', '\t']) || *line == "---" {
            continue;
        }
        if let Ok((key, rest)) = parse_key(line) {
            if key == "plugins" {
                start = Some((i, rest));
                break;
            }
        }
    }
    let (i, rest) = start?;
    let rest = strip_comment(rest).trim();
    if !rest.is_empty() {
        return Some(match rest {
            "{}" | "null" | "Null" | "NULL" | "~" => Plugins::Map(Vec::new()),
            r if r.starts_with(['{', '&', '*', '!', '|', '>']) => {
                Plugins::Unreadable(format!("`plugins: {r}` is not a block mapping"))
            }
            r => Plugins::Invalid(format!("`plugins: {r}` is not a map")),
        });
    }
    let block = lines[i + 1..]
        .iter()
        .take_while(|l| is_blank(l) || l.starts_with([' ', '\t']))
        .filter(|l| !is_blank(l))
        .copied();
    Some(read_block(block).unwrap_or_else(|why| why))
}

/// One entry being read.
struct Entry {
    key: String,
    enabled: Option<Result<bool, String>>,
    /// Indentation of the entry's own keys, once seen.
    inner: Option<usize>,
    /// The value was given on the key's line.
    inline: bool,
}

fn read_block<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Plugins, Plugins> {
    let unreadable = |why: String| Plugins::Unreadable(why);
    let mut outer = None;
    let mut entries: Vec<Entry> = Vec::new();
    for line in lines {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if line[indent..].starts_with('\t') {
            return Err(unreadable("tab indentation".into()));
        }
        let content = &line[indent..];
        let outer = *outer.get_or_insert(indent);
        if indent == outer {
            if content.starts_with("- ") || content == "-" {
                return Err(Plugins::Invalid("`plugins` is a list, not a map".into()));
            }
            let (key, rest) = parse_key(content).map_err(unreadable)?;
            let rest = strip_comment(rest).trim();
            let mut entry = Entry {
                key,
                enabled: None,
                inner: None,
                inline: !rest.is_empty(),
            };
            if rest.starts_with('{') {
                entry.enabled = flow_enabled(rest).map_err(unreadable)?;
            } else if !rest.is_empty() {
                return Err(Plugins::Invalid(format!(
                    "the entry for {} is `{rest}`, not a map",
                    entry.key
                )));
            }
            entries.push(entry);
            continue;
        }
        let Some(entry) = entries.last_mut().filter(|_| indent > outer) else {
            return Err(unreadable(format!("unexpected indentation: {line:?}")));
        };
        if entry.inline {
            return Err(unreadable(format!("unexpected line: {line:?}")));
        }
        let inner = *entry.inner.get_or_insert(indent);
        if indent > inner {
            // The value of a key other than `enabled`, nested deeper.
            continue;
        }
        if indent < inner {
            return Err(unreadable(format!("unexpected indentation: {line:?}")));
        }
        let (key, rest) = parse_key(content).map_err(unreadable)?;
        if key == "enabled" {
            entry.enabled = Some(boolean(strip_comment(rest).trim()));
        }
    }
    let mut map = Vec::new();
    for e in entries {
        match e.enabled {
            Some(Ok(b)) => map.push((e.key, b)),
            Some(Err(v)) => {
                return Err(Plugins::Invalid(format!(
                    "the entry for {} has enabled: {v}, not true or false",
                    e.key
                )));
            }
            None => {
                return Err(Plugins::Invalid(format!(
                    "the entry for {} has no enabled value",
                    e.key
                )));
            }
        }
    }
    Ok(Plugins::Map(map))
}

/// `enabled` in a one-line flow map such as `{enabled: false}`. Only plain scalars.
fn flow_enabled(s: &str) -> Result<Option<Result<bool, String>>, String> {
    let inner = s
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .filter(|s| !s.contains(['{', '}', '[', ']', '"', '\'']))
        .ok_or_else(|| format!("can't read `{s}`"))?;
    let mut enabled = None;
    for pair in inner.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = pair
            .split_once(':')
            .ok_or_else(|| format!("can't read `{s}`"))?;
        if k.trim() == "enabled" {
            enabled = Some(boolean(v.trim()));
        }
    }
    Ok(enabled)
}

/// A serde_yaml boolean, or the text that isn't one.
fn boolean(v: &str) -> Result<bool, String> {
    match v {
        "true" | "True" | "TRUE" => Ok(true),
        "false" | "False" | "FALSE" => Ok(false),
        other => Err(other.to_string()),
    }
}

fn is_blank(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

/// The text before a ` #` comment.
fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &s[..i];
        }
    }
    s
}

/// A mapping key at the start of `s`, and the text after its `:`.
fn parse_key(s: &str) -> Result<(String, &str), String> {
    let (key, after) = if let Some(rest) = s.strip_prefix('\'') {
        single_quoted(rest)?
    } else if let Some(rest) = s.strip_prefix('"') {
        double_quoted(rest)?
    } else {
        if s.starts_with([
            '?', '&', '*', '!', '-', '{', '[', '|', '>', '%', '@', '`', ',',
        ]) {
            return Err(format!("can't read the key in {s:?}"));
        }
        let bytes = s.as_bytes();
        let colon = (0..bytes.len())
            .find(|&i| {
                bytes[i] == b':' && bytes.get(i + 1).is_none_or(|c| *c == b' ' || *c == b'\t')
            })
            .ok_or_else(|| format!("no key in {s:?}"))?;
        let key = s[..colon].trim_end();
        if key.is_empty() || key.contains(" #") {
            return Err(format!("no key in {s:?}"));
        }
        return Ok((key.to_string(), &s[colon + 1..]));
    };
    let after = after.trim_start_matches([' ', '\t']);
    match after.strip_prefix(':') {
        Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => Ok((key, rest)),
        _ => Err(format!("no key in {s:?}")),
    }
}

/// The rest of a single-quoted scalar (`''` is a quote), and the text after it.
fn single_quoted(s: &str) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\'' {
            if chars.peek().is_some_and(|(_, n)| *n == '\'') {
                chars.next();
                out.push('\'');
            } else {
                return Ok((out, &s[i + 1..]));
            }
        } else {
            out.push(c);
        }
    }
    Err("unterminated quoted key".into())
}

/// The rest of a double-quoted scalar with the common escapes, and the text after it.
fn double_quoted(s: &str) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\\' => match chars.next().map(|(_, e)| e) {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('/') => out.push('/'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(' ') => out.push(' '),
                other => return Err(format!("unsupported escape {other:?} in a quoted key")),
            },
            c => out.push(c),
        }
    }
    Err("unterminated quoted key".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, bool)]) -> Option<Plugins> {
        Some(Plugins::Map(
            entries.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        ))
    }

    #[test]
    fn reads_what_goose_writes() {
        let text = "\
GOOSE_PROVIDER: anthropic
extensions:
  developer:
    enabled: true
    name: developer
plugins:
  /home/u/.agents/plugins/guard:
    enabled: false
  /home/u/proj/.agents/plugins/fmt:
    enabled: true
GOOSE_MODE: auto
";
        assert_eq!(
            plugins(text),
            map(&[
                ("/home/u/.agents/plugins/guard", false),
                ("/home/u/proj/.agents/plugins/fmt", true),
            ])
        );
    }

    #[test]
    fn no_plugins_key() {
        assert_eq!(
            plugins("extensions:\n  plugins:\n    enabled: false\n"),
            None
        );
        assert_eq!(plugins(""), None);
    }

    #[test]
    fn quoted_keys_comments_and_flow_entries() {
        let text = "\
# goose config
plugins:   # seen plugins

  '/tmp/it''s here: x':
    # off for now
    enabled: False   # comment
  \"/a b/\\\"q\\\"\": {enabled: true}
  /plain/key: { enabled: FALSE, note: x }
  /other:
    note:
      deep: 1
    enabled: true
";
        assert_eq!(
            plugins(text),
            map(&[
                ("/tmp/it's here: x", false),
                ("/a b/\"q\"", true),
                ("/plain/key", false),
                ("/other", true),
            ])
        );
    }

    #[test]
    fn empty_and_null_maps() {
        assert_eq!(plugins("plugins: {}\n"), map(&[]));
        assert_eq!(plugins("plugins: ~\n"), map(&[]));
        assert_eq!(plugins("plugins:\nother: 1\n"), map(&[]));
    }

    #[test]
    fn entries_goose_cant_read_invalidate_the_map() {
        let invalid = |text: &str| matches!(plugins(text), Some(Plugins::Invalid(_)));
        assert!(invalid(
            "plugins:\n  /a:\n    enabled: false\n  /b:\n    note: 1\n"
        ));
        assert!(invalid("plugins:\n  /a:\n    enabled: 'false'\n"));
        assert!(invalid("plugins:\n  /a:\n    enabled: no\n"));
        assert!(invalid("plugins:\n  /a: false\n"));
        assert!(invalid("plugins:\n  - /a\n"));
        assert!(invalid("plugins: 3\n"));
    }

    #[test]
    fn shapes_this_reader_does_not_guess() {
        let unreadable = |text: &str| matches!(plugins(text), Some(Plugins::Unreadable(_)));
        assert!(unreadable("plugins: {/a: {enabled: false}}\n"));
        assert!(unreadable("plugins: &p\n  /a:\n    enabled: false\n"));
        assert!(unreadable("plugins:\n  ? /a\n  : enabled: false\n"));
        assert!(unreadable(
            "plugins:\n    /a:\n      enabled: false\n  /b:\n"
        ));
        assert!(unreadable(
            "plugins:\n  /a:\n      enabled: false\n    x: 1\n"
        ));
        assert!(unreadable("plugins:\n\t/a:\n"));
    }
}
