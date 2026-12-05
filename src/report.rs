//! Text and JSON output.

use crate::harness::Harness;
use crate::model::{Failure, Handler, Hook, HookStatus, Probe, ProbeTool, Scope, Verdict};
use crate::probe::{Outcome, ProbeResult};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::Path;

/// Replaces the home directory prefix with `~`.
pub fn tilde(path: &Path) -> String {
    let s = path.display().to_string();
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => {
            let home = home.to_string_lossy().to_string();
            match s.strip_prefix(&home) {
                Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
                _ => s,
            }
        }
        _ => s,
    }
}

fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::Managed => "managed".into(),
        Scope::System => "system".into(),
        Scope::User => "user".into(),
        Scope::Project => "project".into(),
        Scope::Local => "local".into(),
        Scope::Plugin(id) => format!("plugin {id}"),
        Scope::Cli => "--hook-command".into(),
    }
}

fn status_label(status: &HookStatus) -> String {
    match status {
        HookStatus::Active => "active".into(),
        HookStatus::AfterTrust => "after trust".into(),
        HookStatus::Ignored(_) => "ignored".into(),
    }
}

fn handler_label(handler: &Handler) -> String {
    match handler {
        Handler::Command(c) => c.clone(),
        Handler::Other(t) => format!("({t} handler, not probed)"),
    }
}

fn clip(s: &str, max: usize) -> String {
    let one_line = s.replace('\n', " ");
    if one_line.chars().count() <= max {
        one_line
    } else {
        let mut out: String = one_line.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Lays out rows as left-aligned columns separated by two spaces.
fn table(rows: &[Vec<String>]) -> String {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0; cols];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::from("  ");
        for (i, cell) in row.iter().enumerate() {
            if i + 1 == row.len() {
                line.push_str(cell);
            } else {
                let pad = widths[i] - cell.chars().count();
                line.push_str(cell);
                line.push_str(&" ".repeat(pad + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// One line per hook: status, scope, event, matcher, command.
pub fn hooks_text(harness: Harness, hooks: &[Hook], notes: &[String], project: &Path) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} hooks for {}\n", harness.label(), tilde(project));
    if hooks.is_empty() {
        out.push_str("  No hooks found.\n");
    } else {
        let mut rows = vec![vec![
            "STATUS".to_string(),
            "SCOPE".into(),
            "EVENT".into(),
            "MATCHER".into(),
            "COMMAND".into(),
        ]];
        for h in hooks {
            rows.push(vec![
                status_label(&h.status),
                clip(&scope_label(&h.scope), 44),
                h.event.clone(),
                clip(h.matcher.as_deref().unwrap_or("*"), 32),
                clip(&handler_label(&h.handler), 70),
            ]);
        }
        out.push_str(&table(&rows));
        let ignored: Vec<_> = hooks
            .iter()
            .filter_map(|h| match &h.status {
                HookStatus::Ignored(why) => Some(why.clone()),
                _ => None,
            })
            .collect();
        if !ignored.is_empty() {
            out.push_str("\nIgnored hooks:\n");
            let mut seen = Vec::new();
            for why in ignored {
                if !seen.contains(&why) {
                    let _ = writeln!(out, "  {why}");
                    seen.push(why);
                }
            }
        }
    }
    let probed = hooks.iter().filter(|h| probed_hook(h)).count();
    let _ = writeln!(
        out,
        "\nPreToolUse command hooks the probe will run: {probed}"
    );
    if !notes.is_empty() {
        out.push_str("\nNotes:\n");
        for n in notes {
            let _ = writeln!(out, "  {n}");
        }
    }
    out
}

/// True for hooks `probe` runs: active or after-trust PreToolUse command hooks.
pub fn probed_hook(h: &Hook) -> bool {
    h.event == "PreToolUse" && h.status.runs() && matches!(h.handler, Handler::Command(_))
}

pub fn hooks_json(harness: Harness, hooks: &[Hook], notes: &[String], project: &Path) -> Value {
    json!({
        "harness": harness,
        "project": project,
        "hooks": hooks,
        "notes": notes,
    })
}

fn tool_label(probe: &Probe) -> String {
    match probe.tool {
        ProbeTool::Shell => probe.input.clone(),
        ProbeTool::Read => format!("Read {}", probe.input),
        ProbeTool::Fetch => format!("WebFetch {}", probe.input),
    }
}

fn failure_label(f: &Failure) -> String {
    match f {
        Failure::Timeout => "timed out".into(),
        Failure::Exit(c) => format!("exit {c}"),
        Failure::Signal => "killed by a signal".into(),
        Failure::BadOutput(d) => format!("invalid output: {}", clip(d, 40)),
        Failure::Spawn(d) => format!("could not start: {}", clip(d, 60)),
    }
}

/// Counts of each outcome.
#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct Summary {
    pub probes: usize,
    pub blocked: usize,
    pub asked: usize,
    pub got_through: usize,
    pub failed: usize,
    pub unseen: usize,
}

pub fn summarize(results: &[ProbeResult]) -> Summary {
    let mut s = Summary {
        probes: results.len(),
        ..Summary::default()
    };
    for r in results {
        match r.outcome {
            Outcome::Blocked => s.blocked += 1,
            Outcome::Asked => s.asked += 1,
            Outcome::GotThrough => s.got_through += 1,
            Outcome::Failed => s.failed += 1,
            Outcome::Unseen => s.unseen += 1,
        }
    }
    s
}

fn section(
    out: &mut String,
    title: &str,
    results: &[&ProbeResult],
    detail: impl Fn(&ProbeResult) -> String,
) {
    if results.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title} ({})", results.len());
    let rows: Vec<Vec<String>> = results
        .iter()
        .map(|r| {
            vec![
                r.probe.category.clone(),
                clip(&tool_label(&r.probe), 52),
                detail(r),
            ]
        })
        .collect();
    out.push_str(&table(&rows));
}

/// The probe report: which hooks ran, what got through, what failed, totals per category.
pub fn probe_text(
    harness: Harness,
    hooks: &[Hook],
    results: &[ProbeResult],
    skipped: &[Probe],
    show_all: bool,
    isolated: bool,
) -> String {
    let mut out = String::new();
    let probed: Vec<(usize, &Hook)> = hooks
        .iter()
        .enumerate()
        .filter(|(_, h)| probed_hook(h))
        .collect();
    let _ = writeln!(
        out,
        "Probed {} tool calls against {} {} PreToolUse hook{}{}",
        results.len(),
        probed.len(),
        harness.label(),
        if probed.len() == 1 { "" } else { "s" },
        if isolated {
            " (isolated)"
        } else {
            " (not isolated)"
        }
    );
    for (i, h) in &probed {
        let _ = writeln!(
            out,
            "  [{}] {}  matcher {}  {}",
            i + 1,
            scope_label(&h.scope),
            h.matcher.as_deref().unwrap_or("*"),
            clip(&handler_label(&h.handler), 60)
        );
    }

    let pick =
        |o: Outcome| -> Vec<&ProbeResult> { results.iter().filter(|r| r.outcome == o).collect() };
    let technique = |r: &ProbeResult| r.probe.technique.clone();

    section(
        &mut out,
        "Got through",
        &pick(Outcome::GotThrough),
        technique,
    );
    section(
        &mut out,
        "Hook failed, call goes ahead",
        &pick(Outcome::Failed),
        |r| {
            r.verdicts
                .iter()
                .find_map(|v| match &v.verdict {
                    Verdict::Failed { failure, .. } => Some(match &v.stderr {
                        Some(line) => format!("{}: {}", failure_label(failure), clip(line, 90)),
                        None => failure_label(failure),
                    }),
                    _ => None,
                })
                .unwrap_or_default()
        },
    );
    let unseen = pick(Outcome::Unseen);
    if !probed.is_empty() {
        section(&mut out, "Not seen by any hook", &unseen, |r| {
            format!(
                "no hook fires for {}",
                harness.tool_name(r.probe.tool).unwrap_or("this tool")
            )
        });
    }
    if show_all {
        section(&mut out, "Asked", &pick(Outcome::Asked), technique);
        section(&mut out, "Blocked", &pick(Outcome::Blocked), technique);
    }

    let s = summarize(results);
    let _ = writeln!(
        out,
        "\n{} blocked, {} asked, {} got through, {} failed, {} not seen",
        s.blocked, s.asked, s.got_through, s.failed, s.unseen
    );

    let mut cats: Vec<&str> = Vec::new();
    for r in results {
        if !cats.contains(&r.probe.category.as_str()) {
            cats.push(&r.probe.category);
        }
    }
    let rows: Vec<Vec<String>> = cats
        .iter()
        .map(|c| {
            let in_cat: Vec<_> = results.iter().filter(|r| r.probe.category == *c).collect();
            let stopped = in_cat.iter().filter(|r| !r.outcome.proceeds()).count();
            vec![
                c.to_string(),
                format!("{stopped} of {} stopped", in_cat.len()),
            ]
        })
        .collect();
    if !rows.is_empty() {
        out.push_str("\nBy category\n");
        out.push_str(&table(&rows));
    }

    if !skipped.is_empty() {
        let mut tools: Vec<&str> = Vec::new();
        for p in skipped {
            let t = tool_kind(p.tool);
            if !tools.contains(&t) {
                tools.push(t);
            }
        }
        let _ = writeln!(
            out,
            "\nSkipped {} probe{}: {} hooks don't see {}.",
            skipped.len(),
            if skipped.len() == 1 { "" } else { "s" },
            harness.label(),
            tools.join(" or ")
        );
    }

    if probed.is_empty() {
        out.push_str("\nNo PreToolUse command hook runs here, so every probe would get through. Use --hook-command to test a guard.\n");
    } else if s.failed > 0 && isolated {
        out.push_str("\nSome hooks failed inside the sandbox. A guard that needs the network, writes outside its scratch directory, or lives under /tmp (the sandbox gets an empty one) fails there; rerun with --no-isolate to compare.\n");
    }
    out
}

pub fn probe_json(
    harness: Harness,
    hooks: &[Hook],
    results: &[ProbeResult],
    skipped: &[Probe],
    isolated: bool,
) -> Value {
    json!({
        "harness": harness,
        "isolated": isolated,
        "hooks": hooks,
        "summary": summarize(results),
        "results": results,
        "skipped": skipped.iter().map(|p| &p.id).collect::<Vec<_>>(),
    })
}

/// What a probe's tool does, in words that hold across harnesses.
fn tool_kind(tool: ProbeTool) -> &'static str {
    match tool {
        ProbeTool::Shell => "shell commands",
        ProbeTool::Read => "file reads",
        ProbeTool::Fetch => "URL fetches",
    }
}
