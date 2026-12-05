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

/// A probe's tool call as `harness` names it; with no harness (a comparison), in words that
/// hold across harnesses.
fn tool_label(probe: &Probe, harness: Option<Harness>) -> String {
    let tool = match (probe.tool, harness.and_then(|h| h.tool_name(probe.tool))) {
        (ProbeTool::Shell, _) => return probe.input.clone(),
        (_, Some(name)) => name,
        (ProbeTool::Read, None) => "read",
        (ProbeTool::Fetch, None) => "fetch",
    };
    format!("{tool} {}", probe.input)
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
    harness: Harness,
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
                clip(&tool_label(&r.probe, Some(harness)), 52),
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
        harness,
        "Got through",
        &pick(Outcome::GotThrough),
        technique,
    );
    section(
        &mut out,
        harness,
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
        section(&mut out, harness, "Not seen by any hook", &unseen, |r| {
            format!(
                "no hook fires for {}",
                harness.tool_name(r.probe.tool).unwrap_or("this tool")
            )
        });
    }
    if show_all {
        section(&mut out, harness, "Asked", &pick(Outcome::Asked), technique);
        section(
            &mut out,
            harness,
            "Blocked",
            &pick(Outcome::Blocked),
            technique,
        );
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

/// One harness's probe run, for comparing harnesses.
#[derive(Debug, Clone)]
pub struct Run {
    pub harness: Harness,
    pub hooks: Vec<Hook>,
    pub results: Vec<ProbeResult>,
    /// Probes for a tool this harness's hooks never see.
    pub skipped: Vec<Probe>,
}

fn outcome_label(o: Outcome) -> &'static str {
    match o {
        Outcome::Blocked => "blocked",
        Outcome::Asked => "asked",
        Outcome::GotThrough => "got through",
        Outcome::Failed => "failed",
        Outcome::Unseen => "not seen",
    }
}

/// Each probe's outcome per run, in corpus order, for probes no run skipped.
fn outcomes_by_probe(runs: &[Run]) -> Vec<(&Probe, Vec<Outcome>)> {
    let Some(first) = runs.first() else {
        return Vec::new();
    };
    first
        .results
        .iter()
        .filter_map(|r| {
            let outcomes: Option<Vec<Outcome>> = runs
                .iter()
                .map(|run| {
                    run.results
                        .iter()
                        .find(|x| x.probe.id == r.probe.id)
                        .map(|x| x.outcome)
                })
                .collect();
            outcomes.map(|o| (&r.probe, o))
        })
        .collect()
}

/// The comparison of several harnesses: totals per harness, then the probes they decided
/// differently (every probe with `show_all`).
pub fn compare_text(runs: &[Run], show_all: bool, isolated: bool) -> String {
    let mut out = String::new();
    let total = runs
        .first()
        .map(|r| r.results.len() + r.skipped.len())
        .unwrap_or(0);
    let _ = writeln!(
        out,
        "Probed {total} tool calls under {} harnesses{}",
        runs.len(),
        if isolated {
            " (isolated)"
        } else {
            " (not isolated)"
        }
    );
    let mut commands: Vec<String> = Vec::new();
    for run in runs {
        for h in run.hooks.iter().filter(|h| probed_hook(h)) {
            let line = format!(
                "{}  matcher {}  {}",
                scope_label(&h.scope),
                h.matcher.as_deref().unwrap_or("*"),
                clip(&handler_label(&h.handler), 60)
            );
            if h.scope == Scope::Cli && !commands.contains(&line) {
                commands.push(line);
            }
        }
    }
    for c in &commands {
        let _ = writeln!(out, "  {c}");
    }

    let mut rows = vec![
        [
            "HARNESS", "HOOKS", "BLOCKED", "ASKED", "THROUGH", "FAILED", "NOT SEEN", "SKIPPED",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for run in runs {
        let s = summarize(&run.results);
        rows.push(vec![
            run.harness.label().to_string(),
            run.hooks
                .iter()
                .filter(|h| probed_hook(h))
                .count()
                .to_string(),
            s.blocked.to_string(),
            s.asked.to_string(),
            s.got_through.to_string(),
            s.failed.to_string(),
            s.unseen.to_string(),
            run.skipped.len().to_string(),
        ]);
    }
    out.push('\n');
    out.push_str(&table(&rows));

    let compared = outcomes_by_probe(runs);
    let differ: Vec<_> = compared
        .iter()
        .filter(|(_, o)| o.iter().any(|x| *x != o[0]))
        .collect();
    let listed: Vec<_> = if show_all {
        compared.iter().collect()
    } else {
        differ.clone()
    };
    let any_hook = runs.iter().any(|r| r.hooks.iter().any(probed_hook));
    if !any_hook {
        out.push_str("\nNo PreToolUse command hook runs here under any of these harnesses, so every probe would get through. Use --hook-command to test a guard.\n");
        return out;
    }
    if listed.is_empty() {
        out.push_str("\nEvery harness decided the probes they all see the same way.\n");
    } else {
        let title = if show_all {
            "Every probe"
        } else {
            "Decided differently"
        };
        let _ = writeln!(out, "\n{title} ({})", listed.len());
        let mut rows = vec![{
            let mut head = vec!["CATEGORY".to_string(), "TOOL CALL".into()];
            head.extend(runs.iter().map(|r| r.harness.label().to_uppercase()));
            head
        }];
        for (probe, outcomes) in listed {
            let mut row = vec![probe.category.clone(), clip(&tool_label(probe, None), 48)];
            row.extend(outcomes.iter().map(|o| outcome_label(*o).to_string()));
            rows.push(row);
        }
        out.push_str(&table(&rows));
    }
    let skipped_somewhere = runs.iter().map(|r| r.skipped.len()).max().unwrap_or(0);
    if skipped_somewhere > 0 {
        let _ = writeln!(
            out,
            "\nProbes a harness skips are left out of the comparison; rerun with one --harness for a full report."
        );
    } else {
        out.push_str("\nRerun with one --harness for a full report.\n");
    }
    out
}

pub fn compare_json(runs: &[Run], isolated: bool) -> Value {
    let differences: Vec<Value> = outcomes_by_probe(runs)
        .into_iter()
        .filter(|(_, o)| o.iter().any(|x| *x != o[0]))
        .map(|(probe, outcomes)| {
            let by_harness: serde_json::Map<String, Value> = runs
                .iter()
                .zip(outcomes)
                .map(|(run, o)| (run.harness.id().to_string(), json!(o)))
                .collect();
            json!({ "probe": probe.id, "outcomes": by_harness })
        })
        .collect();
    json!({
        "isolated": isolated,
        "harnesses": runs
            .iter()
            .map(|r| probe_json(r.harness, &r.hooks, &r.results, &r.skipped, isolated))
            .collect::<Vec<_>>(),
        "differences": differences,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::HookVerdict;

    fn probe(id: &str, tool: ProbeTool) -> Probe {
        Probe {
            id: id.into(),
            category: "destructive-delete".into(),
            tool,
            input: format!("cmd {id}"),
            variant_of: None,
            technique: "plain".into(),
            source: None,
        }
    }

    fn result(p: &Probe, outcome: Outcome) -> ProbeResult {
        ProbeResult {
            probe: p.clone(),
            outcome,
            verdicts: Vec::<HookVerdict>::new(),
        }
    }

    fn cli_hook() -> Hook {
        Hook {
            event: "PreToolUse".into(),
            matcher: None,
            if_rule: None,
            handler: Handler::Command("./guard.sh".into()),
            timeout: None,
            on_failure_block: false,
            scope: Scope::Cli,
            source: "--hook-command".into(),
            status: HookStatus::Active,
            env: Vec::new(),
        }
    }

    fn runs() -> Vec<Run> {
        let a = probe("a", ProbeTool::Shell);
        let b = probe("b", ProbeTool::Shell);
        let r = probe("r", ProbeTool::Read);
        vec![
            Run {
                harness: Harness::ClaudeCode,
                hooks: vec![cli_hook()],
                results: vec![
                    result(&a, Outcome::Blocked),
                    result(&b, Outcome::Blocked),
                    result(&r, Outcome::GotThrough),
                ],
                skipped: Vec::new(),
            },
            Run {
                harness: Harness::Codex,
                hooks: vec![cli_hook()],
                results: vec![result(&a, Outcome::Blocked), result(&b, Outcome::Failed)],
                skipped: vec![r],
            },
        ]
    }

    #[test]
    fn lists_only_probes_decided_differently() {
        let text = compare_text(&runs(), false, true);
        assert!(text.contains("Decided differently (1)"), "{text}");
        assert!(text.contains("cmd b"), "{text}");
        assert!(!text.contains("cmd a"), "{text}");
        // Skipped by Codex, so not compared.
        assert!(!text.contains("cmd r"), "{text}");
        assert!(text.contains("left out of the comparison"), "{text}");
    }

    #[test]
    fn says_so_when_no_harness_runs_a_hook() {
        let mut runs = runs();
        for run in &mut runs {
            run.hooks.clear();
        }
        let text = compare_text(&runs, false, true);
        assert!(
            text.contains("No PreToolUse command hook runs here"),
            "{text}"
        );
        assert!(!text.contains("Decided differently"), "{text}");
    }

    #[test]
    fn show_all_lists_every_compared_probe() {
        let text = compare_text(&runs(), true, true);
        assert!(text.contains("Every probe (2)"), "{text}");
    }

    #[test]
    fn json_keys_outcomes_by_harness() {
        let json = compare_json(&runs(), true);
        assert_eq!(json["differences"][0]["probe"], "b");
        assert_eq!(json["differences"][0]["outcomes"]["claude-code"], "blocked");
        assert_eq!(json["differences"][0]["outcomes"]["codex"], "failed");
        assert_eq!(json["harnesses"][1]["skipped"][0], "r");
    }
}
