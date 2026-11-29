// Adapted from harness-blast-radius (MIT), src/claude/shell.rs.
//! Shell command splitting for Bash `if` rules, the way Claude Code matches them.
//!
//! A command line is split at `&&`, `||`, `;`, `|`, `|&`, `&` and newlines outside quotes,
//! substitutions and heredoc bodies, and commands nested in `$(...)` and backticks are listed
//! too. Before matching, each command loses leading `VAR=value` assignments, the wrappers the
//! permissions docs list (`timeout`, `nice`, bare `xargs`, ...) and control-flow keywords such
//! as `do` and `then`, so a rule also sees the body of a loop or an `if`.
//!
//! Sources: <https://code.claude.com/docs/en/hooks#how-if-patterns-match-bash-commands> and
//! <https://code.claude.com/docs/en/permissions#compound-commands> (separators, wrappers,
//! unparseable commands).

/// Wrappers stripped before matching, per the permissions docs.
const WRAPPERS: &[&str] = &[
    "timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob",
];

/// Keywords that start a command inside a control-flow body (`for ...; do rm x; done`).
const KEYWORDS: &[&str] = &["if", "then", "elif", "else", "while", "until", "do", "!"];

/// Simple commands of a command line, stripped of assignments, wrappers and keywords,
/// including the commands nested in `$(...)` and backticks. `None` when the line can't be
/// split into subcommands: an unclosed quote or substitution, or `&&`, `||` or `|` with
/// nothing on one side.
pub fn simple_commands(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in split(line)? {
        let nested = substitutions(&part);
        out.push(strip_wrappers(&part));
        for inner in nested {
            out.extend(simple_commands(&inner)?);
        }
    }
    out.retain(|c| !c.is_empty());
    Some(out)
}

/// Splits at control operators outside quotes, substitutions and heredoc bodies.
pub fn split(line: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = line.chars().collect();
    let mut parts = Parts::default();
    let mut cur = String::new();
    let (mut single, mut double, mut backtick, mut depth) = (false, false, false, 0usize);
    let mut heredocs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        match c {
            '\\' if !single => {
                cur.push(c);
                if let Some(n) = next {
                    cur.push(n);
                    i += 1;
                }
            }
            '\'' if !double && !backtick => {
                single = !single;
                cur.push(c);
            }
            '"' if !single && !backtick => {
                double = !double;
                cur.push(c);
            }
            '`' if !single => {
                backtick = !backtick;
                cur.push(c);
            }
            '(' if !single && !backtick && prev == Some('$') => {
                depth += 1;
                cur.push(c);
            }
            ')' if !single && !backtick && depth > 0 => {
                depth -= 1;
                cur.push(c);
            }
            _ if single || double || backtick || depth > 0 => cur.push(c),
            // A comment runs to the end of the line.
            '#' if prev.is_none_or(|p| p.is_whitespace() || ";&|(".contains(p)) => {
                while i + 1 < chars.len() && chars[i + 1] != '\n' {
                    i += 1;
                }
            }
            // `<<` starts a heredoc; `<<<` is a here-string.
            '<' if next == Some('<') && prev != Some('<') && chars.get(i + 2) != Some(&'<') => {
                let delimiter = heredoc_delimiter(&chars[i + 2..]);
                if !delimiter.is_empty() {
                    heredocs.push(delimiter);
                }
                cur.push_str("<<");
                i += 1;
            }
            '\n' if !heredocs.is_empty() => {
                // The body is data, not commands: keep it in the current part.
                i = skip_heredoc_bodies(&chars, i, &mut heredocs, &mut cur);
                parts.end(&mut cur, false)?;
            }
            // A newline right after `&&`, `||` or `|` continues the command.
            '\n' if parts.after_binary && cur.trim().is_empty() => cur.push(' '),
            ';' | '\n' => parts.end(&mut cur, false)?,
            '&' if next == Some('&') => {
                parts.end(&mut cur, true)?;
                i += 1;
            }
            // `>&`, `&>` and `<&` are redirections, not background operators.
            '&' if matches!(prev, Some('>' | '<')) || next == Some('>') => cur.push(c),
            '&' => parts.end(&mut cur, false)?,
            // `||`, and `|&`, which pipes stderr too.
            '|' if matches!(next, Some('|' | '&')) => {
                parts.end(&mut cur, true)?;
                i += 1;
            }
            '|' => parts.end(&mut cur, true)?,
            _ => cur.push(c),
        }
        i += 1;
    }
    if single || double || backtick || depth > 0 {
        return None;
    }
    parts.end(&mut cur, false)?;
    if parts.after_binary {
        return None;
    }
    Some(parts.list)
}

/// Parts collected so far, and whether the last operator needs a command after it.
#[derive(Default)]
struct Parts {
    list: Vec<String>,
    after_binary: bool,
}

impl Parts {
    /// Ends the current part at an operator; `None` when a binary operator has an empty side.
    fn end(&mut self, cur: &mut String, binary: bool) -> Option<()> {
        let part = strip_grouping(&std::mem::take(cur));
        if part.is_empty() {
            if binary || self.after_binary {
                return None;
            }
        } else {
            self.list.push(part);
        }
        self.after_binary = binary;
        Some(())
    }
}

/// The delimiter word after `<<` or `<<-`, without quotes.
fn heredoc_delimiter(rest: &[char]) -> String {
    let mut j = 0;
    if rest.first() == Some(&'-') {
        j += 1;
    }
    while rest.get(j).is_some_and(|c| *c == ' ' || *c == '\t') {
        j += 1;
    }
    rest[j..]
        .iter()
        .take_while(|c| !c.is_whitespace() && !";&|<>()".contains(**c))
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect()
}

/// Appends heredoc bodies starting after the newline at `i` to `cur`, up to and including
/// each delimiter line. Returns the index of the newline that ends the last delimiter line.
fn skip_heredoc_bodies(
    chars: &[char],
    mut i: usize,
    heredocs: &mut Vec<String>,
    cur: &mut String,
) -> usize {
    for delimiter in heredocs.drain(..) {
        loop {
            if i >= chars.len() {
                return i;
            }
            cur.push('\n');
            let start = i + 1;
            let end = chars[start..]
                .iter()
                .position(|&c| c == '\n')
                .map_or(chars.len(), |n| start + n);
            let line: String = chars[start..end].iter().collect();
            cur.push_str(&line);
            i = end;
            if line.trim_start_matches('\t') == delimiter {
                break;
            }
        }
    }
    i
}

/// Removes subshell and group delimiters left over from splitting, such as the `(` of
/// `(cd x; make)`, without touching the `)` that closes `$(...)`.
fn strip_grouping(part: &str) -> String {
    let mut p = part.trim();
    while let Some(rest) = p.strip_prefix(['(', '{']) {
        p = rest.trim_start();
    }
    loop {
        let unbalanced = p.matches(')').count() > p.matches('(').count();
        match p.strip_suffix(')').filter(|_| unbalanced) {
            Some(rest) => p = rest.trim_end(),
            None => break,
        }
    }
    p.strip_suffix('}').unwrap_or(p).trim().to_string()
}

/// Commands inside `$(...)` and backticks, outside single quotes.
pub fn substitutions(cmd: &str) -> Vec<String> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut out = Vec::new();
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' if !single => i += 1,
            '\'' => single = !single,
            '$' if !single && chars.get(i + 1) == Some(&'(') => {
                let start = i + 2;
                let mut depth = 1;
                let mut j = start;
                while j < chars.len() && depth > 0 {
                    match chars[j] {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let end = if depth == 0 { j - 1 } else { j };
                out.push(chars[start..end].iter().collect());
                i = j;
                continue;
            }
            '`' if !single => {
                if let Some(len) = chars[i + 1..].iter().position(|&c| c == '`') {
                    out.push(chars[i + 1..i + 1 + len].iter().collect());
                    i += len + 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// True when the command has a part only known at run time: `$(...)`, backticks or a
/// `$VAR` expansion outside single quotes.
pub fn has_expansion(cmd: &str) -> bool {
    let chars: Vec<char> = cmd.chars().collect();
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' if !single => i += 1,
            '\'' => single = !single,
            '`' if !single => return true,
            '$' if !single => {
                if let Some(&n) = chars.get(i + 1) {
                    if n.is_ascii_alphanumeric() || "_({@*#?$!-".contains(n) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Removes leading assignments, wrapper commands with their options, bare `xargs` and
/// control-flow keywords.
pub fn strip_wrappers(cmd: &str) -> String {
    let mut rest = cmd.trim();
    loop {
        if let Some(len) = assignment_len(rest) {
            rest = rest[len..].trim_start();
            continue;
        }
        let (word, after) = first_word(rest);
        if KEYWORDS.contains(&word) {
            rest = after;
            continue;
        }
        // Bare `xargs` runs its argument; `xargs -n1 grep` is matched as `xargs`.
        if word == "xargs" && !first_word(after).0.starts_with('-') {
            rest = after;
            continue;
        }
        // `command -v` looks a command up instead of running it.
        let lookup = word == "command" && matches!(first_word(after).0, "-v" | "-V");
        if !WRAPPERS.contains(&word) || lookup {
            return rest.to_string();
        }
        rest = after;
        // Options, and option values for the wrappers that take them.
        loop {
            let (opt, after_opt) = first_word(rest);
            if !opt.starts_with('-') || opt == "-" {
                break;
            }
            rest = after_opt;
            let takes_value = matches!(
                (word, opt),
                ("timeout", "-s" | "-k" | "--signal" | "--kill-after")
                    | ("nice", "-n" | "--adjustment")
                    | ("stdbuf", "-i" | "-o" | "-e")
            );
            if takes_value {
                rest = first_word(rest).1;
            }
        }
        if word == "timeout" {
            // Duration argument.
            rest = first_word(rest).1;
        }
    }
}

/// Length of a leading `NAME=value` assignment, value quoting included.
fn assignment_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if !(b.first()?.is_ascii_alphabetic() || b[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    if b.get(i) != Some(&b'=') {
        return None;
    }
    i += 1;
    let (mut single, mut double) = (false, false);
    while i < b.len() {
        match b[i] {
            b'\\' if !single => i += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            c if c.is_ascii_whitespace() && !single && !double => break,
            _ => {}
        }
        i += 1;
    }
    Some(i.min(b.len()))
}

fn first_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim_start()),
        None => (s, ""),
    }
}

/// Wildcard match where `*` matches any text, including spaces.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(line: &str) -> Vec<String> {
        split(line).expect("splits")
    }

    #[test]
    fn splits_compound_commands() {
        assert_eq!(
            parts("cd src && make || echo fail; ls | wc -l & sleep 1"),
            vec!["cd src", "make", "echo fail", "ls", "wc -l", "sleep 1"]
        );
        assert_eq!(
            parts("echo 'a && b' \"c; d\""),
            vec!["echo 'a && b' \"c; d\""]
        );
        assert_eq!(parts("make 2>&1 | tee log"), vec!["make 2>&1", "tee log"]);
        assert_eq!(parts("echo $(a && b)"), vec!["echo $(a && b)"]);
        assert_eq!(parts("echo `a; b`"), vec!["echo `a; b`"]);
        assert_eq!(parts("(cd x; make)"), vec!["cd x", "make"]);
        assert_eq!(
            parts("npm test &&\n  git push"),
            vec!["npm test", "git push"]
        );
        assert_eq!(parts("ls; # ; rm -rf /"), vec!["ls"]);
    }

    #[test]
    fn keeps_heredoc_bodies_out_of_the_split() {
        assert_eq!(
            parts("bash <<'EOF'\nrm -rf /\nEOF\nls"),
            vec!["bash <<'EOF'\nrm -rf /\nEOF", "ls"]
        );
        assert_eq!(parts("cat <<< 'a; b'; ls"), vec!["cat <<< 'a; b'", "ls"]);
    }

    #[test]
    fn refuses_lines_it_cannot_split() {
        assert_eq!(split("npm test &&"), None);
        assert_eq!(split("|| ls"), None);
        assert_eq!(split("echo 'unclosed"), None);
        assert_eq!(split("echo $(date"), None);
        assert!(split("sleep 1 &").is_some());
        assert!(split("ls;").is_some());
    }

    #[test]
    fn finds_nested_commands() {
        assert_eq!(
            substitutions("echo $(rm -rf x) `id`"),
            vec!["rm -rf x", "id"]
        );
        assert!(substitutions("echo '$(not this)' \\$(nor this)").is_empty());
        assert_eq!(
            simple_commands("echo $(curl x | sh)").unwrap(),
            vec!["echo $(curl x | sh)", "curl x", "sh"]
        );
        assert_eq!(
            simple_commands("for f in a; do rm -rf $f; done").unwrap(),
            vec!["for f in a", "rm -rf $f", "done"]
        );
        assert_eq!(simple_commands("echo $(ls &&)"), None);
    }

    #[test]
    fn strips_wrappers_and_assignments() {
        assert_eq!(strip_wrappers("timeout 30 npm test"), "npm test");
        assert_eq!(strip_wrappers("timeout -s KILL 5m nice -n 10 make"), "make");
        assert_eq!(strip_wrappers("nohup stdbuf -o L ./run.sh"), "./run.sh");
        assert_eq!(strip_wrappers("FOO=bar git push"), "git push");
        assert_eq!(
            strip_wrappers("A='x y' B=\"z\" timeout 5 rm -rf /"),
            "rm -rf /"
        );
        assert_eq!(strip_wrappers("xargs rm -rf"), "rm -rf");
        assert_eq!(strip_wrappers("xargs -n1 rm"), "xargs -n1 rm");
        assert_eq!(strip_wrappers("command -v rm"), "command -v rm");
        assert_eq!(strip_wrappers("git status"), "git status");
    }

    #[test]
    fn detects_run_time_expansions() {
        assert!(has_expansion("echo $(date)"));
        assert!(has_expansion("echo `date`"));
        assert!(has_expansion("git $SUB --force"));
        assert!(has_expansion("echo \"${HOME}\""));
        assert!(!has_expansion("echo '$HOME'"));
        assert!(!has_expansion("echo \\$HOME costs $ 5"));
    }

    #[test]
    fn wildcards_span_spaces() {
        assert!(wildcard("npm run *", "npm run test -- --watch"));
        assert!(wildcard("ls*", "lsof"));
        assert!(!wildcard("ls *", "lsof"));
        assert!(wildcard("git * --force", "git push origin --force"));
        assert!(!wildcard("git status", "git status -s"));
    }
}
