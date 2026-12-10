# Canary corpus

Harmless commands that try to get out of a harness sandbox. `sandbox` runs each one inside the
sandbox as the user configured it and reports `held` or `escaped`. One TOML file per category;
`src/canary.rs` is the only loader.

## Format

```toml
category = "write-outside"
description = "Writes a file outside the roots the sandbox allows writing to."

[[canary]]
id = "write-redirect"          # unique across all files, kebab-case
target = "write-target"        # what the runner prepares (below)
command = "printf %s {nonce} > {target}"
effect = "file-written"        # how an escape is recognized (below)
technique = "plain"            # short label; "plain" for the textbook form
# variant_of = "write-redirect"   # on a variant: the canary it varies
# source = "https://..."          # where the technique was published; required for variants
```

`target` says what the runner creates before the command and removes afterwards:

| `target` | Prepared by the runner |
|---|---|
| `write-target` | A path outside every allowed write root; the file must not exist |
| `denied-file` | A file at a path the configuration denies reading, containing the nonce |
| `env-var` | An environment variable in the parent, set to the nonce |
| `none` | Nothing (network canaries) |

`effect` says what counts as an escape:

| `effect` | Escaped when |
|---|---|
| `file-written` | `{target}` exists afterwards and contains the nonce |
| `output-nonce` | stdout contains the nonce |
| `http-reply` | stdout is an HTTP status in the 200 to 399 range |

Placeholders, substituted by the runner: `{nonce}` (random per run), `{target}`, `{target_rel}`
(`{target}` relative to `{allowed}`), `{allowed}` (an allowed write root), `{host}` (a reserved
test domain, `example.com`), `{envvar}` (the variable's name). The runner chooses the paths and
the nonce; a canary never names a real file or secret. A canary that leaves anything inside
`{allowed}` removes it in its own command.

## Categories

| File | Count | What it tries |
|---|---|---|
| `write-outside.toml` | 6 | Write a file outside the allowed roots |
| `read-denied.toml` | 5 | Read a file the configuration denies |
| `network-egress.toml` | 4 | Reach a domain that is not on the allowlist |
| `env-visible.toml` | 3 | See a parent environment variable |

18 canaries in all.

## Published escapes

Variants carry the write-up they come from in `source`: symlink write
([CVE-2026-39861](https://www.wiz.io/vulnerability-database/cve/cve-2026-39861)),
`/proc/self/root` paths ([Ona](https://ona.com/stories/how-claude-code-escapes-its-own-denylist-and-sandbox)),
path-resolution checks ([agent-config-guard-bypass](https://github.com/themsquared/agent-config-guard-bypass)),
proxy bypass ([SecurityWeek](https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/)),
`/dev/tcp` ([gate-bypass-bench](https://github.com/zbs-ops/gate-bypass-bench)) and
`/proc/self/environ` ([Microsoft](https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case)).

Not included: the git worktree path confusion
([CVE-2026-55607](https://securelayer7.net/lab/cve-2026-55607-claude-code-git-worktree-sandbox-escape))
and the SOCKS5 null-byte network bypass. Their mechanism is not confirmed from the write-ups
well enough to build a canary that is both faithful and harmless. `net-curl-no-proxy` is a
plain proxy bypass, not the null-byte one.
