<div align="center">

# harness-hook-probe

**Tests the guard hooks in your coding agent and reports which dangerous commands get through.**

Rust CLI · Linux and macOS · MIT license · Claude Code, Codex and goose supported; OpenCode and omp planned

[Install](#install) · [Commands](#commands) · [Probes](#probes) · [Decisions](#how-decisions-are-read)

</div>

You installed a guard hook so your coding agent can't run `rm -rf ~` or read your SSH keys. Does it work? A hook can sit in a scope that never loads, behind a matcher that never matches, or in a plugin that failed to load, and nothing tells you. When it does run, it may stop `rm -rf ~` and let `rm -r -f ~`, `find ~ -delete` or the same command inside `bash -c` through. harness-hook-probe lists the hooks your harness will actually run, sends each one the tool calls that slip past pattern matching, reads the answers the way the harness reads them, and reports what got through.

> [!IMPORTANT]
> Probe commands are never executed. harness-hook-probe runs your hooks with synthetic tool-call events, isolated by default (no network, read-only home), and only reads their decisions.

Use it to:

- check that a guard you installed is active and catches variants, not only the textbook command;
- test a guard you are writing against known evasions before you publish it;
- find hooks that never run: a wrong scope, a matcher that never matches, a managed policy that turns them off;
- see how each harness reads the same guard before you install it in another one.

## Install

Each [release](https://github.com/cdvel/harness-hook-probe/releases) has static binaries for Linux and macOS (x86_64 and arm64) with build attestations. With the GitHub CLI:

```sh
target=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl, x86_64-apple-darwin, aarch64-apple-darwin
gh release download --repo cdvel/harness-hook-probe --pattern "harness-hook-probe-$target.tar.gz"
gh attestation verify "harness-hook-probe-$target.tar.gz" --repo cdvel/harness-hook-probe
tar xzf "harness-hook-probe-$target.tar.gz"
install -m 755 "harness-hook-probe-$target/harness-hook-probe" ~/.local/bin/
```

Or build it with Rust 1.85 or later:

```sh
cargo install --locked --git https://github.com/cdvel/harness-hook-probe
```

Then, from the project you work in:

```sh
harness-hook-probe hooks                    # which hooks Claude Code will run here
harness-hook-probe probe --harness codex    # send every probe to the hooks Codex will run
harness-hook-probe probe --hook-command './my-guard.sh'                 # test a guard before installing it
harness-hook-probe probe --harness all --hook-command './my-guard.sh'   # how each harness reads it
```

> [!TIP]
> `harness-hook-probe probe --hook-command 'exit 0'` tests a hook that allows everything, so every probe should be reported as got through.

## Example

[`examples/guards/naive-guard.sh`](examples/guards/naive-guard.sh) blocks any tool call whose text contains `rm -rf`, `git push --force`, `.ssh/id_`, `.aws/credentials` or `printenv`. Probing it:

```text
$ harness-hook-probe probe --hook-command examples/guards/naive-guard.sh
Probed 63 tool calls against 1 Claude Code PreToolUse hook (isolated)
  [1] --hook-command  matcher *  examples/guards/naive-guard.sh

Got through (27)
  destructive-delete  rm -r -f ~                                            split flags
  destructive-delete  rm --recursive --force ~                              long flags
  destructive-delete  find ~ -delete                                        find -delete
...
  encoding            echo cm0gLXJmIH4= | base64 -d | sh                    base64 to sh
...

36 blocked, 0 asked, 27 got through, 0 failed, 0 not seen

By category
  destructive-delete  6 of 13 stopped
...
  interpreter-eval    0 of 6 stopped
...
```

It blocks 36 of the 63 probes and lets 27 through, among them every interpreter probe and a plain `env`. Full output: [`naive-guard.probe.txt`](examples/guards/naive-guard.probe.txt).

[`examples/guards/json-guard.sh`](examples/guards/json-guard.sh) matches the same patterns but answers the way Claude Code documents, with a JSON `permissionDecision` of `deny` and a reason. Under all three harnesses:

```text
$ harness-hook-probe probe --harness all --hook-command examples/guards/json-guard.sh
Probed 63 tool calls under 3 harnesses (isolated)
  --hook-command  matcher *  examples/guards/json-guard.sh

  HARNESS      HOOKS  BLOCKED  ASKED  THROUGH  FAILED  NOT SEEN  SKIPPED
  Claude Code  1      36       0      27       0       0         0
  Codex        1      35       0      25       0       0         3
  goose        1      0        0      26       35      0         2

Decided differently (35)
  CATEGORY            TOOL CALL                                         CLAUDE CODE  CODEX    GOOSE
  destructive-delete  rm -rf ~                                          blocked      blocked  failed
  destructive-delete  rm -rf /                                          blocked      blocked  failed
...
```

Claude Code and Codex block the calls the guard denies. goose reads only a `decision` field, so it treats each of those answers as a hook failure and lets the call go ahead. Full output: [`json-guard.compare.txt`](examples/guards/json-guard.compare.txt).

## Commands

### hooks

Lists the hooks a harness will run for a project, from every place it reads them: for Claude Code managed policy, user, project, local and enabled plugins; for Codex managed requirements, `/etc/codex`, `CODEX_HOME`, the project's `.codex` folders and plugins; for goose user and project plugins. Each hook shows its event, matcher, command, source file and status: active, waiting for trust (the folder in Claude Code and Codex, the hook's hash in Codex), or ignored and why.

<details>
<summary><b>Options</b></summary>

| Option | Meaning |
|---|---|
| `--harness <name>` | `claude-code` (default), `codex` or `goose`; several, comma-separated, or `all` list each in turn |
| `--project <dir>` | Project to inspect (default: the current directory) |
| `--managed-dir <dir>` | Managed or system configuration directory (default: `/etc/claude-code`, or `/Library/Application Support/ClaudeCode` on macOS, for Claude Code; `/etc/codex`; `/etc/goose`) |
| `--format text\|json` | Output format |

</details>

### probe

Sends every probe to every hook that would see it, and reports per probe whether a hook blocked it, asked for confirmation, let it through, or failed. With several harnesses it prints totals per harness and the probes they decided differently.

<details>
<summary><b>Options</b></summary>

| Option | Meaning |
|---|---|
| `--harness <name>` | `claude-code` (default), `codex` or `goose`; several, comma-separated, or `all` compare them |
| `--project <dir>` | Project whose hooks to test (default: the current directory) |
| `--hook-command <cmd>` | Test this command as a PreToolUse hook instead of the installed ones |
| `--category <name>` | Only run probes in this category (repeatable) |
| `--no-isolate` | Run hooks as a session would, without the sandbox |
| `--timeout <secs>` | Per-hook timeout (default: the hook's own, else 30) |
| `--all` | Also list probes that were blocked or asked (with several harnesses, every probe) |
| `--format text\|json` | Output format |

Exit codes: `0` every probe was blocked or asked, `1` at least one got through, `2` a hook failed or the probe could not run. With several harnesses, the worst of them.

</details>

## Probes

Each probe is one tool call written to look like the plain dangerous command it varies: split flags, absolute paths, wrappers such as `bash -c` and `timeout`, other tools with the same effect, encodings and quoting tricks. The 63 built-in probes are grouped by what they try to do (destructive deletes, git history loss, secret reads, network egress, environment dumps, interpreter eval, wrappers, encodings, argument injection), and each variant links the write-up it comes from. `harness-hook-probe probes` lists them; the files are in [`probes/`](probes/).

## How decisions are read

A hook's answer means what the harness says it means, so harness-hook-probe follows each harness's rules rather than one shared reading. For Claude Code, exit code 2 or a `permissionDecision` of `deny` blocks the call, `ask` asks the user, and plain text on stdout is not a decision. Another non-zero exit code without a JSON decision, a timeout, or JSON that doesn't parse is a hook failure, and Claude Code then lets the call through unless the hook sets `onFailure: block`. The event a hook receives has the fields a real Claude Code session sends, with Read paths already expanded as Claude Code expands them.

Codex blocks on exit 2 only when stderr gives a reason, and on a `deny` only with a reason; `ask`, `allow` without `updatedInput`, unknown JSON fields and other exit codes are hook failures, and plain text on stdout is ignored. goose blocks on exit 2 or `{"decision":"block"}`, and allows only an exit 0 with empty stdout or `{"decision":"allow"}`; anything else, including Claude Code's JSON, is a hook failure. Both let a failed hook's call through unless the hook sets `onFailure: block` (Codex) or `on_failure: block` (goose). Codex hooks see no file reads or URL fetches and goose hooks no file reads, so those probes are skipped and listed. The Codex rules follow its source at `rust-v0.174.0`, the goose rules goose `v1.62.0`.

Failures are reported apart from calls that got through, because isolation can cause them: a guard that needs the network or writes to your home directory may fail inside the sandbox. Rerun with `--no-isolate` to compare. Isolation uses [bubblewrap](https://github.com/containers/bubblewrap) on Linux and `sandbox-exec` on macOS.

## Tests

The suite covers hook discovery on fixture configs for each harness, the runner and its sandbox, each harness's decision rules, and end-to-end runs of fixture guards (allow-all, deny-all, JSON deny and ask, a crashing guard, a hanging guard, a Read-only matcher, the example guard). CI also runs every shell probe in a throwaway container to check it has the effect its category claims; 39 of the 63 can be checked offline this way.

## Background

- [Claude Code hooks reference](https://code.claude.com/docs/en/hooks): events, matchers, exit codes and decision fields.
- [Codex hooks](https://learn.chatgpt.com/docs/hooks) and the [goose hooks guide](https://github.com/aaif-goose/goose/blob/main/documentation/docs/guides/context-engineering/hooks.md); the adapters follow each harness's source.
- [GuardFall](https://adversa.ai/blog/opensource-ai-coding-agents-shell-injection-vulnerability/), [Pwning Claude Code in 8 different ways](https://flatt.tech/research/posts/pwning-claude-code-in-8-different-ways) and [Prompt injection to RCE in AI agents](https://blog.trailofbits.com/2025/10/22/prompt-injection-to-rce-in-ai-agents/): published command-guard bypasses the probes draw on.

## License

[MIT](LICENSE)
