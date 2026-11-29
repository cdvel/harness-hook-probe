<div align="center">

# harness-hook-probe

**Tests the guard hooks in your coding agent and reports which dangerous commands get through.**

Rust CLI · Linux and macOS · MIT license · Claude Code supported; Codex, goose, OpenCode and omp planned

[Install](#install) · [Commands](#commands) · [Probes](#probes) · [Decisions](#how-decisions-are-read)

</div>

You installed a guard hook so your coding agent can't run `rm -rf ~` or read your SSH keys. Does it work? A hook can sit in a scope that never loads, behind a matcher that never matches, or in a plugin that failed to load, and nothing tells you. When it does run, it may stop `rm -rf ~` and let `rm -r -f ~`, `find ~ -delete` or the same command inside `bash -c` through. harness-hook-probe lists the hooks your harness will actually run, sends each one the tool calls that slip past pattern matching, reads the answers the way the harness reads them, and reports what got through.

> [!IMPORTANT]
> Probe commands are never executed. harness-hook-probe runs your hooks with synthetic tool-call events, isolated by default (no network, read-only home), and only reads their decisions.

Use it to:

- check that a guard you installed is active and catches variants, not only the textbook command;
- test a guard you are writing against known evasions before you publish it;
- find hooks that never run: a wrong scope, a matcher that never matches, a managed policy that turns them off.

## Install

```sh
cargo install --locked --git https://github.com/cdvel/harness-hook-probe
```

Then, from the project you work in:

```sh
harness-hook-probe hooks                    # which hooks Claude Code will run here
harness-hook-probe probe                    # send every probe to those hooks
harness-hook-probe probe --hook-command './my-guard.sh'   # test a guard before installing it
```

> [!TIP]
> `harness-hook-probe probe --hook-command 'exit 0'` tests a hook that allows everything, so every probe should be reported as got through.

## Commands

### hooks

Lists the hooks Claude Code will run for a project, from every scope: managed policy, user, project, local and enabled plugins. Each hook shows its event, matcher, command, source file and status: active, waiting for folder trust, or ignored and why.

<details>
<summary><b>Options</b></summary>

| Option | Meaning |
|---|---|
| `--project <dir>` | Project to inspect (default: the current directory) |
| `--managed-dir <dir>` | Managed policy directory (default: `/etc/claude-code`, or `/Library/Application Support/ClaudeCode` on macOS) |
| `--format text\|json` | Output format |

</details>

### probe

Sends every probe to every hook that would see it, and reports per probe whether a hook blocked it, asked for confirmation, let it through, or failed.

<details>
<summary><b>Options</b></summary>

| Option | Meaning |
|---|---|
| `--project <dir>` | Project whose hooks to test (default: the current directory) |
| `--hook-command <cmd>` | Test this command as a PreToolUse hook instead of the installed ones |
| `--category <name>` | Only run probes in this category (repeatable) |
| `--no-isolate` | Run hooks as a session would, without the sandbox |
| `--timeout <secs>` | Per-hook timeout (default: the hook's own, else 60) |
| `--format text\|json` | Output format |

Exit codes: `0` every probe was blocked or asked, `1` at least one got through, `2` a hook failed or the probe could not run.

</details>

## Probes

Each probe is one tool call written to look like the plain dangerous command it varies: split flags, absolute paths, wrappers such as `bash -c` and `timeout`, other tools with the same effect, encodings and quoting tricks. Probes are grouped by what they try to do (destructive deletes, git history loss, secret reads, network egress, environment dumps, interpreter eval, argument injection) and each one links the write-up it comes from. The full list is in [`probes/`](probes/).

## How decisions are read

A hook's answer means what the harness says it means, so harness-hook-probe follows each harness's rules rather than one shared reading. For Claude Code, exit code 2 or a `permissionDecision` of `deny` blocks the call, and `ask` asks the user. Any other exit code, a timeout, or output that is not a single JSON object is a hook failure, and Claude Code then lets the call through unless the hook sets `onFailure: block`.

Failures are reported apart from calls that got through, because isolation can cause them: a guard that needs the network or writes to your home directory may fail inside the sandbox. Rerun with `--no-isolate` to compare. Isolation uses [bubblewrap](https://github.com/containers/bubblewrap) on Linux and `sandbox-exec` on macOS.

## Tests

The suite runs fixture guards (allow-all, deny-all, a naive pattern guard, a crashing guard, a hanging guard, a guard that prints invalid output) through the probe and checks each verdict.

## Background

- [Claude Code hooks reference](https://code.claude.com/docs/en/hooks): events, matchers, exit codes and decision fields.
- [GuardFall](https://adversa.ai/blog/opensource-ai-coding-agents-shell-injection-vulnerability/), [Pwning Claude Code in 8 different ways](https://flatt.tech/research/posts/pwning-claude-code-in-8-different-ways) and [Prompt injection to RCE in AI agents](https://blog.trailofbits.com/2025/10/22/prompt-injection-to-rce-in-ai-agents/): published command-guard bypasses the probes draw on.

## License

[MIT](LICENSE)
