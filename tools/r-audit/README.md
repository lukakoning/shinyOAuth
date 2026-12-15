# R execution audit

Use R execution audit to see which R code a coding agent ran during a review
and what it returned. Start the agent in an audited shell to capture ordinary
`Rscript` invocations. The shell, MCP tool, and explicit CLI write to the same
log directory.

## Capture ordinary shell calls

Install Node.js 20 or newer and have `Rscript` on your PATH. Set
`R_AUDIT_RSCRIPT` to an absolute path if your agent's environment needs a
specific R installation.

```sh
node tools/r-audit/r-audit.mjs shell --agent codex --review pr-42
```

In the shell that opens, launch the agent as usual. Use `--agent claude-code`
or `--agent copilot-cli` for the other agents and reuse `pr-42` to group their
runs. Any child process that resolves `Rscript` from the inherited PATH goes
through the shim. On Windows this includes calls to `Rscript.exe`. The first
audited shell builds the Windows shim with the .NET Framework 4 compiler.
Type `exit` to return to your original shell.

The shim records `-e` expressions, reads from `Rscript -`, or a copy of the
named script before launch. It passes through the original arguments, working
directory, startup behavior, streams, and exit code. For a named script, R
runs the original path, so edits between capture and execution can affect
what R reads.

From within the audited shell, `Get-Command Rscript` on Windows or
`command -v Rscript` on macOS and Linux should show the `bin/` directory
inside your audit directory.
Already-running apps, absolute paths to an R installation, calls to `R`
itself, and processes that replace PATH can bypass the shim. For an IDE or
hosted agent outside that shell, use the MCP tool or the explicit CLI.

## Use the MCP tool

- **Codex** loads the server from `.codex/config.toml` in a trusted checkout.
  Start a new session from the repository root and check `/mcp`.
- **Claude Code and GitHub Copilot CLI** load the server from `.mcp.json`.
  Launch from the repository root, approve the project server when prompted,
  and check `/mcp`.
- **GitHub Copilot in VS Code** reads `.vscode/mcp.json` when you open the
  checkout as a workspace. Start `r-audit` using **MCP: List Servers**. This
  entry replaces the earlier `r-mcp-server` entry.

For example, ask an agent to use review label `pr-42` on every R run and cite
the run IDs that support its findings. A call to `run_r` could look like this.

```json
{
  "file": "tests/run-local.R",
  "args": ["exact-list-access"],
  "review": "pr-42",
  "purpose": "Check the package's exact list access rules"
}
```

For a quick check, supply `code` in place of `file`. Every call starts a fresh
`Rscript --vanilla` process. The default working directory is the checkout root.
The runner executes the saved copy of the input, so scripts that inspect their
own filename will see the path under the audit directory. The original path is recorded
in `run.json`. Set `timeout_seconds` for longer calls or use the CLI if your
agent's MCP timeout is shorter.

## Run and inspect checks from a terminal

```sh
node tools/r-audit/r-audit.mjs run --agent codex --review pr-42 --purpose "Check exact list access" --file tests/run-local.R -- exact-list-access
node tools/r-audit/r-audit.mjs history --review pr-42
node tools/r-audit/r-audit.mjs show RUN_ID
```

`history` also accepts `--agent`, alone or with `--review`. In each run directory,
`input.R` contains the captured entry script when available, `run.json` records
the agent, entry point, review label, working directory, and arguments, and `result.json` records the
exit status and duration. `stdout.log` and `stderr.log` retain the complete
captured streams. MCP replies show up to the last 8 KiB per stream. The CLI
prints both streams when R exits and returns the R exit code for completed runs.
If the runner was stopped abruptly, an `unfinished` entry may have partial
output.

Code sourced or spawned by an entry script can contribute output to its run.
Only the entry script is copied, and child calls to the PATH shim get their
own log entries. Hosted GitHub pull request reviews run outside this checkout.
The MCP server executes
with your local account's permissions. Keep the Git-ignored logs local because
inputs, arguments, or output can contain tokens and other secrets.

## Find runs by session or subagent

Start with `sessions` to see run counts and the latest run for each thread.
Use `history` to find the run you want, then `show` to inspect its code and logs.

```sh
node tools/r-audit/r-audit.mjs sessions --agent codex
node tools/r-audit/r-audit.mjs history --session SESSION_ID
node tools/r-audit/r-audit.mjs history --thread THREAD_ID
node tools/r-audit/r-audit.mjs history --parent-thread THREAD_ID
node tools/r-audit/r-audit.mjs show RUN_ID
```

In [Codex](https://github.com/openai/codex/blob/main/codex-rs/thread-store/src/types.rs),
a session groups the main conversation and its subagents. The thread ID
identifies the individual caller. Use `--parent-thread` to find direct
children when the caller supplied a parent ID. You can combine these filters
with `--review` and `--agent`.

The CLI and PATH shim read `CODEX_SESSION_ID`, `CODEX_THREAD_ID` and
`CODEX_TOOL_CALL_ID` when available. The MCP server reads IDs from each
[tool request](https://github.com/openai/codex/blob/main/codex-rs/core/src/mcp_tool_call.rs).
Restart an existing server to pick up changes. In `run.json`, look for
`session_id`, `thread_id`, `parent_thread_id` and `tool_call_id`. Missing
IDs stay unset. The older MCP field `session` identifies the server connection,
shown as `mcp_connection` in history. A shell also has its own `shell_id`.
When a script calls the PATH shim again, the child records `parent_run_id`.

If automatic detection is unavailable, supply the known IDs together using
`--session`, `--thread` and `--parent-thread` on `run` or `shell`, or the
corresponding `run_r` fields. Explicit IDs take precedence over automatic
detection. Shell overrides apply to every caller in that shell.

### Recover older Codex CLI runs

Recovery is optional. To preview matches, point the command at a local
directory containing Codex rollout files. For example, in PowerShell use

```powershell
node tools/r-audit/r-audit.mjs link-codex "$HOME/.codex/sessions/2026/12/12"
```

Add `--write` to save matches. The command reads only `rollout-*.jsonl`
files in that directory. It checks the workspace and looks for the exact
run ID and status in tool output. It skips runs already linked and results
found in multiple threads. A copied result can still mislead this check.
History marks these matches with `source=codex-log` and `sessions` counts
them as `recovered`.

Only IDs are saved in a separate `codex-link.json` beside each matching run.
The original logs stay unchanged. Delete that file to remove a mistaken link.
Ordinary runs and history queries never scan Codex transcripts.

To test attribution with temporary logs, run
`node --test tools/r-audit/identity.test.mjs`.

## Store logs on another drive

The default audit directory is `.r-audit/` inside the checkout. To put the logs
and compiled shim on a different drive, add a local `.r-audit.json` in the
repository root. For example, on Windows use an absolute path with forward
slashes.

```json
{
  "log_directory": "D:/r-audit/shinyOAuth"
}
```

The setting applies to all three entry points. Run
`node tools/r-audit/r-audit.mjs location` to print the configured directory.
Choose a separate directory for each checkout.

When the audit directory is outside the checkout, a sandboxed agent needs
write access to that directory. For example, start Codex from the audited
shell with `codex --add-dir D:/r-audit/shinyOAuth`. Claude Code and GitHub
Copilot CLI also accept `--add-dir` to grant access to a directory for the
session. [Codex CLI](https://learn.chatgpt.com/docs/cli/reference)
[Claude Code CLI](https://code.claude.com/docs/en/cli-reference)
[GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)

## Use it in another package

Copy `tools/r-audit/` at the same path in the other checkout, along with the
relevant client config entries and instructions in `AGENTS.md`. Add
`/.r-audit/` and `/.r-audit.json` to that repository's `.gitignore` and copy the developer-tool
exclusions from `.Rbuildignore` for the files you added. Replace the test
script example with the other package's test command.

## Client configuration references

- [Codex project configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)
- [Claude Code MCP project scope](https://code.claude.com/docs/en/mcp#project-scope)
- [GitHub Copilot CLI MCP configuration](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)
- [VS Code MCP configuration](https://code.visualstudio.com/docs/agent-customization/mcp-servers)
- [Rscript command-line syntax](https://stat.ethz.ch/R-manual/R-devel/library/utils/html/Rscript.html)
