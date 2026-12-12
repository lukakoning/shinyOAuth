# Running R during reviews

When launched from an audited shell, ordinary `Rscript` commands on PATH are
logged under its review label. Use the PATH command without an absolute path.
For explicit tool calls, use the `r-audit` MCP server's `run_r` tool. Set
`purpose` to the question the run should answer and pass the `review` label
if one was given. Cite the run IDs that support your findings.

Outside an audited shell, when MCP is unavailable, use
`node tools/r-audit/r-audit.mjs run --agent YOUR_AGENT` with `--code` or `--file`.
Pass `--purpose` and the same `--review` label.

For package tests, run `Rscript --vanilla tests/run-local.R` in the audited shell
or pass `tests/run-local.R` to the tool. The optional first
script argument is a test filter. See [R execution audit](tools/r-audit/README.md)
for examples and how to inspect a run.
