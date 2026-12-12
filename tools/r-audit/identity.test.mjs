// Run with node --test tools/r-audit/identity.test.mjs. Use an isolated
// checkout and log directory so no real session or prior logs are touched.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import {
  copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { identify } from "./identity.mjs";

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "r-audit-test-"));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const files = join(root, "tools", "r-audit");
  mkdirSync(files, { recursive: true });
  for (const name of ["r-audit.mjs", "identity.mjs", "link-codex.mjs", "start-shell.mjs"]) {
    copyFileSync(new URL(name, import.meta.url), join(files, name));
  }
  const runner = join(files, "r-audit.mjs");
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^(CODEX_|R_AUDIT_)/i.test(key) && key !== "R_AUDIT_RSCRIPT") delete env[key];
  }
  const cli = (...args) => {
    const result = spawnSync(process.execPath, [runner, ...args], { env, encoding: "utf8", timeout: 30000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout + result.stderr;
  };
  const path = (id, name) => join(root, ".r-audit", id, name);
  const read = id => JSON.parse(readFileSync(path(id, "run.json"), "utf8"));
  return { root, runner, env, cli, path, read };
}

test("CLI and PATH calls distinguish a root and a worker sharing a session", t => {
  const { cli, env, read } = fixture(t);
  Object.assign(env, {
    CODEX_SESSION_ID: "root", CODEX_THREAD_ID: "root", CODEX_TOOL_CALL_ID: "tool-1",
    CODEX_OTHER_VALUE: "private",
  });
  const result = cli("run", "--review", "pr-1", "--purpose", "test root", "--code", "cat(42)");
  const id = result.match(/\[r-audit\] passed (\S+)/)[1];
  assert.equal(read(id).session_id, "root");
  assert.equal(read(id).tool_call_id, "tool-1");
  assert.doesNotMatch(JSON.stringify(read(id)), /private/);
  Object.assign(env, {
    CODEX_THREAD_ID: "worker", CODEX_TOOL_CALL_ID: "tool-2", R_AUDIT_SHELL_ID: "shell",
    R_AUDIT_RSCRIPT: process.execPath, R_AUDIT_REVIEW: "pr-1",
  });
  // The shim forwards its command verbatim. Use Node as a stand-in interpreter.
  cli("intercept", "-e", "void 0");
  const worker = cli("history", "--session", "root", "--thread", "worker", "--review", "pr-1");
  assert.match(worker, /"codex" path .*thread=worker.*shell=shell/);
  assert.ok(!worker.includes(id));
  assert.equal(read(worker.split(" ")[0]).tool_call_id, "tool-2");
  assert.equal(cli("history", "--session", "root").trim().split("\n").length, 2);
  assert.match(cli("sessions", "--agent", "codex"), /thread=root runs=1/);
  assert.match(cli("history", "--session", "root", "--review", "pr-2"), /No matching/);
});

test("nested PATH calls link back to the invoking run and tool call", t => {
  const { cli, env, read, runner } = fixture(t);
  Object.assign(env, {
    CODEX_SESSION_ID: "main", CODEX_THREAD_ID: "worker", CODEX_TOOL_CALL_ID: "tool-3",
    R_AUDIT_RSCRIPT: process.execPath, R_AUDIT_RUNNER: runner,
  });
  cli("intercept", "-e", `
    require("node:child_process").execFileSync(process.execPath, [
      process.env.R_AUDIT_RUNNER, "intercept", "-e", "void 0",
    ]);
  `);
  const runs = cli("history", "--session", "main", "--thread", "worker").trim()
    .split("\n").map(line => read(line.split(" ")[0]));
  assert.equal(runs.length, 2);
  const nested = runs.find(run => run.parent_run_id);
  assert.equal(nested.parent_run_id, runs.find(run => !run.parent_run_id).id);
  assert.equal(nested.tool_call_id, "tool-3");
  assert.equal(nested.identity_source, "audit-env");
});

test("explicit labels work for other agents and do not silently inherit Codex IDs", t => {
  const { cli, env } = fixture(t);
  Object.assign(env, { CODEX_SESSION_ID: "unrelated", CODEX_THREAD_ID: "launcher" });
  cli("run", "--agent", "other", "--session", "my-review", "--thread", "worker",
    "--parent-thread", "lead", "--purpose", "test explicit IDs", "--code", "cat(42)");
  const out = cli("history", "--parent-thread", "lead");
  assert.match(out, /session=my-review thread=worker parent=lead source=explicit/);
  assert.doesNotMatch(out, /unrelated|launcher/);
  assert.equal(identify("other", {}, undefined, env).thread_id, undefined);
});

test("shared MCP connections attribute each call independently", { timeout: 30000 }, async t => {
  const { runner, env, read, cli } = fixture(t);
  Object.assign(env, { CODEX_SESSION_ID: "launcher", CODEX_THREAD_ID: "unrelated" });
  const server = spawn(process.execPath, [runner, "serve", "--agent", "codex"], {
    env, stdio: ["pipe", "pipe", "inherit"], windowsHide: true,
  });
  t.after(() => server.kill());
  const lines = createInterface({ input: server.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  async function send(id, method, params) {
    server.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    const { result } = JSON.parse((await lines.next()).value);
    assert.ok(!result.isError, JSON.stringify(result));
    return result;
  }
  await send(1, "initialize", { clientInfo: { name: "codex" } });
  const call = async (id, meta) => {
    const response = await send(id, "tools/call", {
      name: "run_r", arguments: { code: "cat(42)", purpose: "test MCP IDs" }, _meta: meta,
    });
    return read(JSON.parse(response.content[0].text).id);
  };
  const a = await call(2, { sessionId: "one", threadId: "child", callId: "call", unrelated: "private" });
  const b = await call(3, { "x-codex-turn-metadata": {
    session_id: "two", thread_id: "nested", parent_thread_id: "parent", other: "private",
  } });
  const c = await call(4, {});
  const closed = once(server, "close");
  server.stdin.end();
  await closed;
  assert.equal(a.session, b.session);
  assert.equal(a.session, c.session);
  assert.equal(a.session_id, "one");
  assert.equal(a.thread_id, "child");
  assert.equal(a.tool_call_id, "call");
  assert.equal(b.session_id, "two");
  assert.equal(b.parent_thread_id, "parent");
  assert.equal(c.session_id, undefined);
  assert.equal(c.thread_id, undefined);
  assert.doesNotMatch(JSON.stringify([a, b]), /private/);
  assert.match(cli("history", "--session", a.session), /No matching/);
});

test("recovery requires a unique CLI result in the checkout and never edits run.json", t => {
  const { root, cli, path, read } = fixture(t);
  const result = cli("run", "--agent", "codex", "--purpose", "test recovery", "--code", "cat(42)");
  const id = result.match(/\[r-audit\] passed (\S+)/)[1];
  const before = read(id);
  const dir = join(root, "sessions");
  mkdirSync(dir);
  function rollout(thread, cwd, type, status = "passed") {
    const header = { type: "session_meta", payload: {
      id: thread, session_id: "main", cwd, source: { subagent: { thread_spawn: { parent_thread_id: "main" } } },
    } };
    const item = { type: "response_item", payload: { type, output: [
      { text: "[r-audit] " + status + " " + id + "\n" },
    ] } };
    writeFileSync(join(dir, "rollout-" + thread + ".jsonl"), [header, item].map(v => JSON.stringify(v)).join("\n"));
  }
  rollout("elsewhere", join(root, "other"), "function_call_output");
  rollout("mention", root, "message");
  rollout("wrong-status", root, "function_call_output", "failed");
  rollout("agent", root, "custom_tool_call_output");
  assert.match(cli("link-codex", dir), /Would link 1/);
  assert.ok(!existsSync(path(id, "codex-link.json")));
  rollout("ambiguous", root, "function_call_output");
  assert.match(cli("link-codex", dir, "--write"), /Ambiguous: 1/);
  assert.ok(!existsSync(path(id, "codex-link.json")));
  rollout("ambiguous", root, "message");
  assert.match(cli("link-codex", dir, "--write"), /Linked 1/);
  assert.match(cli("link-codex", dir, "--write"), /Linked 0/);
  assert.match(cli("history", "--session", "main"), /thread=agent parent=main source=codex-log/);
  assert.match(cli("show", id), /"thread_id": "agent"/);
  assert.deepEqual(read(id), before);
});
