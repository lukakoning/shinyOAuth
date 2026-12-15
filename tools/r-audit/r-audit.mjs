import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  closeSync, createReadStream, existsSync, fstatSync, mkdirSync, openSync,
  readdirSync, readFileSync, readSync, renameSync, statSync, writeFileSync,
} from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { startShell } from "./start-shell.mjs";
import { childEnvironment, defaultAgent, explicitIds, identifier, identify, identityText } from "./identity.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const defaultTimeout = 300;
const maxTimeout = 1800;
const runIdPattern = /^\d{8}T\d{9}Z-[\da-f-]{36}$/;
const windows = process.platform === "win32";

const tool = {
  name: "run_r",
  description: "Run R in this checkout and log the exact entry script, stdout, stderr, and exit status. Include what you are checking in purpose.",
  inputSchema: {
    type: "object",
    properties: {
      code: { type: "string", description: "Inline R code. Supply either code or file." },
      file: { type: "string", description: "Path to an R script relative to cwd. A saved copy is executed." },
      args: { type: "array", items: { type: "string" }, description: "Arguments passed to the R script." },
      cwd: { type: "string", description: "Working directory relative to the checkout root. Defaults to the root." },
      review: { type: "string", description: "Shared review label, such as pr-42." },
      session_id: { type: "string", description: "Known agent session shared by the root and its workers. Omit for automatic detection." },
      thread_id: { type: "string", description: "Known calling thread or subagent ID. Omit for automatic detection." },
      parent_thread_id: { type: "string", description: "Calling thread's immediate parent, if known." },
      purpose: { type: "string", description: "What this run is intended to check." },
      timeout_seconds: { type: "integer", minimum: 1, maximum: maxTimeout, default: defaultTimeout },
    },
    additionalProperties: false,
  },
};

function writeJson(dir, filename, value) {
  const pending = join(dir, filename + ".tmp");
  writeFileSync(pending, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
  renameSync(pending, join(dir, filename));
}

function readJson(dir, filename) {
  try {
    return JSON.parse(readFileSync(join(dir, filename), "utf8"));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    return null;
  }
}

function auditDirectory() {
  const configured = readJson(root, ".r-audit.json");
  if (configured === null) return join(root, ".r-audit");
  const directory = configured.log_directory;
  if (typeof directory !== "string" || !isAbsolute(directory) || directory.trim() !== directory) {
    throw new Error("Set log_directory in .r-audit.json to an absolute path.");
  }
  return directory;
}

async function runR(input, attribution, signal, meta) {
  if (!input || typeof input !== "object" || Array.isArray(input) ||
      Object.keys(input).some(key => !Object.hasOwn(tool.inputSchema.properties, key))) {
    throw new Error("Provide an object with the run_r parameters.");
  }
  const { code, file, args = [], cwd = ".", review, purpose, timeout_seconds = defaultTimeout } = input;
  if ((code === undefined) === (file === undefined)) {
    throw new Error("Specify exactly one of code or file.");
  }
  for (const [key, value] of Object.entries({ code, file, cwd, review, purpose })) {
    if (value !== undefined && (typeof value !== "string" || !value.trim())) {
      throw new Error(key + " must be a non-empty string.");
    }
  }
  if (!Array.isArray(args) || args.some(arg => typeof arg !== "string" || arg.includes("\0"))) {
    throw new Error("args must be an array of strings without NUL characters.");
  }
  if (!Number.isInteger(timeout_seconds) || timeout_seconds < 1 || timeout_seconds > maxTimeout) {
    throw new Error("timeout_seconds must be an integer from 1 to " + maxTimeout + ".");
  }
  const workingDirectory = resolve(root, cwd);
  const originalFile = file === undefined ? null : resolve(workingDirectory, file);
  const source = originalFile === null ? code : readFileSync(originalFile);
  const flags = originalFile === null ? ["--vanilla", "--encoding=UTF-8"] : ["--vanilla"];
  return executeR({
    source,
    args,
    flags,
    cwd: workingDirectory,
    original_file: originalFile,
    interpreter: process.env.R_AUDIT_RSCRIPT || "Rscript",
    review: review ?? (process.env.R_AUDIT_REVIEW || null),
    purpose: purpose ?? null,
    timeout_seconds,
    ...attribution,
    ...identify(attribution.agent, explicitIds({
      session: input.session_id, thread: input.thread_id, "parent-thread": input.parent_thread_id,
    }), meta),
  }, signal);
}

async function intercept(args, signal) {
  const interpreter = process.env.R_AUDIT_RSCRIPT;
  const agent = defaultAgent();
  if (!interpreter || !isAbsolute(interpreter)) {
    throw new Error("Launch an audited shell to configure the real Rscript path.");
  }
  const cwd = process.cwd();
  const entry = args.findIndex(arg => arg === "-e" || !arg.startsWith("--"));
  const expressions = [];
  let originalFile = null;
  let source = null;
  let stdinScript = false;
  let inputError;
  if (args[entry] === "-e") {
    for (let index = entry; args[index] === "-e" && index + 1 < args.length; index += 2) {
      expressions.push(args[index + 1]);
    }
    source = expressions.join("\n") + "\n";
  } else if (args[entry] === "-") {
    source = readFileSync(0);
    stdinScript = true;
  } else if (entry !== -1) {
    originalFile = resolve(cwd, args[entry]);
    try {
      if (!statSync(originalFile).isFile()) throw new Error("The R entry path is not a regular file.");
      source = readFileSync(originalFile);
    } catch (error) {
      inputError = error.message;
    }
  }
  return executeR({
    source,
    args,
    cwd,
    original_file: originalFile,
    interpreter,
    liveOutput: true,
    stdinScript,
    timeout_seconds: null,
    agent,
    ...identify(agent),
    parent_run_id: identifier(process.env.R_AUDIT_PARENT_RUN_ID),
    via: "path",
    review: process.env.R_AUDIT_REVIEW || null,
    purpose: null,
    ...(inputError ? { input_error: inputError } : {}),
  }, signal);
}

async function executeR({ source, args, flags, liveOutput, stdinScript, ...metadata }, signal) {
  const { cwd, interpreter, timeout_seconds } = metadata;
  signal.throwIfAborted();
  const started = new Date();
  const id = started.toISOString().replace(/[-:.]/g, "") + "-" + randomUUID();
  const logRoot = auditDirectory();
  const directory = join(logRoot, id);
  const snapshot = join(directory, "input.R");
  const interpreterArgs = flags ? [...flags, snapshot, ...args] : args;
  mkdirSync(logRoot, { recursive: true, mode: 0o700 });
  mkdirSync(directory, { mode: 0o700 });
  if (source !== null) writeFileSync(snapshot, source, { mode: 0o600 });
  writeJson(directory, "run.json", {
    id,
    ...metadata,
    shell_id: identifier(process.env.R_AUDIT_SHELL_ID),
    started_at: started.toISOString(),
    interpreter_args: interpreterArgs,
  });

  const output = [];
  let stdin;
  let outcome;
  const t0 = performance.now();
  try {
    output.push(openSync(join(directory, "stdout.log"), "wx", 0o600));
    output.push(openSync(join(directory, "stderr.log"), "wx", 0o600));
    stdin = stdinScript ? openSync(snapshot, "r") : liveOutput ? "inherit" : "ignore";
    outcome = await new Promise(complete => {
      const child = spawn(interpreter, interpreterArgs, {
        cwd,
        env: childEnvironment({ ...metadata, id }),
        stdio: [stdin, ...(liveOutput ? ["pipe", "pipe"] : output)],
        windowsHide: true,
        detached: !windows,
      });
      let stopReason;
      let termination;
      const stop = (reason) => {
        if (stopReason || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
        stopReason = reason;
        termination = stopProcessTree(child);
      };
      const cancel = () => stop("cancelled");
      const timer = timeout_seconds === null ? null :
        setTimeout(() => stop("timed_out"), timeout_seconds * 1000);
      signal.addEventListener("abort", cancel, { once: true });
      const handleOutputError = error => {
        stop("runner_error");
        return error.message;
      };
      const transfers = liveOutput ? Promise.all([
        logAndForward(child.stdout, output[0], process.stdout).catch(handleOutputError),
        logAndForward(child.stderr, output[1], process.stderr).catch(handleOutputError),
      ]) : [];
      let spawnError;
      child.once("error", error => { spawnError = error.message; });
      child.once("close", async (exitCode, exitSignal) => {
        clearTimeout(timer);
        signal.removeEventListener("abort", cancel);
        const outputError = (await transfers).find(Boolean);
        const terminationError = await termination;
        const error = spawnError ?? outputError ?? terminationError;
        complete({
          status: error ? "runner_error" : stopReason ?? (exitCode === 0 ? "passed" : "failed"),
          exit_code: exitCode,
          signal: exitSignal,
          ...(error ? { error } : {}),
        });
      });
    });
  } catch (error) {
    outcome = { status: "runner_error", exit_code: null, error: error.message };
  } finally {
    for (const fd of output) closeSync(fd);
    if (typeof stdin === "number") closeSync(stdin);
  }

  const result = {
    ...outcome,
    finished_at: new Date().toISOString(),
    duration_ms: Math.round(performance.now() - t0),
  };
  writeJson(directory, "result.json", result);
  return { id, directory, ...result };
}

function logAndForward(source, log, destination) {
  return pipeline(source, async function* (chunks) {
    for await (const chunk of chunks) {
      writeFileSync(log, chunk);
      yield chunk;
    }
  }, destination, { end: false });
}

function stopProcessTree(child) {
  if (!windows) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch (error) {
      if (error.code !== "ESRCH") return error.message;
    }
    return;
  }
  // Rscript.exe launches Rterm.exe on Windows. End both, plus test workers.
  const taskkill = join(process.env.SystemRoot || "C:\\Windows", "System32", "taskkill.exe");
  return new Promise(complete => {
    execFile(taskkill, ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }, error => {
      if (error && child.exitCode === null && child.signalCode === null) {
        child.kill("SIGKILL");
        complete(error.message);
      } else {
        complete();
      }
    });
  });
}

function outputTail(dir, filename) {
  if (!existsSync(join(dir, filename))) return null;
  const fd = openSync(join(dir, filename), "r");
  try {
    const bytes = fstatSync(fd).size;
    const buffer = Buffer.alloc(Math.min(bytes, 8192));
    const length = readSync(fd, buffer, 0, buffer.length, bytes - buffer.length);
    return { text: buffer.toString("utf8", 0, length), bytes, truncated: bytes > length };
  } finally {
    closeSync(fd);
  }
}

async function serve(agent) {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const active = new Map();
  const session = randomUUID();
  let client;
  const send = (body) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...body }) + "\n");

  process.once("SIGINT", () => lines.close());
  process.once("SIGTERM", () => lines.close());
  lines.on("close", () => {
    for (const job of active.values()) job.abort();
  });

  for await (const line of lines) {
    let request;
    try {
      request = JSON.parse(line);
    } catch {
      send({ id: null, error: { code: -32700, message: "Invalid JSON" } });
      continue;
    }
    if (request?.jsonrpc !== "2.0" || typeof request.method !== "string") {
      send({ id: request?.id ?? null, error: { code: -32600, message: "Invalid request" } });
      continue;
    }
    const { id, method, params } = request;
    if (id === undefined) {
      if (method === "notifications/cancelled") active.get(params?.requestId)?.abort();
      continue;
    }

    switch (method) {
      case "initialize": {
        client = String(params?.clientInfo?.name ?? "mcp");
        const supported = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
        send({ id, result: {
          protocolVersion: supported.find(version => version === params?.protocolVersion) ?? supported[0],
          capabilities: { tools: {} },
          serverInfo: { name: "r-audit", version: "0.1.0" },
        } });
        break;
      }
      case "ping":
        send({ id, result: {} });
        break;
      case "tools/list":
        send({ id, result: { tools: [tool] } });
        break;
      case "tools/call": {
        if (params?.name !== tool.name) {
          send({ id, error: { code: -32602, message: "Unknown tool" } });
          break;
        }
        const controller = new AbortController();
        active.set(id, controller);
        const label = agent ?? process.env.R_AUDIT_AGENT ??
          (/copilot/i.test(client) ? "copilot-cli" : client ?? "mcp");
        const input = params.arguments ?? {};
        const reply = (value, failed) => {
          if (!controller.signal.aborted) {
            send({ id, result: { content: [{ type: "text", text: value }], isError: failed } });
          }
        };
        runR(input, { agent: label, client, session, via: "mcp" }, controller.signal, params._meta ?? {})
          .then(result => reply(JSON.stringify({
            ...result,
            stdout: outputTail(result.directory, "stdout.log"),
            stderr: outputTail(result.directory, "stderr.log"),
          }), result.status !== "passed"))
          .catch(error => reply(error.message, true))
          .finally(() => active.delete(id));
        break;
      }
      default:
        send({ id, error: { code: -32601, message: "Method not found" } });
    }
  }
}

async function printFile(path, destination) {
  if (!existsSync(path)) return;
  for await (const chunk of createReadStream(path)) {
    if (!destination.write(chunk)) await once(destination, "drain");
  }
}

const textOption = { type: "string" };
const contextOptions = {
  agent: textOption, review: textOption, session: textOption,
  thread: textOption, "parent-thread": textOption,
};
const help = `Usage from the repository root
  node tools/r-audit/r-audit.mjs shell --agent NAME [--review LABEL] [identity]
  node tools/r-audit/r-audit.mjs run [--agent NAME] [--review LABEL] [--purpose TEXT]
    [identity] (--code R_CODE | --file PATH) [--cwd PATH] [--timeout SECONDS] [-- SCRIPT_ARGS...]
  node tools/r-audit/r-audit.mjs history [--agent NAME] [--review LABEL] [identity]
  node tools/r-audit/r-audit.mjs sessions [--agent NAME] [--review LABEL] [identity]
  node tools/r-audit/r-audit.mjs link-codex ROLLOUT_DIRECTORY [--write]
  node tools/r-audit/r-audit.mjs show RUN_ID
  node tools/r-audit/r-audit.mjs location
  node tools/r-audit/r-audit.mjs serve [--agent NAME]

identity: [--session ID] [--thread ID] [--parent-thread ID]
Codex IDs are detected automatically when provided by the caller.`;

async function withInterrupts(run) {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  process.on("SIGINT", cancel);
  process.on("SIGTERM", cancel);
  try {
    return await run(controller.signal);
  } finally {
    process.removeListener("SIGINT", cancel);
    process.removeListener("SIGTERM", cancel);
  }
}

function finishCli(result) {
  if (result.error) console.error("[r-audit] " + result.error);
  process.exitCode = result.status === "timed_out" ? 124 :
    result.status === "cancelled" ? 130 : result.exit_code ?? 1;
}

// Earlier run.json files are immutable. Optional recovery adds a separate,
// narrowly scoped link, never a replacement for recorded caller metadata.
function readRun(dir) {
  const run = readJson(dir, "run.json");
  if (!run || run.session_id || run.thread_id || run.parent_thread_id ||
      run.agent !== "codex" || run.via !== "cli") return run;
  const link = readJson(dir, "codex-link.json");
  if (link?.run_id !== run.id || !identifier(link?.thread_id)) return run;
  return {
    ...run, identity_source: "codex-log",
    session_id: identifier(link.session_id), thread_id: link.thread_id,
    parent_thread_id: identifier(link.parent_thread_id),
  };
}

function listRuns(command, args) {
  const { values } = parseArgs({ args, options: contextOptions });
  const filters = { agent: values.agent, review: values.review, ...explicitIds(values) };
  const logRoot = auditDirectory();
  const ids = existsSync(logRoot) ? readdirSync(logRoot).filter(id => runIdPattern.test(id)) : [];
  const groups = new Map();
  let listed = 0;
  for (const id of ids.sort().reverse()) {
    const dir = join(logRoot, id);
    const run = readRun(dir);
    if (!run || Object.entries(filters).some(([k, v]) => v !== undefined && run[k] !== v)) continue;
    listed++;
    const agent = JSON.stringify(run.agent);
    if (command === "sessions") {
      const { session_id, thread_id, parent_thread_id } = run;
      const context = session_id || thread_id || parent_thread_id
        ? identityText({ session_id, thread_id, parent_thread_id })
        : identityText({ session: run.session, shell_id: run.shell_id });
      const key = agent + (context || " unattributed");
      const group = groups.get(key) ?? { count: 0, latest: id, recovered: 0 };
      group.count++;
      if (run.identity_source === "codex-log") group.recovered++;
      groups.set(key, group);
      continue;
    }
    const result = readJson(dir, "result.json");
    const review = run.review == null ? "" : " review=" + JSON.stringify(run.review);
    const purpose = run.purpose == null ? "" : " " + JSON.stringify(run.purpose);
    console.log(id + " " + (result?.status ?? "unfinished") + " " + agent + " " + run.via +
      identityText(run) + review + purpose);
  }
  for (const [key, { count, latest, recovered }] of groups) {
    console.log(key + " runs=" + count + (recovered ? " recovered=" + recovered : "") + " latest=" + latest);
  }
  if (!listed) console.log("No matching runs in " + logRoot);
}

async function main([command, ...args]) {
  switch (command) {
    case "shell": {
      const { values } = parseArgs({ args, options: contextOptions });
      if (!values.agent?.trim()) throw new Error("Specify --agent when starting an audited shell.");
      await startShell(values, auditDirectory(), fileURLToPath(import.meta.url));
      break;
    }
    case "intercept": {
      finishCli(await withInterrupts(signal => intercept(args, signal)));
      break;
    }
    case "run": {
      const { values, positionals } = parseArgs({
        args,
        allowPositionals: true,
        options: {
          code: { ...textOption, short: "e" },
          file: { ...textOption, short: "f" },
          ...contextOptions, purpose: textOption,
          cwd: textOption, timeout: textOption,
        },
      });
      const { agent = defaultAgent(), timeout, session, thread, "parent-thread": parent, ...input } = values;
      await withInterrupts(async signal => {
        const result = await runR({
          ...input,
          session_id: session, thread_id: thread, parent_thread_id: parent,
          args: positionals,
          timeout_seconds: timeout === undefined ? defaultTimeout : Number(timeout),
        }, { agent, via: "cli" }, signal);
        await printFile(join(result.directory, "stdout.log"), process.stdout);
        await printFile(join(result.directory, "stderr.log"), process.stderr);
        console.error("[r-audit] " + result.status + " " + result.id);
        finishCli(result);
      });
      break;
    }
    case "sessions":
    case "history":
      listRuns(command, args);
      break;
    case "link-codex": {
      const { values, positionals } = parseArgs({
        args, allowPositionals: true, options: { write: { type: "boolean" } },
      });
      if (positionals.length !== 1) throw new Error("Specify a directory of Codex rollout files.");
      const { linkCodex } = await import("./link-codex.mjs");
      await linkCodex(root, auditDirectory(), positionals[0], values.write);
      break;
    }
    case "show": {
      const [id] = args;
      if (args.length !== 1 || !runIdPattern.test(id)) throw new Error("Specify a run ID from history.");
      const dir = join(auditDirectory(), id);
      const run = readRun(dir);
      if (!run) throw new Error("Unknown run " + id);
      console.log(JSON.stringify({ ...run, result: readJson(dir, "result.json") }, null, 2));
      for (const name of ["input.R", "stdout.log", "stderr.log"]) {
        console.log("\n--- " + name + " ---");
        await printFile(join(dir, name), process.stdout);
      }
      break;
    }
    case "location":
      console.log(auditDirectory());
      break;
    case "serve": {
      const { values } = parseArgs({ args, options: { agent: textOption } });
      await serve(values.agent);
      break;
    }
    case undefined:
    case "--help":
    case "-h":
      console.log(help);
      break;
    default:
      throw new Error("Unknown command " + command + ". Use --help.");
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error("[r-audit] " + error.message);
  process.exitCode = 1;
});
