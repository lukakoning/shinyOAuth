// Optional, offline recovery for older CLI runs. Only look in the directory
// supplied by the user. Never copy transcript text into the audit log.
import { createReadStream, existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { createInterface } from "node:readline";
import { identifier } from "./identity.mjs";

const marker = /\[r-audit\] (passed|failed|cancelled|runner_error|timed_out) (\d{8}T\d{9}Z-[\da-f-]{36})(?![\da-f-])/g;

function caller(root, record) {
  const header = record?.payload;
  if (record?.type !== "session_meta" || !identifier(header?.id)) return;
  const roots = [header.cwd, ...(Array.isArray(header.runtime_workspace_roots) ? header.runtime_workspace_roots : [])];
  if (!roots.some(path => typeof path === "string" && path && relative(root, path) === "")) return;
  return {
    session_id: identifier(header.session_id),
    thread_id: header.id,
    parent_thread_id: identifier(header.source?.subagent?.thread_spawn?.parent_thread_id),
  };
}

async function collect(root, path, candidates) {
  const stream = createReadStream(path);
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  let identity;
  try {
    for await (const line of lines) {
      if (identity && !line.includes("[r-audit]")) continue;
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        if (!identity) return;
        continue; // An active transcript can end with a partial line.
      }
      if (!identity) {
        identity = caller(root, event);
        if (!identity) return;
        continue;
      }
      if (event?.type !== "response_item" ||
          !["function_call_output", "custom_tool_call_output"].includes(event.payload?.type)) continue;
      const output = event.payload.output;
      for (const part of Array.isArray(output) ? output : [output]) {
        const text = typeof part === "string" ? part : part?.text;
        if (typeof text !== "string") continue;
        for (const [, status, id] of text.matchAll(marker)) {
          const candidate = candidates.get(id);
          if (candidate?.status === status) candidate.matches.set(identity.thread_id, identity);
        }
      }
    }
  } finally {
    lines.close();
    stream.destroy();
  }
}

export async function linkCodex(root, logRoot, directory, write = false) {
  const candidates = new Map();
  const entries = existsSync(logRoot) ? readdirSync(logRoot, { withFileTypes: true }) : [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const dir = join(logRoot, entry.name);
    const target = join(dir, "codex-link.json");
    const result = join(dir, "result.json");
    const file = join(dir, "run.json");
    if (existsSync(target) || !existsSync(result) || !existsSync(file)) continue;
    const run = JSON.parse(readFileSync(file, "utf8"));
    if (run.id !== entry.name || run.agent !== "codex" || run.via !== "cli" ||
        run.session_id || run.thread_id || run.parent_thread_id) continue;
    const { status } = JSON.parse(readFileSync(result, "utf8"));
    candidates.set(entry.name, { status, target, matches: new Map() });
  }
  for (const file of readdirSync(directory, { withFileTypes: true })) {
    if (candidates.size && file.isFile() && /^rollout-.*\.jsonl$/.test(file.name)) {
      await collect(root, join(directory, file.name), candidates);
    }
  }
  let linked = 0;
  let ambiguous = 0;
  for (const [run_id, { matches, target }] of candidates) {
    if (matches.size > 1) ambiguous++;
    if (matches.size !== 1) continue;
    const [identity] = matches.values();
    if (write) {
      writeFileSync(target, JSON.stringify({ run_id, ...identity }, null, 2) + "\n", {
        mode: 0o600, flag: "wx",
      });
    }
    console.log(run_id + " thread=" + identity.thread_id);
    linked++;
  }
  console.log((write ? "Linked " : "Would link ") + linked + " of " + candidates.size +
    " eligible runs. Ambiguous: " + ambiguous + ". Unmatched: " + (candidates.size - linked - ambiguous) + ".");
}
