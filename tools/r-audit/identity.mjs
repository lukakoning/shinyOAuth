// A session can contain several threads. The MCP server's own "session"
// UUID identifies a connection, never the agent that made a particular call.
export function identifier(value) {
  return typeof value === "string" && /^[A-Za-z0-9._:@/-]{1,160}$/.test(value) ? value : undefined;
}

function ids(session, thread, parent) {
  return {
    session_id: identifier(session),
    thread_id: identifier(thread),
    parent_thread_id: identifier(parent),
  };
}

export function explicitIds({ session, thread, "parent-thread": parent }) {
  for (const value of [session, thread, parent]) {
    if (value !== undefined && !identifier(value)) {
      throw new Error("Use 1-160 letters, digits or . _ : @ / - for session and thread IDs.");
    }
  }
  return ids(session, thread, parent);
}

export function defaultAgent(env = process.env) {
  return env.R_AUDIT_AGENT || (env.CODEX_THREAD_ID || env.CODEX_SESSION_ID ? "codex" : "terminal");
}

// Pick a single source for the caller. In particular, never attach the
// server launcher's thread to another session's call on a shared MCP server.
export function identify(agent, explicit = {}, meta, env = process.env) {
  const turn = meta?.["x-codex-turn-metadata"];
  const request = ids(meta?.sessionId ?? turn?.session_id, meta?.threadId ?? turn?.thread_id,
    meta?.parentThreadId ?? turn?.parent_thread_id);
  const configured = ids(env.R_AUDIT_SESSION_ID, env.R_AUDIT_THREAD_ID, env.R_AUDIT_PARENT_THREAD_ID);
  const codex = /^codex(?:$|[-_])/i.test(agent);
  const nested = identifier(env.R_AUDIT_PARENT_RUN_ID);
  const native = codex && meta === undefined && !nested
    ? ids(env.CODEX_SESSION_ID, env.CODEX_THREAD_ID, env.CODEX_PARENT_THREAD_ID)
    : {};
  const sources = [
    ["explicit", explicit],
    ["mcp-request", request],
    ["audit-env", configured],
    ["codex-env", native],
  ];
  const [identity_source, identity] = sources.find(([, v]) =>
    v.session_id || v.thread_id || v.parent_thread_id) ?? [];
  let tool_call_id;
  if (meta !== undefined) tool_call_id = identifier(meta.callId);
  else if (nested) tool_call_id = identifier(env.R_AUDIT_TOOL_CALL_ID);
  else if (codex) tool_call_id = identifier(env.CODEX_TOOL_CALL_ID);
  return { ...identity, identity_source, tool_call_id };
}

// An R script can invoke Rscript again through the audited PATH. Carry the
// caller into that subprocess even when the IDs arrived on an MCP request.
export function childEnvironment(run) {
  if (!process.env.R_AUDIT_RUNNER) return process.env;
  return {
    ...process.env,
    R_AUDIT_AGENT: run.agent,
    R_AUDIT_REVIEW: run.review ?? "",
    R_AUDIT_SESSION_ID: run.session_id ?? "",
    R_AUDIT_THREAD_ID: run.thread_id ?? "",
    R_AUDIT_PARENT_THREAD_ID: run.parent_thread_id ?? "",
    R_AUDIT_TOOL_CALL_ID: run.tool_call_id ?? "",
    R_AUDIT_PARENT_RUN_ID: run.id,
  };
}

export function identityText(run) {
  const fields = {
    session: run.session_id, thread: run.thread_id, parent: run.parent_thread_id,
    source: run.identity_source, shell: run.shell_id, mcp_connection: run.session,
  };
  return Object.entries(fields).filter(([, value]) => identifier(value))
    .map(([key, value]) => " " + key + "=" + value).join("");
}
