import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { accessSync, constants, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { delimiter, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { explicitIds } from "./identity.mjs";

const windows = process.platform === "win32";
const name = windows ? "Rscript.exe" : "Rscript";
const unixShim = '#!/bin/sh\nexec "$R_AUDIT_NODE" "$R_AUDIT_RUNNER" intercept "$@"\n';

export async function startShell(options, logRoot, runner) {
  const { agent, review } = options;
  const identity = explicitIds(options);
  const pathKey = Object.keys(process.env).find(key => key.toLowerCase() === "path") ?? "PATH";
  const originalPath = process.env[pathKey] ?? "";
  const interpreter = process.env.R_AUDIT_RSCRIPT || originalPath.split(delimiter)
    .map(directory => resolve(directory, name))
    .find(candidate => {
      try {
        accessSync(candidate, constants.X_OK);
        return statSync(candidate).isFile();
      } catch {
        return false;
      }
    });
  if (!interpreter || !existsSync(interpreter)) {
    throw new Error("Rscript was not found. Set R_AUDIT_RSCRIPT to the installed Rscript path.");
  }
  if (resolve(interpreter).startsWith(join(logRoot, "bin") + sep)) {
    throw new Error("Set R_AUDIT_RSCRIPT to the real R installation before starting an audited shell.");
  }

  const compilerSource = fileURLToPath(new URL("./RscriptShim.cs", import.meta.url));
  const shimBytes = windows ? readFileSync(compilerSource) : unixShim;
  const version = createHash("sha256").update(shimBytes).digest("hex").slice(0, 12);
  const bin = join(logRoot, "bin", version);
  mkdirSync(bin, { recursive: true, mode: 0o700 });
  const shim = join(bin, name);
  if (!existsSync(shim)) {
    const pending = join(bin, randomUUID() + (windows ? ".exe" : ""));
    try {
      if (windows) {
        const framework = join(process.env.SystemRoot || "C:\\Windows", "Microsoft.NET");
        const compiler = ["Framework64", "Framework"].map(directory =>
          join(framework, directory, "v4.0.30319", "csc.exe")
        ).find(existsSync);
        if (!compiler) throw new Error("The .NET Framework 4 C# compiler is required to build the Windows Rscript shim.");
        execFileSync(compiler, ["/nologo", "/target:exe", "/out:" + pending, compilerSource], {
          stdio: "inherit",
          windowsHide: true,
        });
      } else {
        writeFileSync(pending, unixShim, { mode: 0o700 });
      }
      try {
        renameSync(pending, shim);
      } catch (error) {
        if (!existsSync(shim)) throw error;
      }
    } finally {
      rmSync(pending, { force: true });
    }
  }
  const shell = windows ? "powershell.exe" : process.env.SHELL || "/bin/sh";
  const args = windows ? ["-NoLogo", "-NoProfile"] : ["-i"];
  const env = {
    ...process.env,
    [pathKey]: bin + delimiter + originalPath,
    R_AUDIT_RSCRIPT: resolve(interpreter),
    R_AUDIT_RUNNER: runner,
    R_AUDIT_NODE: process.execPath,
    R_AUDIT_AGENT: agent,
    R_AUDIT_REVIEW: review ?? "",
    R_AUDIT_SHELL_ID: randomUUID(),
  };
  if (Object.values(identity).some(Boolean)) {
    for (const [field, value] of Object.entries(identity)) {
      env["R_AUDIT_" + field.toUpperCase()] = value ?? "";
    }
  }
  console.error("[r-audit] PATH logging is active for " + agent + " in this shell and its child processes.");
  console.error("[r-audit] Log directory: " + logRoot);
  const child = spawn(shell, args, { stdio: "inherit", env });
  const keepShellOpen = () => {};
  process.on("SIGINT", keepShellOpen);
  try {
    const [code] = await once(child, "exit");
    process.exitCode = code ?? 1;
  } finally {
    process.removeListener("SIGINT", keepShellOpen);
  }
}
