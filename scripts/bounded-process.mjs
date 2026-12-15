import { spawnSync } from "node:child_process";

export function withWindowsSystemCa(env, platform = process.platform, version = process.versions.node) {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
    throw new Error("TLS certificate verification must remain enabled");
  }
  if (platform !== "win32") return env;
  const [major, minor] = version.split(".").map(Number);
  if (major >= 24 || (major === 23 && minor >= 8) || (major === 22 && minor >= 15)) {
    if (/(?:^|\s)--use-system-ca(?:\s|$)/.test(env.NODE_OPTIONS ?? "")) return env;
    return { ...env, NODE_OPTIONS: [env.NODE_OPTIONS, "--use-system-ca"].filter(Boolean).join(" ") };
  }
  if (major === 20 && minor >= 19) return { ...env, NODE_USE_SYSTEM_CA: "1" };
  return env;
}

export function runBoundedProcess(label, command, args, cwd, options = {}) {
  const { expectedCode = 0, timeoutMs, env = process.env } = options;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 ||
      !Number.isSafeInteger(expectedCode) || typeof label !== "string" ||
      !Array.isArray(args) || typeof cwd !== "string") {
    throw new TypeError("invalid bounded process options");
  }
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    env,
    timeout: timeoutMs,
    killSignal: "SIGTERM",
  });
  const code = result.status ?? 1;
  const timedOut = result.error?.code === "ETIMEDOUT";
  if (result.error || result.signal || result.status === null || code !== expectedCode) {
    throw new Error([
      timedOut
        ? `${label} exceeded ${timeoutMs}ms and was terminated`
        : result.error
        ? `${label} could not complete: ${result.error.code ?? "PROCESS_ERROR"}`
        : result.signal
        ? `${label} terminated by ${result.signal}`
        : `${label} exited ${code}, expected ${expectedCode}`,
      result.error?.message,
      result.stdout,
      result.stderr,
    ].filter(Boolean).join("\n"));
  }
  return { stdout: result.stdout, stderr: result.stderr };
}
