import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { stripeBillingMode } from "../../examples/commercial-verifier/src/stripe-billing.mjs";

let stopping = false;
let child;
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => {
  stopping = true;
  child?.kill(signal);
});
if (process.env.BESA_BILLING_WORKER_ENABLED !== "1") {
  process.stdout.write("BILLING_WORKER_DISABLED\n");
  while (!stopping) await delay(1000);
} else {
  stripeBillingMode(process.env.STRIPE_SECRET_KEY, { mode: process.env.BESA_STRIPE_MODE ?? "test",
    liveAuthorized: process.env.BESA_LIVE_BILLING_AUTHORIZED === "1" });
  while (!stopping) {
    const code = await new Promise(resolve => {
      child = spawn(process.execPath, ["examples/commercial-verifier/src/flush-meter-outbox.mjs"],
        { stdio: ["ignore", "ignore", "ignore"] });
      const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
      child.once("error", () => { clearTimeout(timer); resolve(1); });
      child.once("exit", result => { clearTimeout(timer); resolve(result ?? 1); });
    });
    child = undefined;
    process.stdout.write(JSON.stringify({ event: "meter-flush", success: code === 0 }) + "\n");
    if (!stopping) await delay(15_000);
  }
}
