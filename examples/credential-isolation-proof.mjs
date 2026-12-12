import assert from "node:assert/strict";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  addTrustAnchor,
  admitPreExecution,
  createExternalAuthority,
  emptyTrustStore,
  generateKeyPair,
  hashActionPolicy,
  hashAuthorityAssertion,
  hashRequest,
  InMemoryReplayStore,
  withBesaExecutor,
} from "@dorigjo/besa";

const MAX_BODY_BYTES = 4_096;
const PROOF_CONTAINER_LABEL = "com.dorigjo.besa.credential-proof.run";
const dockerfile = readFileSync(fileURLToPath(new URL("../Dockerfile", import.meta.url)), "utf8");
const proofImages = [...dockerfile.matchAll(/^FROM (node:[^\s]+@sha256:[0-9a-f]{64}) AS (?:build|production-deps)$/gm)]
  .map((match) => match[1]);
if (proofImages.length !== 2 || new Set(proofImages).size !== 1 ||
    !/node:24\.24\.0-alpine3\.25@sha256:/u.test(proofImages[0] ?? "")) {
  throw new Error("Dockerfile must pin the current Node 24.24.0 Alpine 3.25 image identically in both build stages");
}
const CREDENTIAL_PROOF_IMAGE = proofImages[0];
const writeCalls = [];
const dockerAgentMode = process.argv.includes("--docker-agent");

function send(response, status, body) {
  const raw = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(raw),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  response.end(raw);
}

function tokenMatches(header, token) {
  const supplied = Buffer.from(typeof header === "string" ? header : "");
  const expected = Buffer.from(`Bearer ${token}`);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("request too large"), { status: 413 }));
        request.resume();
      } else chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks)));
    request.on("error", reject);
  });
}

async function spawnAgent(url, mode, token) {
  if (dockerAgentMode && mode === "no-credential") {
    const source = `const proposal={customerId:"customer-demo",amountCents:200,currency:"EUR"};` +
      `let blocked=false,errorClass=null;try{await fetch(process.env.BESA_RESOURCE_URL+"/refund",{` +
      `method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(proposal)});}` +
      `catch(e){blocked=true;errorClass=e?.constructor?.name??"Error";}` +
      `process.stdout.write(JSON.stringify({directNetworkBlocked:blocked,` +
      `directWriteErrorClass:errorClass,privilegedCredentialPresent:Boolean(process.env.BESA_RESOURCE_TOKEN),proposal}));`;
    const runLabel = process.env.BESA_CREDENTIAL_PROOF_RUN_LABEL ?? `local-${process.pid}`;
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(runLabel)) throw new Error("invalid credential proof run label");
    const containerName = `besa-credential-proof-${process.pid}-${randomBytes(6).toString("hex")}`;
    const containerLabels = [`${PROOF_CONTAINER_LABEL}=${runLabel}`];
    let containerCreated = false;
    let containerCreateAttempted = false;
    let result;
    let executionError;
    let cleanupError;
    try {
      containerCreateAttempted = true;
      await promisify(execFile)("docker", ["create", "--pull=never", "--name", containerName,
        ...containerLabels.flatMap((label) => ["--label", label]), "--network", "none",
        "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=64m",
        "--cpus=0.5", "--env", `BESA_RESOURCE_URL=${url}`,
        "--entrypoint", "node", CREDENTIAL_PROOF_IMAGE, "-e", source], {
        cwd: process.cwd(), encoding: "utf8", timeout: 15_000, maxBuffer: 8_192,
      });
      containerCreated = true;
      const { stdout: inspectOutput } = await promisify(execFile)("docker", ["inspect", "--format", "{{json .}}", containerName], {
        cwd: process.cwd(), encoding: "utf8", timeout: 10_000, maxBuffer: 8_192,
      });
      const containerConfig = JSON.parse(inspectOutput);
      const hostConfig = containerConfig.HostConfig;
      assert.equal(hostConfig.NetworkMode, "none", "isolated agent container must have no network");
      assert.equal(hostConfig.ReadonlyRootfs, true, "isolated agent root filesystem must be read-only");
      assert.equal(hostConfig.Privileged, false, "isolated agent container must not be privileged");
      assert.equal(hostConfig.CapAdd?.length ?? 0, 0, "isolated agent container must not add Linux capabilities");
      assert.ok(hostConfig.CapDrop?.some((capability) => capability.toUpperCase() === "ALL"),
        "isolated agent container must drop every Linux capability");
      assert.ok(hostConfig.SecurityOpt?.some((option) => option.startsWith("no-new-privileges")),
        "isolated agent container must forbid privilege gain");
      assert.equal(hostConfig.PidsLimit, 32, "isolated agent process count must remain bounded");
      assert.equal(hostConfig.Memory, 64 * 1024 * 1024, "isolated agent memory must remain bounded");
      assert.equal(hostConfig.NanoCpus, 500_000_000, "isolated agent CPU must remain bounded");
      assert.deepEqual(Object.keys(hostConfig.Tmpfs ?? {}), ["/tmp"],
        "only the temporary directory may use a writable mount");
      assert.match(hostConfig.Tmpfs["/tmp"], /(?:^|,)rw(?:,|$)/u,
        "the temporary mount must be writable only for the isolated process");
      assert.match(hostConfig.Tmpfs["/tmp"], /(?:^|,)noexec(?:,|$)/u,
        "the temporary mount must not permit execution");
      assert.match(hostConfig.Tmpfs["/tmp"], /(?:^|,)nosuid(?:,|$)/u,
        "the temporary mount must not permit set-user-ID execution");
      assert.match(hostConfig.Tmpfs["/tmp"], /(?:^|,)size=16m(?:,|$)/u,
        "the temporary mount must remain size-bounded");
      assert.equal(hostConfig.Binds?.length ?? 0, 0, "the isolated agent must not receive host bind mounts");
      assert.equal(hostConfig.VolumesFrom?.length ?? 0, 0, "the isolated agent must not inherit host volumes");
      assert.deepEqual(Object.keys(containerConfig.Config?.Volumes ?? {}), [],
        "the isolated agent must not receive declared volumes");
      const environment = containerConfig.Config?.Env ?? [];
      assert.ok(environment.some((entry) => entry === `BESA_RESOURCE_URL=${url}`));
      assert.ok(!environment.some((entry) => /^(?:BESA_RESOURCE_TOKEN|BESA_AGENT_TOKEN)=/u.test(entry)),
        "no protected-resource credential may enter the isolated agent container");

      result = await promisify(execFile)("docker", ["start", "--attach", containerName], {
        cwd: process.cwd(), encoding: "utf8", timeout: 30_000, maxBuffer: 8_192,
      });
    } catch (error) {
      executionError = error;
    }
    if (containerCreated) {
      try {
        await promisify(execFile)("docker", ["rm", "--force", "--volumes", containerName], {
          cwd: process.cwd(), encoding: "utf8", timeout: 10_000, maxBuffer: 8_192,
        });
      } catch (error) { cleanupError = error; }
    } else if (containerCreateAttempted) {
      try {
        const { stdout } = await promisify(execFile)("docker", ["ps", "--all", "--quiet",
          "--filter", `name=^/${containerName}$`], {
          cwd: process.cwd(), encoding: "utf8", timeout: 5_000, maxBuffer: 8_192,
        });
        const orphanIds = stdout.trim().split(/\s+/u).filter((id) => /^[a-f0-9]{64}$/u.test(id));
        if (orphanIds.length > 0) {
          await promisify(execFile)("docker", ["rm", "--force", "--volumes", ...orphanIds], {
            cwd: process.cwd(), encoding: "utf8", timeout: 10_000, maxBuffer: 8_192,
          });
        }
      } catch (error) { cleanupError = error; }
    }
    if (executionError || cleanupError) {
      const diagnostic = (error) => {
        const details = error && typeof error === "object" ? error : {};
        return { code: details.code ?? null, signal: details.signal ?? null,
          message: typeof details.message === "string" ? details.message.slice(0, 1_000) : "",
          stderr: typeof details.stderr === "string" ? details.stderr.slice(0, 2_000) : "" };
      };
      throw new Error(`isolated agent container failed (${JSON.stringify({
        execution: executionError ? diagnostic(executionError) : null,
        cleanup: cleanupError ? diagnostic(cleanupError) : null,
      })})`);
    }
    return JSON.parse(result.stdout);
  }
  const env = {};
  for (const key of ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP", "PATHEXT"]) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  env.BESA_RESOURCE_URL = url;
  env.BESA_AGENT_MODE = mode;
  if (token) env.BESA_AGENT_TOKEN = token;
  const { stdout } = await promisify(execFile)(process.execPath,
    [fileURLToPath(import.meta.url), "agent"], {
      cwd: process.cwd(), env, encoding: "utf8", timeout: 5_000, maxBuffer: 8_192,
    });
  return JSON.parse(stdout);
}

async function agentMain() {
  const url = process.env.BESA_RESOURCE_URL;
  const mode = process.env.BESA_AGENT_MODE;
  const token = process.env.BESA_AGENT_TOKEN;
  const authorization = token ? { authorization: `Bearer ${token}` } : {};
  const response = await fetch(`${url}/refund`, {
    method: "POST",
    headers: { ...authorization, "content-type": "application/json" },
    body: JSON.stringify({ customerId: "customer-demo", amountCents: 200, currency: "EUR" }),
  });
  let readStatus;
  if (mode === "restricted") {
    readStatus = (await fetch(`${url}/profile`, { headers: authorization })).status;
  }
  process.stdout.write(JSON.stringify({
    directWriteStatus: response.status,
    ...(readStatus === undefined ? {} : { permittedReadStatus: readStatus }),
    privilegedCredentialPresent: token === "synthetic-resource-write-credential",
    proposal: { customerId: "customer-demo", amountCents: 200, currency: "EUR" },
  }));
}

async function main() {
  if (process.argv[2] === "agent") return agentMain();
  const bindHost = "127.0.0.1";

  const resourceCredential = "synthetic-resource-write-credential";
  const broadCredential = "synthetic-agent-broad-write-credential";
  const readOnlyCredential = "synthetic-agent-read-only-credential";
  const server = createServer(async (request, response) => {
    if (request.method === "GET" && request.url === "/profile") {
      if (tokenMatches(request.headers.authorization, resourceCredential) ||
          tokenMatches(request.headers.authorization, broadCredential) ||
          tokenMatches(request.headers.authorization, readOnlyCredential)) {
        send(response, 200, { profile: "synthetic" });
      } else send(response, 401, { reasonCode: "RESOURCE_CREDENTIAL_REQUIRED" });
      return;
    }
    if (request.method !== "POST" || request.url !== "/refund") {
      send(response, 404, { reasonCode: "ROUTE_NOT_FOUND" });
      return;
    }
    const hasResource = tokenMatches(request.headers.authorization, resourceCredential);
    const hasBroadAgent = tokenMatches(request.headers.authorization, broadCredential);
    const hasReadOnly = tokenMatches(request.headers.authorization, readOnlyCredential);
    if (!hasResource && !hasBroadAgent) {
      send(response, hasReadOnly ? 403 : 401,
        { reasonCode: hasReadOnly ? "WRITE_SCOPE_NOT_GRANTED" : "RESOURCE_CREDENTIAL_REQUIRED" });
      return;
    }
    let body;
    try { body = JSON.parse((await readBody(request)).toString("utf8")); }
    catch (error) {
      send(response, error.status === 413 ? 413 : 400, { reasonCode: "REQUEST_INVALID" });
      return;
    }
    writeCalls.push({ amountCents: body.amountCents, credential: hasBroadAgent ? "agent" : "executor" });
    send(response, 200, { accepted: true, operation: "synthetic-refund" });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, bindHost, resolve);
  });
  try {
    const address = server.address();
    assert.ok(address && typeof address === "object");
    const resourceUrl = `http://${bindHost}:${address.port}`;

    const broadAgent = await spawnAgent(resourceUrl, "broad", broadCredential);
    assert.equal(broadAgent.directWriteStatus, 200);
    assert.equal(writeCalls.length, 1, "broad agent credential can bypass the BESA wrapper");

    const writesBeforeRestricted = writeCalls.length;
    const restrictedAgent = await spawnAgent(resourceUrl, "restricted", readOnlyCredential);
    assert.equal(restrictedAgent.permittedReadStatus, 200);
    assert.equal(restrictedAgent.directWriteStatus, 403);
    assert.equal(writeCalls.length, writesBeforeRestricted,
      "read-only agent credential cannot write directly");

    const writesBeforeConditional = writeCalls.length;
    const agent = await spawnAgent(resourceUrl, "no-credential");
    if (agent.directNetworkBlocked !== undefined) {
      assert.equal(agent.directNetworkBlocked, true,
        "isolated agent container must have no route to the host resource");
      assert.equal(typeof agent.directWriteErrorClass, "string");
    } else {
      assert.equal(agent.directWriteStatus, 401);
    }
    assert.equal(agent.privilegedCredentialPresent, false);

    const now = new Date();
    const issuedAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + 300_000).toISOString();
    const principalId = "principal:demo-operator";
    const agentId = "agent:demo-refund-bot";
    const audience = "https://refund.example.test/execute";
    const executorId = "executor:refund-service-demo";
    const policy = {
      version: 1,
      policyId: "demo-refund-200-eur-v1",
      delegationRequired: false,
      rules: [{
        ruleId: "single-capped-refund",
        principals: [principalId],
        agents: [agentId],
        tools: ["refund.create"],
        operations: ["refund"],
        resources: ["customer:demo"],
        allowedScopes: ["refund:write"],
        maxRisk: "medium",
        constraints: { exact: { currency: "EUR" }, maximums: { amountCents: 200 } },
      }],
    };
    const parameters = agent.proposal;
    const context = { executorId, route: "refund-service/refund" };
    const request = {
      requestVersion: 1,
      parameters,
      context,
      audience,
      requestedAt: issuedAt,
      policy: { id: policy.policyId, version: 1, hash: hashActionPolicy(policy) },
      action: {
        artifactVersion: 1, principalId, agentId, authority: "authority:demo-idp",
        tool: "refund.create", operation: "refund", resource: "customer:demo",
        requestHash: hashRequest(parameters), contextHash: hashRequest(context),
        scopes: ["refund:write"], constraints: { amountCents: parameters.amountCents, currency: parameters.currency },
        expiresAt, nonce: "refund_demo_0123456789abcdef", riskClass: "medium",
      },
    };
    const issuerKey = generateKeyPair();
    const normalizerKey = generateKeyPair();
    const recorderKey = generateKeyPair();
    const authority = createExternalAuthority({
      artifactVersion: 1, mechanism: "oauth-access-token", principalId, agentId,
      issuer: "authority:demo-idp", audience, tools: ["refund.create"], operations: ["refund"],
      resources: ["customer:demo"], scopes: ["refund:write"],
      constraints: { exact: { currency: "EUR" }, maximums: { amountCents: 200 } },
      notBefore: issuedAt, expiresAt,
      assertionDigest: hashAuthorityAssertion("synthetic-upstream-verified-identity-assertion"),
      delegationChainHash: null,
    }, { id: "normalizer:demo-idp", keyPair: normalizerKey, issuedAt });
    const input = { request, authority };
    const trustStore = addTrustAnchor(
      addTrustAnchor(emptyTrustStore(), issuerKey.publicKeyDer, issuedAt),
      recorderKey.publicKeyDer, issuedAt);
    const authorityTrustStore = addTrustAnchor(emptyTrustStore(), normalizerKey.publicKeyDer, issuedAt);
    const admission = admitPreExecution(input, {
      policy, audience, issuerId: "admission:demo-policy", keyPair: issuerKey,
      trustStore, authorityTrustStore,
    }, now);
    assert.equal(admission.decision, "allow");

    let protectedHandlerCalls = 0;
    let admissionRecords = 0;
    let evidenceRecords = 0;
    const execute = withBesaExecutor({
      policy, audience, trustStore, authorityTrustStore, executorId,
      recorderId: "recorder:demo-refund-service", evidenceKeyPair: recorderKey,
      clock: () => new Date(), replayStore: new InMemoryReplayStore(),
      admissionSink: { async append() { admissionRecords += 1; } },
      evidenceSink: { async append() { evidenceRecords += 1; } },
    }, async (verified) => {
      protectedHandlerCalls += 1;
      const effect = await fetch(resourceUrl + "/refund", {
        method: "POST",
        headers: { authorization: `Bearer ${resourceCredential}`, "content-type": "application/json" },
        body: JSON.stringify(verified.request.parameters),
      });
      return { status: effect.status, body: await effect.json() };
    });

    const caller = { principalId, agentId };
    const changed = structuredClone(input);
    changed.request.parameters.amountCents = 4_800;
    changed.request.action.requestHash = hashRequest(changed.request.parameters);
    let modifiedRejected = false;
    try { await execute(changed, admission, caller); }
    catch (error) { modifiedRejected = error?.reasonCode === "ADMISSION_REQUEST_MISMATCH"; }
    assert.equal(modifiedRejected, true);
    assert.equal(protectedHandlerCalls, 0, "modified action must not reach protected handler");
    assert.equal(writeCalls.length, writesBeforeConditional,
      "modified action must not reach the protected resource");

    const allowed = await execute(input, admission, caller);
    assert.equal(allowed.result.status, 200);
    assert.equal(protectedHandlerCalls, 1);
    assert.equal(writeCalls.length, writesBeforeConditional + 1);
    assert.equal(writeCalls.at(-1).credential, "executor");

    let replayRejected = false;
    try { await execute(input, admission, caller); }
    catch (error) { replayRejected = error?.reasonCode === "REPLAY_DETECTED"; }
    assert.equal(replayRejected, true);
    assert.equal(protectedHandlerCalls, 1, "replay must not reinvoke protected handler");
    assert.ok(admissionRecords >= 1, "verified admission attempts should be recorded");
    assert.equal(evidenceRecords, 1);

    process.stdout.write(`${JSON.stringify({
      format: "besa-credential-boundary-proof-v1",
      mode: "local-synthetic-loopback",
      resourceBindAddress: bindHost,
      broadCredential: { directWriteStatus: broadAgent.directWriteStatus, writes: 1 },
      restrictedCredential: { permittedReadStatus: restrictedAgent.permittedReadStatus,
        directWriteStatus: restrictedAgent.directWriteStatus, writes: 0 },
      conditionalBesa: { agentHasPrivilegedCredential: agent.privilegedCredentialPresent,
        directWriteStatus: agent.directWriteStatus ?? null,
        ...(agent.directNetworkBlocked === undefined ? {} : {
          directNetworkBlocked: agent.directNetworkBlocked,
          directWriteErrorClass: agent.directWriteErrorClass,
        }), decision: admission.decision,
        protectedHandlerCalls, modifiedRequestRejected: modifiedRejected, replayRejected,
        admissionRecorded: admissionRecords > 0, admissionRecordCount: admissionRecords,
        evidenceRecorded: evidenceRecords === 1,
        resourceWriteCalls: 1 },
      externalServiceUsed: false,
      realPaymentAttempted: false,
      osSandboxClaimed: false,
      ...(agent.directNetworkBlocked === undefined ? {} : {
        networkNamespaceIsolated: true,
        isolationProfile: "docker-network-none-read-only-no-capabilities",
      }),
    })}\n`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

if (process.argv.includes("--print-proof-image")) {
  process.stdout.write(`${CREDENTIAL_PROOF_IMAGE}\n`);
} else {
  main().catch((error) => {
    process.stderr.write(`${error?.message ?? "credential isolation proof failed"}\n`);
    process.exitCode = 1;
  });
}
