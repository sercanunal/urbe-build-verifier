import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { buildCommandPlan, detectRuntime, heuristicSecretScan, verifyBuild, verifySignedRequest } from "./verifier.js";
import { createServer } from "./server.js";

test("detectRuntime infers node and static projects", () => {
  assert.equal(detectRuntime([{ path: "package.json", content: "{}" }]), "node");
  assert.equal(detectRuntime([{ path: "index.html", content: "<html></html>" }]), "static");
});

test("buildCommandPlan returns explicit commands when provided", () => {
  const commands = buildCommandPlan({
    runtime: "node",
    files: [],
    commands: ["echo one", "echo two"],
    stage: "frontend",
  });
  assert.deepEqual(commands, ["echo one", "echo two"]);
});

test("verifyBuild validates a static bundle", async () => {
  const result = await verifyBuild({
    task_id: "URBE-STATIC-1",
    stage: "frontend",
    runtime: "static",
    files: [{ path: "index.html", content: "<!doctype html><html></html>" }],
    commands: ["test -f index.html"],
    timeout_seconds: 10,
  });

  assert.equal(result.pass, true);
  assert.equal(result.verification_status, "completed");
  assert.equal(result.steps.length, 1);
  assert.match(result.evidence_hash, /^sha256:/);
  assert.equal(result.secret_scan.findings_count, 0);
});

test("verifyBuild fails when files are missing", async () => {
  const result = await verifyBuild({
    task_id: "URBE-MISSING-FILES",
    stage: "frontend",
    runtime: "static",
    files: [],
  });
  assert.equal(result.pass, false);
  assert.equal(result.error_code, "missing_files");
});

test("heuristicSecretScan detects obvious credential patterns", () => {
  const findings = heuristicSecretScan([
    { path: "src/secrets.js", content: "export const aws = 'AKIA1234567890ABCDEF';\nconst token = 'ghp_abcdefghijklmnopqrstuvwxyz123456';" },
  ]);

  assert.ok(findings.length >= 2);
  assert.equal(findings.some((item) => item.rule_id === "aws_access_key"), true);
  assert.equal(findings.some((item) => item.rule_id === "github_token"), true);
});

test("verifyBuild hard-fails when secret scan finds leaks", async () => {
  const result = await verifyBuild({
    task_id: "URBE-SECRET-1",
    stage: "backend",
    runtime: "static",
    files: [
      { path: "index.html", content: "<!doctype html><html></html>" },
      { path: "src/secrets.js", content: "export const openai = 'sk-abcdefghijklmnopqrstuvwxyz123456';" },
    ],
    commands: ["test -f index.html"],
    timeout_seconds: 10,
  });

  assert.equal(result.pass, false);
  assert.equal(result.error_code, "secret_scan_failed");
  assert.ok(result.secret_scan.findings_count >= 1);
});

test("verifySignedRequest accepts a valid HMAC", () => {
  const secret = "super-secret";
  const rawBody = JSON.stringify({ hello: "world" });
  const timestamp = new Date().toISOString();
  const signature = crypto.createHmac("sha256", secret).update(`${rawBody}|${timestamp}`).digest("hex");
  const result = verifySignedRequest({
    rawBody,
    headers: {
      "x-urbe-signature": signature,
      "x-urbe-timestamp": timestamp,
    },
    secret,
  });
  assert.equal(result.ok, true);
});

test("createServer returns an HTTP request handler", () => {
  const server = createServer({ secret: "server-secret" });
  assert.equal(typeof server.emit, "function");
  assert.equal(typeof server.listen, "function");
});
