import crypto from "node:crypto";
import fs from "node:fs/promises";
import fsSync from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const DEFAULT_TIMEOUT_SECONDS = 300;
const EXCERPT_LIMIT = 4000;
const SECRET_SCAN_TIMEOUT_MS = 60_000;
const HEURISTIC_SECRET_PATTERNS = [
  { kind: "aws_access_key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: "github_token", pattern: /\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b/g },
  { kind: "slack_token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: "openai_key", pattern: /\bsk-[A-Za-z0-9]{20,}\b/g },
  { kind: "generic_api_key", pattern: /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*["'][^"'\n]{8,}["']/gi },
];

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function clip(text, limit = EXCERPT_LIMIT) {
  return String(text ?? "").slice(0, limit);
}

function countMatches(text, pattern) {
  const matches = [];
  for (const match of String(text || "").matchAll(pattern)) {
    matches.push(match);
  }
  return matches;
}

export function normalizeHeaders(headers = {}) {
  return Object.fromEntries(
    Object.entries(headers).map(([key, value]) => [
      String(key || "").toLowerCase(),
      Array.isArray(value) ? String(value[0] || "") : String(value || ""),
    ]),
  );
}

export function verifySignedRequest({ rawBody, headers, secret, maxAgeMs = 5 * 60 * 1000 }) {
  if (!secret) {
    return { ok: false, statusCode: 500, error: "server_misconfigured: missing internal hmac secret" };
  }
  const normalized = normalizeHeaders(headers);
  const signature = normalized["x-urbe-signature"];
  const timestamp = normalized["x-urbe-timestamp"];
  if (!signature || !timestamp) {
    return { ok: false, statusCode: 401, error: "unauthorized: missing signature" };
  }
  const parsedTs = new Date(timestamp);
  if (Number.isNaN(parsedTs.getTime())) {
    return { ok: false, statusCode: 401, error: "unauthorized: invalid timestamp" };
  }
  const ageMs = Math.abs(Date.now() - parsedTs.getTime());
  if (ageMs > maxAgeMs) {
    return { ok: false, statusCode: 401, error: "unauthorized: stale timestamp" };
  }
  const expected = crypto.createHmac("sha256", secret).update(`${rawBody}|${timestamp}`).digest("hex");
  const ok =
    signature.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
  return ok
    ? { ok: true, statusCode: 200, error: null }
    : { ok: false, statusCode: 401, error: "unauthorized: invalid signature" };
}

export function detectRuntime(files = [], requestedRuntime = null) {
  if (requestedRuntime) return requestedRuntime;
  const paths = files.map((file) => String(file?.path || ""));
  if (paths.some((filePath) => /(^|\/)package\.json$/i.test(filePath))) return "node";
  if (paths.some((filePath) => /\.py$/i.test(filePath))) return "python";
  return "static";
}

function parseJsonFile(files, matcher) {
  const candidate = files.find((file) => matcher.test(String(file?.path || "")));
  if (!candidate) return null;
  try {
    return JSON.parse(String(candidate.content || ""));
  } catch {
    return null;
  }
}

export function buildCommandPlan({ runtime, files = [], commands = [], stage = null }) {
  if (Array.isArray(commands) && commands.length) {
    return commands.map((command) => String(command));
  }

  const hasFile = (pattern) => files.some((file) => pattern.test(String(file?.path || "")));
  if (runtime === "static") {
    if (hasFile(/(^|\/)index\.html?$/i)) return ["test -f index.html"];
    return ["find . -maxdepth 3 -type f | head -20"];
  }

  if (runtime === "python") {
    const pythonChecks = [
      "python -m compileall .",
    ];
    if (hasFile(/(^|\/)requirements\.txt$/i)) {
      pythonChecks.unshift("python -m pip install -r requirements.txt");
    }
    return pythonChecks;
  }

  const packageJson = parseJsonFile(files, /(^|\/)package\.json$/i) || {};
  const scripts = packageJson.scripts || {};
  const installCommand = hasFile(/(^|\/)package-lock\.json$/i) ? "npm ci" : "npm install";
  const buildCommand = scripts.build ? "npm run build" : "node -e \"process.exit(0)\"";
  const testCommand = scripts.test ? "npm test" : "node -e \"process.exit(0)\"";
  const lintCommand = scripts.lint
    ? "npm run lint"
    : hasFile(/(^|\/)tsconfig\.json$/i)
      ? "npx tsc --noEmit"
      : "node -e \"process.exit(0)\"";
  const plan = [installCommand, buildCommand, testCommand, lintCommand];
  if (stage === "devops" && !scripts.build && !scripts.test && !scripts.lint) {
    plan.push("find . -maxdepth 3 -type f | head -20");
  }
  return plan;
}

async function ensureParentDir(filePath) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
}

export async function materializeFiles(rootDir, files = []) {
  const normalized = [];
  for (const file of files) {
    if (!file || typeof file.path !== "string" || typeof file.content !== "string") {
      continue;
    }
    const normalizedPath = file.path.replace(/^\/+/, "");
    const absolutePath = path.resolve(rootDir, normalizedPath);
    if (!absolutePath.startsWith(rootDir)) {
      throw new Error(`unsafe file path: ${file.path}`);
    }
    await ensureParentDir(absolutePath);
    await fs.writeFile(absolutePath, file.content, "utf8");
    normalized.push({ path: normalizedPath, content: file.content });
  }
  return normalized;
}

function parseTestResults(steps = []) {
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  const patterns = [
    /(?:(\d+)\s+passed)[^\n]*/gi,
    /(?:(\d+)\s+failed)[^\n]*/gi,
    /(?:(\d+)\s+skipped)[^\n]*/gi,
  ];

  for (const step of steps) {
    const combined = `${step.stdout_excerpt || ""}\n${step.stderr_excerpt || ""}`;
    for (const match of combined.matchAll(patterns[0])) passed += Number(match[1] || 0);
    for (const match of combined.matchAll(patterns[1])) failed += Number(match[1] || 0);
    for (const match of combined.matchAll(patterns[2])) skipped += Number(match[1] || 0);
  }

  return { passed, failed, skipped };
}

function detectBuiltArtifacts(rootDir) {
  const candidates = ["dist", "build", ".next", ".output"];
  return candidates
    .filter((name) => {
      try {
        return fsSync.existsSync(path.join(rootDir, name));
      } catch {
        return false;
      }
    })
    .map((name) => `${name}/`);
}

function computeEvidenceHash({ taskId, stage, files, commands, steps, testResults, runtime, secretScan }) {
  const manifest = {
    taskId,
    stage,
    runtime,
    commands,
    files: files.map((file) => ({ path: file.path, sha256: sha256(file.content) })),
    steps: steps.map((step) => ({
      cmd: step.cmd,
      exit_code: step.exit_code,
      duration_ms: step.duration_ms,
      stdout_excerpt: step.stdout_excerpt,
      stderr_excerpt: step.stderr_excerpt,
      timed_out: step.timed_out,
    })),
    testResults,
    secretScan: {
      findings_count: secretScan?.findings_count || 0,
      findings: Array.isArray(secretScan?.findings) ? secretScan.findings : [],
      scanners: Array.isArray(secretScan?.scanners) ? secretScan.scanners : [],
    },
  };
  return `sha256:${sha256(JSON.stringify(manifest))}`;
}

async function commandExists(cmd, cwd) {
  const result = await runCommand(`command -v ${cmd}`, { cwd, timeoutMs: 5_000 });
  return result.exit_code === 0;
}

function normalizeFinding({
  scanner,
  ruleId,
  description,
  file,
  line,
  match,
  fingerprint,
}) {
  return {
    scanner,
    rule_id: ruleId || "unknown_rule",
    description: description || "secret_or_pii_detected",
    file: file || null,
    line: Number.isFinite(Number(line)) ? Number(line) : null,
    match_excerpt: clip(match, 160),
    fingerprint: fingerprint || sha256(`${scanner}|${file}|${line}|${match}`),
  };
}

function parseGitleaksReport(rawReport) {
  if (!rawReport) return [];
  let parsed;
  try {
    parsed = JSON.parse(rawReport);
  } catch {
    return [];
  }
  const findings = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.findings) ? parsed.findings : [];
  return findings.map((item) =>
    normalizeFinding({
      scanner: "gitleaks_v8",
      ruleId: item?.RuleID,
      description: item?.Description || item?.RuleID,
      file: item?.File,
      line: item?.StartLine,
      match: item?.Secret || item?.Match,
      fingerprint: item?.Fingerprint,
    }),
  );
}

function parseTrufflehogReport(rawReport) {
  if (!rawReport) return [];
  const findings = [];
  for (const line of String(rawReport).split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const item = JSON.parse(trimmed);
      findings.push(
        normalizeFinding({
          scanner: "trufflehog_v3",
          ruleId: item?.DetectorName || item?.SourceType,
          description: item?.DetectorDescription || item?.DetectorName,
          file: item?.SourceMetadata?.Data?.Filesystem?.file || item?.SourceMetadata?.Data?.Github?.file || null,
          line: item?.SourceMetadata?.Data?.Filesystem?.line || null,
          match: item?.Raw || item?.Redacted || item?.Verified || "",
          fingerprint: item?.SourceID ? sha256(`${item.SourceID}|${item.DetectorName}|${item.Raw || ""}`) : null,
        }),
      );
    } catch {
      continue;
    }
  }
  return findings;
}

function parseGitleaksAllowlist(files = []) {
  const allowlistFile = files.find((file) => /(^|\/)\.gitleaks\.toml$/i.test(file.path));
  if (!allowlistFile) return [];
  const patterns = [];
  for (const match of String(allowlistFile.content || "").matchAll(/path\s*=\s*["']([^"']+)["']/g)) {
    patterns.push(match[1]);
  }
  for (const match of String(allowlistFile.content || "").matchAll(/'''([^']+)'''/g)) {
    patterns.push(match[1]);
  }
  return patterns.filter(Boolean);
}

function isAllowlistedPath(filePath, allowlist = []) {
  return allowlist.some((pattern) => String(filePath || "").includes(pattern));
}

export function heuristicSecretScan(files = []) {
  const findings = [];
  const allowlist = parseGitleaksAllowlist(files);
  for (const file of files) {
    if (isAllowlistedPath(file.path, allowlist)) continue;
    const lines = String(file.content || "").split("\n");
    lines.forEach((line, index) => {
      for (const candidate of HEURISTIC_SECRET_PATTERNS) {
        const matches = countMatches(line, candidate.pattern);
        for (const match of matches) {
          findings.push(
            normalizeFinding({
              scanner: "heuristic_v1",
              ruleId: candidate.kind,
              description: `heuristic_${candidate.kind}`,
              file: file.path,
              line: index + 1,
              match: match[0],
            }),
          );
        }
      }
    });
  }
  return findings;
}

export async function scanSecrets({ rootDir, files, timeoutMs = SECRET_SCAN_TIMEOUT_MS }) {
  const scannerResults = [];
  let findings = [];

  if (await commandExists("gitleaks", rootDir)) {
    const reportPath = path.join(rootDir, "gitleaks.report.json");
    const step = await runCommand(
      `gitleaks detect --source=. --no-git --report-format json --report-path ${JSON.stringify(reportPath)}`,
      { cwd: rootDir, timeoutMs },
    );
    let report = "";
    try {
      report = await fs.readFile(reportPath, "utf8");
    } catch {
      report = "";
    }
    const parsed = parseGitleaksReport(report);
    findings = findings.concat(parsed);
    scannerResults.push({
      scanner: "gitleaks_v8",
      exit_code: step.exit_code,
      findings_count: parsed.length,
      stdout_excerpt: step.stdout_excerpt,
      stderr_excerpt: step.stderr_excerpt,
    });
  }

  if (await commandExists("trufflehog", rootDir)) {
    const reportPath = path.join(rootDir, "trufflehog.report.ndjson");
    const step = await runCommand(
      `trufflehog filesystem --json . > ${JSON.stringify(reportPath)} 2>/dev/null`,
      { cwd: rootDir, timeoutMs },
    );
    let report = "";
    try {
      report = await fs.readFile(reportPath, "utf8");
    } catch {
      report = "";
    }
    const parsed = parseTrufflehogReport(report);
    findings = findings.concat(parsed);
    scannerResults.push({
      scanner: "trufflehog_v3",
      exit_code: step.exit_code,
      findings_count: parsed.length,
      stdout_excerpt: step.stdout_excerpt,
      stderr_excerpt: step.stderr_excerpt,
    });
  }

  if (scannerResults.length === 0) {
    const heuristicFindings = heuristicSecretScan(files);
    findings = findings.concat(heuristicFindings);
    scannerResults.push({
      scanner: "heuristic_v1",
      exit_code: heuristicFindings.length ? 1 : 0,
      findings_count: heuristicFindings.length,
      stdout_excerpt: "",
      stderr_excerpt: "",
    });
  }

  const deduped = [];
  const seen = new Set();
  for (const finding of findings) {
    const key = finding.fingerprint || sha256(JSON.stringify(finding));
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(finding);
  }

  return {
    findings: deduped,
    findings_count: deduped.length,
    scanners: scannerResults,
  };
}

export async function runCommand(cmd, { cwd, timeoutMs }) {
  const startedAt = Date.now();
  return await new Promise((resolve) => {
    const child = spawn("/bin/sh", ["-lc", cmd], {
      cwd,
      env: {
        ...process.env,
        CI: "true",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 3000).unref();
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });

    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        cmd,
        exit_code: typeof code === "number" ? code : 1,
        stdout_excerpt: clip(stdout),
        stderr_excerpt: clip(stderr),
        duration_ms: Date.now() - startedAt,
        timed_out: timedOut,
        signal: signal || null,
      });
    });
  });
}

export function normalizeVerifyRequest(body = {}) {
  const files = Array.isArray(body.files) ? body.files : [];
  return {
    task_id: String(body.task_id || "").trim(),
    stage: String(body.stage || "").trim(),
    runtime: body.runtime ? String(body.runtime).trim() : null,
    files,
    timeout_seconds: Math.max(1, Math.min(Number(body.timeout_seconds || DEFAULT_TIMEOUT_SECONDS), DEFAULT_TIMEOUT_SECONDS)),
    commands: Array.isArray(body.commands) ? body.commands.map((item) => String(item)) : [],
  };
}

export async function verifyBuild(body = {}) {
  const request = normalizeVerifyRequest(body);
  if (!request.task_id) {
    return {
      pass: false,
      verification_status: "invalid_request",
      error_code: "missing_task_id",
      steps: [],
      artifacts_built: [],
      test_results: { passed: 0, failed: 0, skipped: 0 },
      evidence_hash: `sha256:${sha256("missing_task_id")}`,
    };
  }
  if (!request.stage) {
    return {
      pass: false,
      verification_status: "invalid_request",
      error_code: "missing_stage",
      steps: [],
      artifacts_built: [],
      test_results: { passed: 0, failed: 0, skipped: 0 },
      evidence_hash: `sha256:${sha256("missing_stage")}`,
    };
  }
  if (!request.files.length) {
    return {
      pass: false,
      verification_status: "completed",
      error_code: "missing_files",
      steps: [],
      artifacts_built: [],
      test_results: { passed: 0, failed: 0, skipped: 0 },
      evidence_hash: `sha256:${sha256("missing_files")}`,
    };
  }

  const rootDir = await fs.mkdtemp(path.join(os.tmpdir(), "urbe-build-verifier-"));
  try {
    const files = await materializeFiles(rootDir, request.files);
    const runtime = detectRuntime(files, request.runtime);
    const commands = buildCommandPlan({
      runtime,
      files,
      commands: request.commands,
      stage: request.stage,
    });
    const timeoutMs = request.timeout_seconds * 1000;
    const steps = [];

    for (const cmd of commands) {
      const step = await runCommand(cmd, { cwd: rootDir, timeoutMs });
      steps.push(step);
      if (step.exit_code !== 0) {
        break;
      }
    }

    const testResults = parseTestResults(steps);
    const artifactsBuilt = detectBuiltArtifacts(rootDir);
    const secretScan = await scanSecrets({ rootDir, files });
    const pass = steps.every((step) => step.exit_code === 0) && secretScan.findings_count === 0;
    const evidenceHash = computeEvidenceHash({
      taskId: request.task_id,
      stage: request.stage,
      runtime,
      files,
      commands,
      steps,
      testResults,
      secretScan,
    });

    return {
      pass,
      verification_status: "completed",
      error_code: secretScan.findings_count > 0 ? "secret_scan_failed" : undefined,
      task_id: request.task_id,
      stage: request.stage,
      runtime,
      commands,
      steps,
      artifacts_built: artifactsBuilt,
      test_results: testResults,
      secret_scan: secretScan,
      evidence_hash: evidenceHash,
    };
  } finally {
    await fs.rm(rootDir, { recursive: true, force: true });
  }
}
