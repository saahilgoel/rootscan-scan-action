// Rootscan free scan GitHub Action entrypoint (runs.using: node24, plain ESM, zero dependencies).
//
// Flow: validate inputs (invalid config exits 1 before any request) -> one anonymous
// GET https://app.rootscan.ai/scan/<host>.json -> if still running, poll ONLY that scan with MCP
// get_scan_result (>= 10 s apart, internal total limit 180 s) -> outputs, job summary, optional PR
// comment -> exit code.
//
// Exit code: a completed scan fails only if `fail-on` is met. An incomplete scan warns and exits 0
// with the default `fail-on: none`; with an explicit severity threshold it exits 1.
//
// The Action never fetches the scanned site, sends no credentials, cookies or GitHub token to
// Rootscan, and never falls back to another endpoint or host.

import { appendFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { McpClient, McpHttpError } from "./mcp-client.mjs";
import { buildSummary, STATUS_MESSAGES } from "./summary.mjs";
import { failOnBreached, parseFailOn, parseBool, FAIL_ON_VALUES } from "./fail-on.mjs";
import { parseTarget, sameSite } from "./target.mjs";
import { forLog } from "./sanitize.mjs";
import { freeScanLink, pentestLink } from "./links.mjs";
import { upsertComment } from "./comment.mjs";

export const ACTION_VERSION = "1.0.0-rc.2";
export const JSON_BASE = "https://app.rootscan.ai/scan/";
export const MCP_ENDPOINT = "https://mcp.rootscan.ai/mcp";
const MIN_POLL_INTERVAL_MS = 10_000;
export const TOTAL_WAIT_MS = 180_000;
const REQUEST_TIMEOUT_MS = 60_000;

function rawInput(env, name) {
  // GitHub names inputs INPUT_<UPPERCASE>, keeping hyphens (fail-on -> INPUT_FAIL-ON).
  const v = env[`INPUT_${name.toUpperCase()}`];
  return typeof v === "string" ? v : "";
}

function setOutput(env, name, value) {
  if (!env.GITHUB_OUTPUT) return;
  const delim = `ghadelimiter_${randomUUID()}`;
  appendFileSync(env.GITHUB_OUTPUT, `${name}<<${delim}\n${String(value)}\n${delim}\n`, "utf8");
}

function writeSummary(env, markdown) {
  if (!env.GITHUB_STEP_SUMMARY) return;
  appendFileSync(env.GITHUB_STEP_SUMMARY, markdown + "\n", "utf8");
}

function retryAfter(res, body) {
  const fromBody = Number(body && body.retryAfterSeconds);
  if (Number.isFinite(fromBody) && fromBody > 0) return fromBody;
  const h = res && res.headers && res.headers.get ? Number(res.headers.get("retry-after")) : NaN;
  return Number.isFinite(h) && h > 0 ? h : undefined;
}

async function getJson(fetchImpl, url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      headers: { accept: "application/json", "user-agent": `rootscan-scan-action/${ACTION_VERSION}` },
      redirect: "manual",
      signal: controller.signal,
    });
    const text = await res.text();
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    return { res, body };
  } finally {
    clearTimeout(timer);
  }
}

// Map an HTTP response + body to a normalised result.
export function interpret(host, res, body) {
  const code = res ? res.status : 0;
  if (code >= 300 && code < 400) return { status: "failed", reason: "malformed" };
  if (!body || typeof body !== "object") {
    if (code === 429) return { status: "rate_limited", reason: "rate_limited", retryAfterSeconds: retryAfter(res, null) };
    if (code === 503) return { status: "failed", reason: "paused" };
    if (code === 400) return { status: "blocked", reason: "blocked" };
    return { status: "failed", reason: "malformed" };
  }
  const s = String(body.status || "");
  const err = String(body.error || "");
  if (s === "complete") {
    const targetHost = body.target && typeof body.target.host === "string" ? body.target.host : "";
    if (targetHost && !sameSite(targetHost, host)) return { status: "failed", reason: "redirected" };
    if (body.target && body.target.reachable === false) return { status: "failed", reason: "unreachable" };
    const findings = Array.isArray(body.findings) ? body.findings : [];
    return {
      status: "complete",
      grade: body.grade != null ? String(body.grade) : "",
      score: body.score != null ? String(body.score) : "",
      findings,
      scanId: typeof body.scanId === "string" ? body.scanId : "",
    };
  }
  if (s === "running") {
    return {
      status: "running",
      reason: "running",
      scanId: typeof body.scanId === "string" ? body.scanId : "",
      retryAfterSeconds: retryAfter(res, body),
    };
  }
  if (code === 429 || err === "rate_limited" || err === "busy") {
    return { status: "rate_limited", reason: "rate_limited", retryAfterSeconds: retryAfter(res, body) };
  }
  if (code === 400 || err === "blocked") return { status: "blocked", reason: "blocked" };
  if (code === 503 || err === "paused") return { status: "failed", reason: "paused" };
  if (err === "unreachable" || (body.target && body.target.reachable === false)) return { status: "failed", reason: "unreachable" };
  return { status: "failed", reason: "failed" };
}

export async function run({ env = {}, fetchImpl, logger = console, sleep, now } = {}) {
  const log = (msg) => logger.log(`[rootscan] ${msg}`);
  const warn = (msg) => logger.log(`::warning::[rootscan] ${msg}`);
  const error = (msg) => logger.log(`::error::[rootscan] ${msg}`);
  const wait = sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const clock = now || (() => Date.now());
  const doFetch = fetchImpl || globalThis.fetch;

  // ---- configuration (invalid -> exit 1, nothing sent) ----
  const failOn = parseFailOn(rawInput(env, "fail-on"));
  if (failOn === null) {
    error(`Invalid input \`fail-on\`. Valid values: ${FAIL_ON_VALUES.join(", ")}.`);
    return { exitCode: 1, status: "failed", configError: true };
  }
  const prComment = parseBool(rawInput(env, "pr-comment"), false);
  if (prComment === null) {
    error("Invalid input `pr-comment`. Valid values: true, false.");
    return { exitCode: 1, status: "failed", configError: true };
  }
  const target = parseTarget(rawInput(env, "url"));
  if (!target.ok) {
    error(target.reason);
    return { exitCode: 1, status: "failed", configError: true };
  }
  const host = target.host;
  const started = clock();

  // ---- one initial JSON request ----
  let result;
  try {
    const { res, body } = await getJson(doFetch, `${JSON_BASE}${encodeURIComponent(host)}.json`);
    result = interpret(host, res, body);
  } catch (e) {
    result = { status: "failed", reason: e && e.name === "AbortError" ? "network" : "network" };
  }

  // ---- poll the same scan through MCP get_scan_result while running ----
  if (result.status === "running" && result.scanId) {
    const deadline = started + TOTAL_WAIT_MS;
    let scanId = result.scanId;
    let client = null;
    while (result.status === "running" && clock() < deadline) {
      const retryMs = Math.max(MIN_POLL_INTERVAL_MS, (Number(result.retryAfterSeconds) || 0) * 1000);
      if (clock() + retryMs >= deadline) break;
      await wait(retryMs);
      try {
        if (!client) {
          client = new McpClient({ endpoint: MCP_ENDPOINT, fetchImpl: doFetch, logger: { log() {} }, clientVersion: ACTION_VERSION });
          await client.initialize();
        }
        const out = await client.callTool("get_scan_result", { scanId });
        const sc = (out && out.structuredContent) || null;
        if (!sc || typeof sc !== "object") {
          result = { status: "failed", reason: "malformed" };
          break;
        }
        const next = interpret(host, { status: 200, headers: null }, sc);
        if (sc.scanId && typeof sc.scanId === "string") scanId = sc.scanId;
        // Polling never starts a new scan and never switches endpoint on refusal.
        result = next;
      } catch (e) {
        result = e instanceof McpHttpError
          ? interpret(host, e.res, e.body)
          : { status: "failed", reason: "network" };
        break;
      }
    }
    if (result.status === "running") result = { status: "running", reason: "running" };
  } else if (result.status === "running") {
    result = { status: "running", reason: "running" };
  }

  const complete = result.status === "complete";
  const findings = complete ? result.findings || [] : [];

  if (complete) {
    log(`Result: complete, grade ${forLog(result.grade)}, score ${forLog(result.score)}, ${findings.length} finding(s).`);
    for (const f of findings.slice(0, 10)) log(`  - [${forLog(f && f.severity)}] ${forLog(f && f.title)}`);
  } else {
    log(`Result: ${forLog(result.status)} (${forLog(result.reason || result.status)}).`);
  }

  const summaryInput = { host, ...result, findings };
  writeSummary(env, buildSummary(summaryInput, "job_summary"));

  const reportUrl = freeScanLink(host, "action_output");
  const pentestUrl = pentestLink("action_output");
  const outputs = {
    status: result.status,
    grade: complete ? result.grade || "" : "",
    score: complete ? result.score || "" : "",
    "findings-count": complete ? String(findings.length) : "",
    "report-url": reportUrl,
    "pentest-url": pentestUrl,
  };
  for (const [k, v] of Object.entries(outputs)) setOutput(env, k, v);

  let exitCode = 0;
  if (complete) {
    if (failOnBreached(findings, failOn)) {
      error(`fail-on=${failOn}: a finding at or above ${failOn} was reported.`);
      exitCode = 1;
    }
  } else {
    const msg = `${STATUS_MESSAGES[result.reason] || STATUS_MESSAGES[result.status] || STATUS_MESSAGES.failed}`;
    if (failOn === "none") {
      warn(`${msg} (fail-on is none, so the step does not fail.)`);
    } else {
      error(`${msg} fail-on=${failOn} was requested, so the step fails because there is no result to gate on.`);
      exitCode = 1;
    }
  }

  if (prComment) {
    await upsertComment({ env, fetchImpl: doFetch, host, body: buildSummary(summaryInput, "pr_comment"), logger });
  }

  return { exitCode, ...outputs, host, reason: result.reason };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  run({ env: process.env, fetchImpl: globalThis.fetch, logger: console })
    .then((r) => process.exit(r.exitCode || 0))
    .catch(() => {
      // Never fail the job on an unexpected internal error unless the workflow asked to gate.
      const gating = (parseFailOn(process.env["INPUT_FAIL-ON"]) || "none") !== "none";
      console.log(`::${gating ? "error" : "warning"}::[rootscan] Unexpected internal error; no result is available.`);
      process.exit(gating ? 1 : 0);
    });
}
