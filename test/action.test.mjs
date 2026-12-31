import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { run } from "../src/index.mjs";
import { parseTarget } from "../src/target.mjs";
import { PRICE_LINE } from "../src/links.mjs";

function jsonRes(status, body, headers = {}) {
  return new Response(body == null ? "" : typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function harness(handler, extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), "rsa-"));
  const out = join(dir, "out");
  const sum = join(dir, "sum");
  writeFileSync(out, "");
  writeFileSync(sum, "");
  const calls = [];
  const logs = [];
  const fetchImpl = async (url, opts = {}) => {
    calls.push({ url: String(url), opts });
    return handler(String(url), opts, calls.length);
  };
  const env = { GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum, ...extraEnv };
  const logger = { log: (m) => logs.push(String(m)), error: (m) => logs.push(String(m)) };
  let clock = 0;
  const sleep = async (ms) => {
    clock += ms;
  };
  return {
    calls,
    logs,
    env,
    async run(inputs) {
      for (const [k, v] of Object.entries(inputs)) env[`INPUT_${k.toUpperCase()}`] = v;
      return run({ env, fetchImpl, logger, sleep, now: () => clock });
    },
    outputs() {
      const txt = readFileSync(out, "utf8");
      const o = {};
      const re = /^([^<]+)<<(\S+)\n([\s\S]*?)\n\2$/gm;
      let m;
      while ((m = re.exec(txt))) o[m[1]] = m[3];
      return o;
    },
    summary() {
      return readFileSync(sum, "utf8");
    },
  };
}

const complete = (findings = [], extra = {}) => ({
  status: "complete",
  scanId: "abc123",
  target: { host: "example.com", finalUrl: "https://example.com/", reachable: true },
  grade: "D",
  score: 48,
  findings,
  reportUrl: "https://app.rootscan.ai/r/abc123?utm_source=mcp&utm_medium=tool&utm_campaign=scan_website",
  ...extra,
});

test("parseTarget accepts and normalises", () => {
  assert.deepEqual(parseTarget("https://Example.ORG/path?token=test#section"), { ok: true, host: "example.org" });
  assert.deepEqual(parseTarget("Sub.Example.com."), { ok: true, host: "sub.example.com" });
  assert.deepEqual(parseTarget("bücher.de"), { ok: true, host: "xn--bcher-kva.de" });
});

test("parseTarget rejects bad input without echoing it", () => {
  for (const bad of ["", "a.com b.com", "a.com,b.com", "ftp://example.com", "https://user:secretpw@example.com", "https://example.com:8443", "javascript:alert(1)", "exa mple.com", "example.com\u0007", "//example.com"]) {
    const r = parseTarget(bad);
    assert.equal(r.ok, false, bad);
    assert.ok(!r.reason.includes("secretpw"));
  }
});

test("complete scan: outputs, summary fields, links, price", async () => {
  const h = harness(() => jsonRes(200, complete([{ severity: "low", title: "No CSP" }, { severity: "high", title: "Exposed .env" }])));
  const r = await h.run({ url: "https://example.com" });
  assert.equal(r.exitCode, 0);
  const o = h.outputs();
  assert.equal(o.status, "complete");
  assert.equal(o.grade, "D");
  assert.equal(o.score, "48");
  assert.equal(o["findings-count"], "2");
  assert.equal(o["report-url"], "https://rootscan.ai/free-scan?url=example.com&utm_source=github-action&utm_medium=action_output&utm_campaign=free_scan_action&utm_content=free_scan");
  assert.equal(o["pentest-url"], "https://rootscan.ai/pricing/?utm_source=github-action&utm_medium=action_output&utm_campaign=free_scan_action&utm_content=pentest");
  const s = h.summary();
  for (const needle of ["## Rootscan free scan", "`example.com`", "**Status:** complete", "**Grade:** D", "**Score:** 48/100", "**Findings:** 2", "| critical | 0 |", "| high | 1 |", "| low | 1 |", "This is a free passive check of a public website. It is not a pentest. No findings does not mean the site is secure.", "[View the free scan on Rootscan](https://rootscan.ai/free-scan?url=example.com&utm_source=github-action&utm_medium=job_summary&utm_campaign=free_scan_action&utm_content=free_scan)", "[See paid pentests](https://rootscan.ai/pricing/?utm_source=github-action&utm_medium=job_summary&utm_campaign=free_scan_action&utm_content=pentest)", PRICE_LINE, "may return a recent result"]) {
    assert.ok(s.includes(needle), needle);
  }
  assert.ok(s.indexOf("**high**") < s.indexOf("**low**"), "highest severity first");
  assert.ok(!s.includes("utm_source=mcp"));
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].url, "https://app.rootscan.ai/scan/example.com.json");
  const hd = h.calls[0].opts.headers;
  assert.ok(!Object.keys(hd).some((k) => /auth|cookie/i.test(k)));
  assert.match(hd["user-agent"], /^rootscan-scan-action\//);
});

test("default fail-on never fails on findings, even critical", async () => {
  const h = harness(() => jsonRes(200, complete([{ severity: "critical", title: "x" }])));
  const r = await h.run({ url: "example.com" });
  assert.equal(r.exitCode, 0);
});

test("fail-on thresholds", async () => {
  const cases = [
    ["high", "critical", 1], ["high", "high", 1], ["high", "medium", 0], ["high", "low", 0], ["high", "info", 0],
    ["low", "info", 0], ["low", "low", 1], ["medium", "medium", 1], ["critical", "high", 0], ["none", "critical", 0],
  ];
  for (const [fo, sev, code] of cases) {
    const h = harness(() => jsonRes(200, complete([{ severity: sev, title: "t" }])));
    const r = await h.run({ url: "example.com", "fail-on": fo });
    assert.equal(r.exitCode, code, `${fo}/${sev}`);
  }
});

test("unknown fail-on or bad boolean fails before any request", async () => {
  for (const inputs of [{ url: "example.com", "fail-on": "severe" }, { url: "example.com", "fail-on": "info" }, { url: "example.com", "pr-comment": "yes" }]) {
    const h = harness(() => jsonRes(200, complete()));
    const r = await h.run(inputs);
    assert.equal(r.exitCode, 1);
    assert.equal(h.calls.length, 0);
  }
});

test("invalid url fails before any request and is not echoed", async () => {
  const h = harness(() => jsonRes(200, complete()));
  const r = await h.run({ url: "https://admin:hunter2@example.com" });
  assert.equal(r.exitCode, 1);
  assert.equal(h.calls.length, 0);
  assert.ok(!h.logs.join("\n").includes("hunter2"));
  assert.equal(h.summary(), "");
});

test("path, token and fragment are never sent or shown", async () => {
  const h = harness(() => jsonRes(200, complete([], { target: { host: "example.org", reachable: true } })));
  await h.run({ url: "example.org/path?token=test#section" });
  assert.equal(h.calls[0].url, "https://app.rootscan.ai/scan/example.org.json");
  const all = h.logs.join("\n") + h.summary() + JSON.stringify(h.outputs()) + h.calls.map((c) => c.url).join(" ");
  for (const leak of ["token=test", "/path", "section"]) assert.ok(!all.includes(leak), leak);
});

test("incomplete responses: status, empty outputs, exit behaviour, no fallback", async () => {
  const cases = [
    [() => jsonRes(429, { status: "failed", error: "rate_limited", retryAfterSeconds: 42 }), "rate_limited"],
    [() => jsonRes(429, { status: "failed", error: "busy" }), "rate_limited"],
    [() => jsonRes(400, { status: "failed", error: "blocked" }), "blocked"],
    [() => jsonRes(503, { status: "failed", error: "paused" }), "failed"],
    [() => jsonRes(200, { status: "failed", error: "unreachable", target: { host: "example.com", reachable: false } }), "failed"],
    [() => jsonRes(200, "<html>not json"), "failed"],
    [() => { throw new Error("ECONNRESET"); }, "failed"],
    [() => jsonRes(200, complete([], { target: { host: "other.example.net", reachable: true } })), "failed"],
  ];
  for (const [handler, status] of cases) {
    for (const fo of [undefined, "high"]) {
      const h = harness(handler);
      const inputs = { url: "example.com" };
      if (fo) inputs["fail-on"] = fo;
      const r = await h.run(inputs);
      const o = h.outputs();
      assert.equal(o.status, status);
      assert.equal(o.grade, "");
      assert.equal(o["findings-count"], "");
      assert.equal(r.exitCode, fo ? 1 : 0);
      assert.equal(h.calls.length, 1, "no fallback request");
      const s = h.summary();
      assert.ok(!s.includes("**Grade:**"));
      assert.ok(s.includes("no result"));
      assert.ok(s.includes("View the free scan on Rootscan"));
      assert.ok(h.logs.some((l) => l.startsWith(fo ? "::error::" : "::warning::")));
    }
  }
});

test("rate-limit summary shows retry delay", async () => {
  const h = harness(() => jsonRes(429, { status: "failed", error: "rate_limited", retryAfterSeconds: 42 }));
  await h.run({ url: "example.com" });
  assert.ok(h.summary().includes("retry after 42 seconds"));
});

function mcpRes(sc) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { structuredContent: sc } }), { status: 200, headers: { "content-type": "application/json" } });
}

test("running: polls get_scan_result only, >=10s apart, completes", async () => {
  let polls = 0;
  const h = harness((url, opts) => {
    if (url.startsWith("https://app.rootscan.ai/")) return jsonRes(202, { status: "running", scanId: "abc123", retryAfterSeconds: 3 });
    const msg = JSON.parse(opts.body);
    if (msg.method === "initialize") return mcpRes(undefined) && new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2026-07-28" } }), { status: 200, headers: { "content-type": "application/json" } });
    if (msg.method === "notifications/initialized") return new Response("", { status: 202 });
    assert.equal(msg.params.name, "get_scan_result");
    polls++;
    return polls < 2 ? mcpRes({ status: "running", scanId: "abc123" }) : mcpRes(complete([{ severity: "low", title: "a" }]));
  });
  const r = await h.run({ url: "example.com" });
  assert.equal(h.outputs().status, "complete");
  assert.equal(r.exitCode, 0);
  assert.ok(h.calls.every((c) => c.url.startsWith("https://app.rootscan.ai/scan/") || c.url === "https://mcp.rootscan.ai/mcp"));
});

test("running without scan id ends as running with no polling", async () => {
  const h = harness(() => jsonRes(202, { status: "running" }));
  const r = await h.run({ url: "example.com" });
  assert.equal(h.outputs().status, "running");
  assert.equal(r.exitCode, 0);
  assert.equal(h.calls.length, 1);
});

test("running past the internal limit ends as running", async () => {
  const h = harness((url, opts) => {
    if (url.startsWith("https://app.rootscan.ai/")) return jsonRes(202, { status: "running", scanId: "abc123" });
    const msg = JSON.parse(opts.body);
    if (msg.method === "notifications/initialized") return new Response("", { status: 202 });
    if (msg.method === "initialize") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2026-07-28" } }), { status: 200, headers: { "content-type": "application/json" } });
    return mcpRes({ status: "running", scanId: "abc123" });
  });
  const r = await h.run({ url: "example.com", "fail-on": "low" });
  assert.equal(h.outputs().status, "running");
  assert.equal(r.exitCode, 1);
});

test("finding text with HTML, markdown links and workflow commands renders as plain text", async () => {
  const h = harness(() => jsonRes(200, complete([{ severity: "low", title: "<img src=x onerror=alert(1)> [click](https://evil.example) ::error::boom" }])));
  await h.run({ url: "example.com" });
  const s = h.summary();
  assert.ok(!s.includes("<img"));
  assert.ok(!s.includes("[click](https://evil.example)"));
  assert.ok(!h.logs.join("\n").includes("::error::boom"));
  assert.ok(!s.includes("::error::"));
});

test("more than 10 findings are truncated with a count", async () => {
  const f = Array.from({ length: 13 }, (_, i) => ({ severity: "low", title: `finding ${i}` }));
  const h = harness(() => jsonRes(200, complete(f)));
  await h.run({ url: "example.com" });
  assert.ok(h.summary().includes("3 more findings"));
  assert.equal(h.outputs()["findings-count"], "13");
});

// ---- PR comments ----
function prEnv(dir, { fork = false, event = "pull_request" } = {}) {
  const p = join(dir, "event.json");
  writeFileSync(p, JSON.stringify({ number: 7, pull_request: { number: 7, head: { repo: { full_name: fork ? "someone/fork" : "owner/repo" } } } }));
  return { GITHUB_EVENT_NAME: event, GITHUB_EVENT_PATH: p, GITHUB_REPOSITORY: "owner/repo" };
}

test("PR comment: off by default; created then updated on rerun; fork/403 safe", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pr-"));
  const comments = [];
  const gh = [];
  const handler = (url, opts) => {
    if (url.startsWith("https://api.github.com")) {
      gh.push({ url, method: opts.method, body: opts.body });
      if (opts.method === "GET") return jsonRes(200, comments);
      if (opts.method === "POST") {
        const c = { id: 1, body: JSON.parse(opts.body).body, user: { type: "Bot", login: "github-actions[bot]" } };
        comments.push(c);
        return jsonRes(201, c);
      }
      comments[0].body = JSON.parse(opts.body).body;
      return jsonRes(200, comments[0]);
    }
    return jsonRes(200, complete([{ severity: "low", title: "a" }]));
  };
  let h = harness(handler, prEnv(dir));
  await h.run({ url: "example.com" });
  assert.equal(gh.length, 0, "no comment by default");

  h = harness(handler, prEnv(dir));
  await h.run({ url: "example.com", "pr-comment": "true", "github-token": "t" });
  assert.equal(comments.length, 1);
  assert.ok(comments[0].body.includes("<!-- rootscan-scan-action:example.com -->"));
  assert.ok(comments[0].body.includes("utm_medium=pr_comment"));
  assert.ok(!comments[0].body.includes("utm_medium=job_summary"));

  h = harness(handler, prEnv(dir));
  await h.run({ url: "example.com", "pr-comment": "true", "github-token": "t" });
  assert.equal(comments.length, 1, "rerun updates the same comment");
  assert.ok(gh.some((g) => g.method === "PATCH"));

  const before = gh.length;
  h = harness(handler, prEnv(dir, { fork: true }));
  let r = await h.run({ url: "example.com", "pr-comment": "true", "github-token": "t" });
  assert.equal(gh.length, before, "fork PR: no GitHub call");
  assert.equal(r.exitCode, 0);
  assert.ok(h.summary().includes("## Rootscan free scan"));

  h = harness((url, opts) => (url.startsWith("https://api.github.com") ? jsonRes(403, { message: "no" }) : jsonRes(200, complete())), prEnv(dir));
  r = await h.run({ url: "example.com", "pr-comment": "true", "github-token": "t" });
  assert.equal(r.exitCode, 0);
  assert.ok(h.summary().includes("## Rootscan free scan"));
  assert.ok(h.logs.some((l) => l.includes("HTTP 403")));
});

test("GitHub token is never sent to Rootscan", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pr-"));
  const h = harness((url) => (url.startsWith("https://api.github.com") ? jsonRes(200, []) : jsonRes(200, complete())), prEnv(dir));
  await h.run({ url: "example.com", "pr-comment": "true", "github-token": "sekrit-token" });
  for (const c of h.calls.filter((c) => !c.url.startsWith("https://api.github.com"))) {
    assert.ok(!JSON.stringify(c.opts.headers || {}).includes("sekrit-token"));
  }
});
