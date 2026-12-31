import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { run } from "../src/index.mjs";
import { STATUS_MESSAGES } from "../src/summary.mjs";

const response = (status, body, headers = {}) =>
  new Response(body == null ? "" : typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

const rpc = (result) => response(200, { jsonrpc: "2.0", id: 1, result });

async function execute(handler, inputs = {}) {
  const dir = mkdtempSync(join(tmpdir(), "rsa-render-"));
  const summary = join(dir, "summary");
  const event = join(dir, "event.json");
  writeFileSync(summary, "");
  writeFileSync(event, JSON.stringify({
    number: 1,
    pull_request: { number: 1, head: { repo: { full_name: "owner/repo" } } },
  }));
  const env = {
    "INPUT_URL": "example.com",
    "INPUT_PR-COMMENT": "true",
    "INPUT_GITHUB-TOKEN": "test-token",
    GITHUB_STEP_SUMMARY: summary,
    GITHUB_EVENT_NAME: "pull_request",
    GITHUB_EVENT_PATH: event,
    GITHUB_REPOSITORY: "owner/repo",
  };
  for (const [k, v] of Object.entries(inputs)) env["INPUT_" + k.toUpperCase()] = v;
  let comment = "";
  const logs = [];
  const calls = [];
  let clock = 0;
  const fetchImpl = async (url, opts = {}) => {
    url = String(url);
    if (url.startsWith("https://api.github.com/")) {
      if (opts.method === "GET") return response(200, []);
      comment = JSON.parse(opts.body).body;
      return response(201, { id: 1 });
    }
    calls.push(url);
    return handler(url, opts);
  };
  const result = await run({
    env,
    fetchImpl,
    logger: { log: (m) => logs.push(String(m)) },
    sleep: async (ms) => { clock += ms; },
    now: () => clock,
  });
  return { result, summary: readFileSync(summary, "utf8"), comment, logs, calls };
}

// Render with GitHub's own GFM renderer. Use gh when it is installed and authenticated;
// otherwise call the same public Markdown endpoint, which needs no credentials.
async function renderGitHub(text) {
  const context = "saahilgoel/rootscan-scan-action";
  const body = JSON.stringify({ text, mode: "gfm", context });
  const gh = spawnSync("gh", ["api", "markdown", "--input", "-"], {
    input: body,
    encoding: "utf8",
    timeout: 30000,
    env: process.env,
  });
  if (gh.status === 0 && gh.stdout) return gh.stdout;
  let last = "";
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch("https://api.github.com/markdown", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/vnd.github+json" },
        body,
        signal: AbortSignal.timeout(30000),
      });
      if (res.ok) return await res.text();
      last = "HTTP " + res.status;
    } catch (e) {
      last = e.message;
    }
  }
  throw new Error("GitHub Markdown rendering failed: " + last);
}

const decode = (s) => s
  .replace(/&lt;/g, "<")
  .replace(/&gt;/g, ">")
  .replace(/&quot;/g, '"')
  .replace(/&#39;/g, "'")
  .replace(/&amp;/g, "&")
  .replace(/\u200b/g, "");

const titles = [
  "[click](https://example.org/click)",
  "bare https://example.org/untagged",
  "www.example.org",
  "~~struck~~",
  "@octocat",
  "person@example.org WWW.EXAMPLE.ORG ~single~",
  "<img src=x onerror=alert(1)> **bold** _italic_ GH-1 #1",
  "saahilgoel/rootscan#1 d78007fe15095c89eb1e87a51f2175ded87c49c2",
];

function findingsHtml(html) {
  const from = html.indexOf("Findings</h3>");
  assert.ok(from >= 0, "rendered findings section");
  const to = html.indexOf("Note: Rootscan may return", from);
  return html.slice(from, to < 0 ? undefined : to);
}

test("untrusted text renders literally in GitHub HTML for the job summary and PR comment", async () => {
  const data = {
    status: "complete",
    target: { host: "example.com", reachable: true },
    grade: "@octocat ~~D~~",
    score: "www.example.org",
    findings: titles.map((title) => ({ severity: "low", title })),
  };
  const out = await execute(() => response(200, data));
  assert.equal(out.result.status, "complete");
  assert.ok(out.summary);
  assert.ok(out.comment);

  for (const [medium, md] of [["job_summary", out.summary], ["pr_comment", out.comment]]) {
    const html = await renderGitHub(md);
    const links = [...html.matchAll(/<a\b[^>]*>/gi)].map((m) => m[0]);
    assert.equal(links.length, 2, medium + ": only the two Rootscan links are rendered\n" + html);
    for (const link of links) {
      const href = decode((link.match(/href="([^"]*)"/) || [])[1] || "");
      const u = new URL(href);
      assert.equal(u.hostname, "rootscan.ai", link);
      assert.equal(u.searchParams.get("utm_source"), "github-action");
      assert.equal(u.searchParams.get("utm_medium"), medium);
    }
    assert.doesNotMatch(html, /<(?:del|s|em|img|script)\b/i, medium);
    assert.doesNotMatch(html, /user-mention|team-mention|github\.com\/octocat/i, medium);

    const items = [...findingsHtml(html).matchAll(/<li[^>]*>([\s\S]*?)<\/li>/gi)].map((m) => m[1]);
    assert.equal(items.length, titles.length);
    items.forEach((item, i) => {
      assert.doesNotMatch(item, /<a\b|<del\b|<em\b|<img\b/i);
      const text = decode(item.replace(/<[^>]+>/g, "")).trim();
      assert.equal(text, "low: " + titles[i]);
    });
    const plain = decode(html.replace(/<[^>]+>/g, ""));
    assert.ok(plain.includes("Grade: " + data.grade));
    assert.ok(plain.includes("Score: " + data.score + "/100"));
  }
});

test("GitHub rendering control detects the unsafe markup before sanitizing", async () => {
  const html = await renderGitHub(titles.slice(0, 5).map((t) => "- " + t).join("\n"));
  assert.match(html, /<a\b/);
  assert.match(html, /<del>/);
  assert.match(html, /user-mention/);
});

const refusalCases = [
  { code: 429, body: null, headers: { "retry-after": "37" }, status: "rate_limited", reason: "rate_limited", retry: 37 },
  { code: 429, body: { error: "rate_limited", retryAfterSeconds: 42 }, headers: { "retry-after": "37" }, status: "rate_limited", reason: "rate_limited", retry: 42 },
  { code: 429, body: "<html>too many requests</html>", headers: {}, status: "rate_limited", reason: "rate_limited" },
  { code: 400, body: null, headers: {}, status: "blocked", reason: "blocked" },
  { code: 400, body: { error: "blocked" }, headers: {}, status: "blocked", reason: "blocked" },
  { code: 503, body: null, headers: {}, status: "failed", reason: "paused" },
  { code: 503, body: "Service unavailable", headers: {}, status: "failed", reason: "paused" },
  { code: 503, body: { error: "paused" }, headers: {}, status: "failed", reason: "paused" },
];

for (const stage of ["initialize", "notifications/initialized", "tools/call"]) {
  test("MCP polling refusals during " + stage + " match the initial request", async () => {
    for (const c of refusalCases) {
      const refusal = () => response(c.code, c.body, c.headers);
      const initial = await execute(refusal);
      for (const failOn of ["none", "high"]) {
        const polled = await execute((url, opts) => {
          if (url.startsWith("https://app.rootscan.ai/")) {
            return response(202, { status: "running", scanId: "abc123" });
          }
          assert.equal(url, "https://mcp.rootscan.ai/mcp");
          const msg = JSON.parse(opts.body);
          if (msg.method === stage) return refusal();
          if (msg.method === "initialize") return rpc({ protocolVersion: "2026-07-28" });
          if (msg.method === "notifications/initialized") return new Response("", { status: 202 });
          assert.equal(msg.params.name, "get_scan_result");
          return failure();
        }, { "fail-on": failOn });

        const label = stage + " HTTP " + c.code + " " + JSON.stringify(c.body);
        assert.equal(polled.result.status, c.status, label);
        assert.equal(polled.result.reason, c.reason, label);
        assert.equal(polled.result.status, initial.result.status, label);
        assert.equal(polled.result.reason, initial.result.reason, label);
        assert.equal(polled.summary, initial.summary, label);
        assert.equal(polled.comment, initial.comment, label);
        assert.equal(polled.result.grade, "");
        assert.equal(polled.result["findings-count"], "");
        assert.equal(polled.result.exitCode, failOn === "none" ? 0 : 1);
        assert.ok(polled.summary.includes(STATUS_MESSAGES[c.reason]));
        assert.ok(!polled.summary.includes(STATUS_MESSAGES.network));
        if (c.retry) {
          assert.ok(polled.summary.includes("retry after " + c.retry + " seconds"), label);
        } else {
          assert.ok(!polled.summary.includes("retry after"), label);
        }
        assert.equal(polled.calls.filter((u) => u.startsWith("https://app.rootscan.ai/")).length, 1);
        const stages = ["initialize", "notifications/initialized", "tools/call"];
        assert.equal(polled.calls.length, 1 + stages.indexOf(stage) + 1, "stops polling after refusal");
      }
    }
  });
}

function failure() {
  throw new Error("unexpected MCP refusal stage");
}
