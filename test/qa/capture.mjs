// QA only: run the Action entrypoint and save its logs, outputs and job summary for inspection.
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { resolve, join } from "node:path";

const out = resolve(process.env.QA_DIR || "qa-output");
mkdirSync(out, { recursive: true });
const price = "Starts at $49. Typical custom apps around $149. Exact price shown before you pay.";

const cases = [
  { name: "default", url: "https://example.com", wantExit: 0, wantStatus: "complete" },
  { name: "opt-in-high", url: "https://example.com", failOn: "high", wantExit: 0, wantStatus: "complete" },
  { name: "opt-in-low", url: "https://example.com", failOn: "low", wantExit: 1, wantStatus: "complete" },
  { name: "live-server-blocked", url: "https://qa-blocked.internal", wantExit: 0, wantStatus: "blocked" },
  { name: "mocked-optout-default", url: "https://example.com", mock: true, wantExit: 0, wantStatus: "blocked" },
  { name: "mocked-optout-gated", url: "https://example.com", mock: true, failOn: "high", wantExit: 1, wantStatus: "blocked" },
];

let failed = false;
for (const c of cases) {
  const f = (n) => join(out, `${c.name}.${n}`);
  for (const n of ["summary.md", "outputs", "trace.jsonl"]) writeFileSync(f(n), "");
  const env = { ...process.env, INPUT_URL: c.url, GITHUB_OUTPUT: f("outputs"), GITHUB_STEP_SUMMARY: f("summary.md"), QA_TRACE: f("trace.jsonl"), NODE_OPTIONS: `--require=${resolve("test/qa/trace.cjs")}` };
  delete env["INPUT_FAIL-ON"];
  delete env["INPUT_PR-COMMENT"];
  if (c.failOn) env["INPUT_FAIL-ON"] = c.failOn;
  if (c.mock) env.QA_MOCK_OPTOUT = "1";
  const r = spawnSync(process.execPath, [resolve("src/index.mjs")], { env, encoding: "utf8" });
  const summary = readFileSync(f("summary.md"), "utf8");
  const outputs = {};
  const txt = readFileSync(f("outputs"), "utf8");
  for (const m of txt.matchAll(/^([^<]+)<<(\S+)\n([\s\S]*?)\n\2$/gm)) outputs[m[1]] = m[3];
  const trace = readFileSync(f("trace.jsonl"), "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
  const links = [...summary.matchAll(/\]\((https?:[^)]+)\)/g)].map((m) => m[1]);
  const tagged = [...links, outputs["report-url"], outputs["pentest-url"]].filter(Boolean).every((l) => {
    const q = new URL(l).searchParams;
    return q.get("utm_source") === "github-action" && q.get("utm_campaign") === "free_scan_action" && ["job_summary", "action_output"].includes(q.get("utm_medium"));
  });
  const prices = (summary.match(/\$\d+/g) || []).length;
  const checks = {
    exit: r.status === c.wantExit,
    status: outputs.status === c.wantStatus,
    price: summary.includes(price) && prices === 2,
    links: links.length === 2 && tagged,
    network: trace.length > 0 && trace.every((t) => ["app.rootscan.ai", "mcp.rootscan.ai"].includes(t.host) && t.credentialHeaders.length === 0),
    noFallback: c.wantStatus === "complete" || trace.length === 1,
    matches: outputs.status !== "complete" || (summary.includes(`**Grade:** ${outputs.grade}`) && summary.includes(`**Score:** ${outputs.score}/100`) && summary.includes(`**Findings:** ${outputs["findings-count"]}`)),
  };
  const ok = Object.values(checks).every(Boolean);
  if (!ok) failed = true;
  console.log(`QA ${c.name}: ${ok ? "PASS" : "FAIL"} exit=${r.status} status=${outputs.status} checks=${JSON.stringify(checks)} trace=${JSON.stringify(trace)}`);
  console.log(r.stdout.trim());
}
process.exit(failed ? 1 : 0);
