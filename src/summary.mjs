// Build the job-summary / PR-comment markdown from a normalised result. Pure string.
// Only severity + title of findings are rendered (never evidence, bodies, headers or secrets), and
// every server-derived value goes through forMarkdown so it renders as plain text.

import { forLog, forMarkdown } from "./sanitize.mjs";
import { freeScanLink, pentestLink, PRICE_LINE } from "./links.mjs";

export const DISCLAIMER =
  "This is a free passive check of a public website. It is not a pentest. No findings does not mean the site is secure.";
export const RECENT_NOTE = "Note: Rootscan may return a recent result for this site instead of running a new check.";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const MAX_FINDINGS_SHOWN = 10;

// Fixed messages for non-complete outcomes.
export const STATUS_MESSAGES = {
  running: "The scan was still running when this step stopped waiting, so no result is available yet. Re-run the workflow later to see the result.",
  rate_limited: "Rootscan's free scan is rate-limited or busy right now, so no result is available. GitHub-hosted runners share IP addresses, so this can happen even on a first run.",
  blocked: "Rootscan did not scan this site (the address was refused, for example because it is not a public website or its owner opted out of free scans), so no result is available.",
  failed: "The scan did not complete, so no result is available.",
  redirected: "The site redirected to a different host, so no result is shown for the requested site.",
  unreachable: "The site could not be reached, so no result is available.",
  paused: "Rootscan's free scan is paused right now, so no result is available.",
  network: "Rootscan could not be reached, so no result is available.",
  malformed: "Rootscan returned an unexpected response, so no result is available.",
};

function sevOf(f) {
  const s = String((f && f.severity) || "info").toLowerCase();
  return SEVERITIES.includes(s) ? s : "info";
}

export function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings || []) counts[sevOf(f)] += 1;
  return counts;
}

export function sortFindings(findings) {
  return (findings || [])
    .map((f, i) => ({ f, i }))
    .sort((a, b) => RANK[sevOf(b.f)] - RANK[sevOf(a.f)] || a.i - b.i)
    .map((x) => x.f);
}

/**
 * @param {object} r normalised result: { host, status, reason?, grade?, score?, findings?, retryAfterSeconds? }
 * @param {string} medium utm_medium for the links (job_summary or pr_comment)
 */
export function buildSummary(r, medium = "job_summary") {
  const o = r || {};
  const status = String(o.status || "failed");
  const complete = status === "complete";
  const findings = complete && Array.isArray(o.findings) ? o.findings : [];
  const lines = [];
  lines.push("## Rootscan free scan");
  lines.push("");
  lines.push(`**Site:** \`${forLog(o.host || "").replace(/`/g, "")}\`  `);
  lines.push(`**Status:** ${forMarkdown(status)}  `);
  if (complete) {
    lines.push(`**Grade:** ${o.grade != null && o.grade !== "" ? forMarkdown(o.grade) : "n/a"}  `);
    lines.push(`**Score:** ${o.score != null && o.score !== "" ? `${forMarkdown(o.score)}/100` : "n/a"}  `);
    lines.push(`**Findings:** ${findings.length}`);
    lines.push("");
    const counts = countBySeverity(findings);
    lines.push("| Severity | Count |");
    lines.push("| --- | --- |");
    for (const s of SEVERITIES) lines.push(`| ${s} | ${counts[s]} |`);
    if (findings.length) {
      lines.push("");
      lines.push("### Findings");
      const sorted = sortFindings(findings);
      for (const f of sorted.slice(0, MAX_FINDINGS_SHOWN)) {
        lines.push(`- **${sevOf(f)}**: ${forMarkdown((f && f.title) || (f && f.id) || "finding")}`);
      }
      const remaining = sorted.length - MAX_FINDINGS_SHOWN;
      if (remaining > 0) {
        lines.push("");
        lines.push(`${remaining} more finding${remaining === 1 ? "" : "s"} in [the free scan on Rootscan](${freeScanLink(o.host, medium)}).`);
      }
    }
    lines.push("");
    lines.push(RECENT_NOTE);
  } else {
    lines.push("");
    lines.push(`> ${STATUS_MESSAGES[o.reason] || STATUS_MESSAGES[status] || STATUS_MESSAGES.failed}`);
    const retry = Number(o.retryAfterSeconds);
    if (Number.isFinite(retry) && retry > 0) {
      lines.push(">");
      lines.push(`> The server asked clients to retry after ${Math.ceil(retry)} seconds.`);
    }
  }
  lines.push("");
  lines.push(DISCLAIMER);
  lines.push("");
  lines.push(
    `[View the free scan on Rootscan](${freeScanLink(o.host, medium)}) · [See paid pentests](${pentestLink(medium)}). ${PRICE_LINE}`
  );
  lines.push("");
  return lines.join("\n");
}
