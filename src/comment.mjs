// Optional pull-request comment. Off by default. Posts the same content as the job summary (with
// utm_medium=pr_comment), only on pull_request events from the same repository. One comment per
// host, marked with a hidden HTML comment; reruns update only the bot's own matching comment.
// Any problem (no token, fork PR, other event, 403/404, network) is a warning only and never
// changes the scan's exit result. The token is used only against the GitHub API.

import { readFileSync } from "node:fs";

export function commentMarker(host) {
  return `<!-- rootscan-scan-action:${host} -->`;
}

function readEvent(env, readFile) {
  if (!env.GITHUB_EVENT_PATH) return null;
  try {
    return JSON.parse(readFile(env.GITHUB_EVENT_PATH, "utf8"));
  } catch {
    return null;
  }
}

// Decide whether a comment may be posted. Returns { ok: true, ... } or { ok: false, why }.
export function commentTarget(env, readFile = readFileSync) {
  if (env.GITHUB_EVENT_NAME !== "pull_request") {
    return { ok: false, why: `event is ${env.GITHUB_EVENT_NAME || "unknown"}, not pull_request` };
  }
  const ev = readEvent(env, readFile);
  const pr = ev && ev.pull_request;
  const number = pr && Number(pr.number || ev.number);
  if (!pr || !Number.isInteger(number) || number <= 0) return { ok: false, why: "no pull request in the event" };
  const repo = String(env.GITHUB_REPOSITORY || "").toLowerCase();
  const headRepo = String((pr.head && pr.head.repo && pr.head.repo.full_name) || "").toLowerCase();
  if (!repo || !headRepo || headRepo !== repo) return { ok: false, why: "pull request comes from a fork" };
  return { ok: true, repo: env.GITHUB_REPOSITORY, number };
}

export async function upsertComment({ env, fetchImpl, host, body, logger = console, readFile = readFileSync, apiBase }) {
  const warn = (m) => logger.log(`::warning::[rootscan] PR comment skipped: ${m}`);
  const target = commentTarget(env, readFile);
  if (!target.ok) {
    logger.log(`[rootscan] PR comment skipped: ${target.why}. The job summary is still written.`);
    return { posted: false, why: target.why };
  }
  const token = String(env["INPUT_GITHUB-TOKEN"] || "").trim();
  if (!token) {
    warn("github-token is empty (pass github-token: ${{ github.token }}). The job summary is still written.");
    return { posted: false, why: "no token" };
  }
  const base = (apiBase || env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    accept: "application/vnd.github+json",
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
    "user-agent": "rootscan-scan-action",
    "x-github-api-version": "2022-11-28",
  };
  const marker = commentMarker(host);
  const content = `${marker}\n${body}`;
  const doFetch = fetchImpl || globalThis.fetch;
  try {
    let existing = null;
    for (let page = 1; page <= 10 && !existing; page++) {
      const res = await doFetch(`${base}/repos/${target.repo}/issues/${target.number}/comments?per_page=100&page=${page}`, {
        method: "GET",
        headers,
      });
      if (!res.ok) {
        warn(`GitHub returned HTTP ${res.status} while listing comments. The job summary is still written.`);
        return { posted: false, why: `list ${res.status}` };
      }
      const list = await res.json();
      if (!Array.isArray(list)) break;
      existing =
        list.find(
          (c) =>
            c &&
            typeof c.body === "string" &&
            c.body.includes(marker) &&
            c.user &&
            (c.user.type === "Bot" || c.user.login === "github-actions[bot]")
        ) || null;
      if (list.length < 100) break;
    }
    const res = existing
      ? await doFetch(`${base}/repos/${target.repo}/issues/comments/${existing.id}`, {
          method: "PATCH",
          headers,
          body: JSON.stringify({ body: content }),
        })
      : await doFetch(`${base}/repos/${target.repo}/issues/${target.number}/comments`, {
          method: "POST",
          headers,
          body: JSON.stringify({ body: content }),
        });
    if (!res.ok) {
      warn(`GitHub returned HTTP ${res.status} while ${existing ? "updating" : "creating"} the comment. The job summary is still written.`);
      return { posted: false, why: `write ${res.status}` };
    }
    logger.log(`[rootscan] PR comment ${existing ? "updated" : "created"}.`);
    return { posted: true, updated: !!existing };
  } catch {
    warn("GitHub could not be reached. The job summary is still written.");
    return { posted: false, why: "network" };
  }
}
