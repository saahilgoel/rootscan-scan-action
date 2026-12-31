// Hardening for untrusted, server-derived text before it reaches a GitHub Actions log or the job
// summary markdown. Values like a finding's id/title/severity, the server message/error, and the
// grade originate on the remote server and a title can echo scanned-site content, so it must be
// treated as hostile: no workflow-command injection in logs, no link/image/HTML injection or
// table-breaking in markdown. Pure string helpers, no I/O.

// Break every "::" so the Actions runner can never parse a workflow command (e.g. "::add-mask::",
// "::set-output name=x::y"). A single global replace is not enough for odd-length colon runs
// (":::" -> ": ::"), so loop until none remain.
function neutralizeWorkflowCommands(s) {
  let out = s;
  while (out.includes("::")) out = out.split("::").join(": :");
  return out;
}

/**
 * Coerce to a single-line string safe to drop into an Actions log line:
 * strip all control chars (incl. CR/LF/TAB), collapse whitespace, cap length, and neutralise
 * GitHub workflow commands by breaking any "::".
 * @param {unknown} s
 * @param {number} [max=160]
 * @returns {string}
 */
export function forLog(s, max = 160) {
  let out = String(s == null ? "" : s);
  // Strip all C0/C1 control chars and DEL (includes CR, LF, TAB) so no forged or multi-line output.
  out = out.replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
  // Collapse remaining whitespace runs to a single space.
  out = out.replace(/\s+/g, " ").trim();
  // Neutralise workflow commands.
  out = neutralizeWorkflowCommands(out);
  // Cap length (after neutralising, so truncation can never re-create a "::").
  if (out.length > max) out = out.slice(0, max);
  return out;
}

// forMarkdown escapes: backslash-escape the markdown structural chars, and HTML-entity-encode the
// angle brackets (backslash-escaping "<" would still leave a literal "<" and permit "<img ...").
const MD_ESCAPE = {
  "\\": "\\\\",
  "`": "\\`",
  "*": "\\*",
  _: "\\_",
  "[": "\\[",
  "]": "\\]",
  "(": "\\(",
  ")": "\\)",
  "|": "\\|",
  "#": "\\#",
  "~": "\\~",
  "@": "\\@",
  "<": "&lt;",
  ">": "&gt;",
};

/**
 * forLog + escape markdown/HTML specials so server text cannot inject links, images, raw HTML, or
 * break a markdown table. Escapes `\ ` ` * _ [ ] ( ) < > | #` and a leading `!`.
 * @param {unknown} s
 * @param {number} [max=160]
 * @returns {string}
 */
export function forMarkdown(s, max = 160) {
  let out = forLog(s, max);
  // Single pass over the char class so no character is double-escaped.
  out = out.replace(/[\\`*_[\]()|#<>~@]/g, (c) => MD_ESCAPE[c]);
  // Break GitHub issue and commit references.
  out = out.replace(/\b(gh)-(?=\d)/gi, "$1-\u200b");
  out = out.replace(/\b([0-9a-f])(?=[0-9a-f]{5,63}\b)/gi, "$1\u200b");
  // Break GitHub autolinks (URLs, www., e-mail addresses) and @mentions with a zero-width space.
  out = out.replace(/[:.@#]/g, (c) => (c === "." ? "\u200b" + c + "\u200b" : c + "\u200b"));
  // Neutralise a leading "!" (markdown image syntax "![alt](url)").
  out = out.replace(/^!/, "\\!");
  return out;
}

// Only https URLs whose host is exactly app.rootscan.ai or rootscan.ai are trusted to be rendered
// as a link / emitted as the report-url output. Anything else (off-domain, non-https, garbage) -> "".
export function safeReportUrl(u) {
  if (typeof u !== "string" || !u) return "";
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    return "";
  }
  if (parsed.protocol !== "https:") return "";
  const host = parsed.hostname.toLowerCase();
  if (host === "app.rootscan.ai" || host === "rootscan.ai") return u;
  return "";
}
