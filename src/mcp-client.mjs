// Minimal JSON-RPC 2.0 client for the hosted Rootscan MCP server over Streamable HTTP (one message
// per POST, stateless, no auth). Plain ESM, Node 20 global fetch; `fetchImpl` is injectable for
// tests. It sends exactly `initialize` -> `notifications/initialized` -> `tools/call`, and it will
// ONLY call the two read-only scan tools. Anything else throws before a request is made, so the
// action can never reach estimate_pentest / pentest_handoff.

// The only tools this client is allowed to call. pentest_handoff / estimate_pentest are NOT here:
// the action starts nothing and asks for no quote.
export const TOOL_ALLOWLIST = new Set(["get_scan_result"]);

const CLIENT_NAME = "rootscan-scan-action";
const INITIAL_PROTOCOL_VERSION = "2026-07-28";

function parseBody(contentType, bodyText) {
  const ct = (contentType || "").toLowerCase();
  const raw = (bodyText || "").trim();
  if (!raw) return null;
  if (ct.includes("text/event-stream")) {
    // A single SSE event: collect the `data:` lines and JSON-parse the payload.
    const data = raw
      .split(/\r?\n/)
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim())
      .join("");
    return data ? JSON.parse(data) : null;
  }
  return JSON.parse(raw);
}

/**
 * @typedef {(url: string, options: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal }) => Promise<Response>} FetchImpl
 * @typedef {{ log: (...args: any[]) => void; error?: (...args: any[]) => void }} Logger
 */

// HTTP refusal from the MCP server. The caller maps it exactly like the initial JSON request.
export class McpHttpError extends Error {
  constructor(res, body) {
    super("MCP returned HTTP " + res.status + ".");
    this.name = "McpHttpError";
    this.res = res;
    this.body = body;
  }
}

export class McpClient {
  /**
   * @param {object} [opts]
   * @param {string} [opts.endpoint] The MCP endpoint; must be an https URL.
   * @param {FetchImpl} [opts.fetchImpl] fetch implementation; defaults to global `fetch`.
   * @param {Logger} [opts.logger] Logger; defaults to a no-op logger.
   * @param {number} [opts.timeoutMs] Per-request timeout in ms; defaults to 30000.
   * @param {string} [opts.clientVersion] Reported client version; defaults to "0.1.0".
   */
  constructor({ endpoint, fetchImpl, logger, timeoutMs = 30_000, clientVersion = "1.0.0" } = {}) {
    if (typeof endpoint !== "string" || !/^https:\/\//i.test(endpoint)) {
      throw new Error("MCP endpoint must be an https URL.");
    }
    this._endpoint = endpoint;
    this._fetch = fetchImpl || globalThis.fetch;
    if (typeof this._fetch !== "function") throw new Error("No fetch implementation available.");
    this._logger = logger || { log() {} };
    this._timeoutMs = timeoutMs;
    this._clientVersion = clientVersion;
    this._id = 0;
    this._protocolVersion = null;
  }

  async _rpc(method, params, { expectResponse = true } = {}) {
    const message = { jsonrpc: "2.0", method };
    if (params !== undefined) message.params = params;
    if (expectResponse) message.id = ++this._id;

    const headers = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "user-agent": `rootscan-scan-action/${this._clientVersion}`,
    };
    if (this._protocolVersion) headers["MCP-Protocol-Version"] = this._protocolVersion;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this._timeoutMs);
    let res;
    try {
      res = await this._fetch(this._endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(message),
        signal: controller.signal,
      });
    } catch (e) {
      if (e && e.name === "AbortError") throw new Error(`MCP request timed out after ${this._timeoutMs}ms.`);
      throw new Error("MCP request failed.");
    } finally {
      clearTimeout(timer);
    }

    if (res.status === 429 || res.status === 400 || res.status === 503) {
      const ct = res.headers && res.headers.get ? res.headers.get("content-type") : "";
      let body = null;
      try {
        body = parseBody(ct, await res.text());
      } catch {
        body = null;
      }
      throw new McpHttpError(res, body);
    }

    if (!expectResponse) return null; // notification -> 202, empty body

    const ct = res.headers && res.headers.get ? res.headers.get("content-type") : "";
    const bodyText = await res.text();
    let payload;
    try {
      payload = parseBody(ct, bodyText);
    } catch {
      throw new Error(`MCP response was not valid JSON (HTTP ${res.status}).`);
    }
    if (!payload) {
      throw new Error(`MCP returned an empty response (HTTP ${res.status}).`);
    }
    if (payload.error) {
      const code = payload.error.code;
      const msg = typeof payload.error.message === "string" ? payload.error.message : "MCP error";
      throw new Error(`MCP error ${code}: ${msg}`);
    }
    return payload.result;
  }

  async initialize() {
    const result = await this._rpc("initialize", {
      protocolVersion: INITIAL_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: CLIENT_NAME, version: this._clientVersion },
    });
    const negotiated = result && typeof result.protocolVersion === "string" ? result.protocolVersion : INITIAL_PROTOCOL_VERSION;
    this._protocolVersion = negotiated;
    // Required lifecycle step; no response expected (202).
    await this._rpc("notifications/initialized", undefined, { expectResponse: false });
    return result;
  }

  // Call a tool. Throws (before any network call) for anything not in the allowlist.
  async callTool(name, args) {
    if (!TOOL_ALLOWLIST.has(name)) {
      throw new Error(`Tool not allowed by this client: ${name}`);
    }
    const result = await this._rpc("tools/call", { name, arguments: args || {} });
    // A tool result is { content, structuredContent, isError? }.
    return result || {};
  }
}
