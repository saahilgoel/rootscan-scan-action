// QA only: record the hosts and credential-header names of requests made by the Action.
const fs = require("node:fs");
const orig = globalThis.fetch;
globalThis.fetch = async function (input, init = {}) {
  const url = new URL(typeof input === "string" ? input : input.url || String(input));
  const names = [...new Headers(init.headers || {}).keys()].filter((n) => /^(authorization|cookie|proxy-authorization)$/i.test(n));
  fs.appendFileSync(process.env.QA_TRACE, JSON.stringify({ host: url.host, path: url.host === "app.rootscan.ai" ? url.pathname : undefined, credentialHeaders: names }) + "\n");
  if (process.env.QA_MOCK_OPTOUT === "1") {
    return new Response(JSON.stringify({ status: "failed", scanId: null, error: "blocked", message: "This domain's owner has opted out of rootscan's free check. We did not contact the site." }), {
      status: 400, headers: { "content-type": "application/json" },
    });
  }
  return orig(input, init);
};
