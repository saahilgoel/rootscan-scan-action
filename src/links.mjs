// Rootscan links shown by the Action. Every link carries utm_source=github-action and
// utm_campaign=free_scan_action; utm_medium depends on placement. Built with URLSearchParams so
// every value is encoded. Server-provided links (which carry utm_source=mcp) are never forwarded.

export const UTM_SOURCE = "github-action";
export const UTM_CAMPAIGN = "free_scan_action";
export const MEDIA = ["job_summary", "pr_comment", "readme", "readme_badge", "action_output"];

// Verbatim approved price line. The only price wording the Action shows.
export const PRICE_LINE = "Starts at $49. Typical custom apps around $149. Exact price shown before you pay.";

function tagged(base, params) {
  const u = new URL(base);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return u.toString();
}

export function freeScanLink(host, medium) {
  return tagged("https://rootscan.ai/free-scan", {
    url: host,
    utm_source: UTM_SOURCE,
    utm_medium: medium,
    utm_campaign: UTM_CAMPAIGN,
    utm_content: "free_scan",
  });
}

export function pentestLink(medium) {
  return tagged("https://rootscan.ai/pricing/", {
    utm_source: UTM_SOURCE,
    utm_medium: medium,
    utm_campaign: UTM_CAMPAIGN,
    utm_content: "pentest",
  });
}

export function badgeLink(host = "YOUR-SITE.com") {
  return tagged("https://rootscan.ai/free-scan", {
    url: host,
    utm_source: UTM_SOURCE,
    utm_medium: "readme_badge",
    utm_campaign: UTM_CAMPAIGN,
    utm_content: "badge",
  });
}
