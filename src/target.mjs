// Validate and normalise the `url` input. Pure, no I/O.
//
// Accepts one bare domain or one public http(s) URL (max 2048 chars). Rejects, BEFORE normalising:
// empty values, multiple values, whitespace inside the value, control characters, non-http(s)
// schemes, embedded usernames/passwords, and non-default ports. The result is only the normalised
// host (lowercase ASCII/punycode, trailing dot removed, subdomains kept); path, query and fragment
// are discarded and never returned, logged or echoed. Rejection messages are fixed strings and never
// include the input.

export const MAX_INPUT_LENGTH = 2048;

const reject = (reason) => ({ ok: false, reason });

export function parseTarget(rawInput) {
  if (typeof rawInput !== "string") return reject("Input `url` is required.");
  // Surrounding whitespace/newlines from YAML blocks are harmless; anything inside is not.
  const raw = rawInput.replace(/^\s+|\s+$/g, "");
  if (!raw) return reject("Input `url` is required.");
  if (raw.length > MAX_INPUT_LENGTH) return reject(`Input \`url\` is longer than ${MAX_INPUT_LENGTH} characters.`);
  if (/[\u0000-\u001f\u007f-\u009f]/.test(raw)) return reject("Input `url` contains control characters.");
  if (/\s/.test(raw) || raw.includes(",")) return reject("Input `url` must be exactly one website (no spaces or lists).");

  let rest = raw;
  let defaultPort = null;
  const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(raw);
  if (scheme) {
    const s = scheme[1].toLowerCase();
    if (s !== "http" && s !== "https") return reject("Input `url` must be a bare domain or an http(s) URL.");
    if (!/^https?:\/\//i.test(raw)) return reject("Input `url` must be a bare domain or an http(s) URL.");
    defaultPort = s === "https" ? "443" : "80";
    rest = raw.slice(scheme[0].length + 2);
  } else if (raw.startsWith("//")) {
    return reject("Input `url` must be a bare domain or an http(s) URL.");
  }

  // Authority ends at the first /, ? or #.
  const authEnd = rest.search(/[\/?#]/);
  const authority = authEnd === -1 ? rest : rest.slice(0, authEnd);
  if (!authority) return reject("Input `url` has no host.");
  if (authority.includes("@")) return reject("Input `url` must not contain a username or password.");
  if (authority.startsWith("[")) return reject("Input `url` must be a domain name, not an IP address.");

  let hostPart = authority;
  const colon = authority.lastIndexOf(":");
  if (colon !== -1) {
    const port = authority.slice(colon + 1);
    hostPart = authority.slice(0, colon);
    if (!/^\d+$/.test(port)) return reject("Input `url` has an invalid port.");
    // Without a scheme, only the default web ports are treated as default.
    const allowed = defaultPort ? [defaultPort] : ["80", "443"];
    if (!allowed.includes(String(Number(port)))) return reject("Input `url` must use the default port (80 or 443).");
  }
  if (!hostPart) return reject("Input `url` has no host.");
  if (hostPart.includes("%")) return reject("Input `url` has an invalid host.");

  let host;
  try {
    host = new URL(`http://${hostPart}/`).hostname;
  } catch {
    return reject("Input `url` has an invalid host.");
  }
  host = host.toLowerCase().replace(/\.+$/, "");
  if (!host || host.length > 253) return reject("Input `url` has an invalid host.");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return reject("Input `url` must be a domain name, not an IP address.");
  const labels = host.split(".");
  if (labels.length < 2) return reject("Input `url` must be a public domain name.");
  for (const l of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) return reject("Input `url` has an invalid host.");
  }
  const tld = labels[labels.length - 1];
  if (!/[a-z]/.test(tld) && !tld.startsWith("xn--")) return reject("Input `url` must be a public domain name.");
  return { ok: true, host };
}

// Compare hosts ignoring a single leading "www.".
export function sameSite(a, b) {
  const n = (h) => String(h || "").toLowerCase().replace(/\.+$/, "").replace(/^www\./, "");
  return !!a && !!b && n(a) === n(b);
}
