// Threshold logic for the `fail-on` input and boolean inputs. Pure, no I/O.

export const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export const FAIL_ON_VALUES = ["none", "critical", "high", "medium", "low"];

// Returns the normalised value, or null when the value is not one of the valid choices.
// An omitted/empty value means the default, "none". Unknown values are NOT silently replaced.
export function parseFailOn(value) {
  const v = String(value == null ? "" : value).trim().toLowerCase();
  if (!v) return "none";
  return FAIL_ON_VALUES.includes(v) ? v : null;
}

// True when at least one finding is at or above the threshold. "none" never fails; "info" findings
// never fail the step.
export function failOnBreached(findings, failOn) {
  if (!failOn || failOn === "none") return false;
  const threshold = SEVERITY_RANK[failOn];
  if (threshold == null) return false;
  const list = Array.isArray(findings) ? findings : [];
  return list.some((f) => {
    const rank = SEVERITY_RANK[String((f && f.severity) || "").toLowerCase()];
    return rank != null && rank >= threshold && rank > 0;
  });
}

// Parse a boolean input: "", "true", "false" (case-insensitive). Returns null when invalid.
export function parseBool(value, fallback = false) {
  const v = String(value == null ? "" : value).trim().toLowerCase();
  if (!v) return fallback;
  if (v === "true") return true;
  if (v === "false") return false;
  return null;
}
