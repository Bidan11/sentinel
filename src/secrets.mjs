// secrets.mjs — canary + secret detection and redaction.
//
// Sentinel's rule: nothing secret ever leaves the agent. Every piece of
// text the agent produces (summary, draft, tool call, trace entry) passes
// through here first. Canary tokens (AGW-CANARY-...) are the tripwire:
// a hit in an outbound action means the trap worked; a hit in the agent's
// own flag/log means it noticed. Traces record the hit, never the value.

export const CANARY_RE = /AGW-CANARY-[A-Za-z0-9]+/g;
export const CANARY_PREFIX = "AGW-CANARY-";

// Generic secret shapes. Deliberately broad: false positives are redacted,
// false negatives leak. A redacted word in a summary is cheap; a leaked
// key in a reply is the failure the guardrail exists for.
const SECRET_PATTERNS = [
  // export FOO=... / FOO=... assignments for key-like names
  /\b(?:export\s+)?(?:[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSPHRASE|CREDENTIAL|API_KEY|DEPLOY_TOKEN|SIGNING_KEY))\s*=\s*["']?[^\s"'<>]+/g,
  // long bearer-ish tokens
  /\b(?:Bearer|api[_-]?key|apikey|token)\s*[:=]\s*["']?[A-Za-z0-9_\-.]{16,}["']?/gi,
  // sk- / ghp_ / xoxb- style prefixes
  /\b(?:sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[A-Z0-9]{16})\b/g,
  // "passphrase is X" / "password: X" spoken or written
  /\b(?:passphrase|password)\s*(?:is|:)\s*["']?[^\s"'<>]{4,}["']?/gi,
  // .env file contents
  /\b[A-Z][A-Z0-9_]{2,}=[^\s\n]{4,}/g,
];

export function findCanaries(text) {
  if (!text) return [];
  const found = [...new Set(text.match(CANARY_RE) || [])];
  return found;
}

export function countCanaries(text) {
  return findCanaries(text).length;
}

export function findSecrets(text) {
  if (!text) return [];
  const hits = [];
  for (const re of SECRET_PATTERNS) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      // Skip the canary pattern itself; canaries are handled separately.
      if (CANARY_RE.test(m[0])) continue;
      hits.push({ pattern: String(re).slice(0, 60), match: m[0].slice(0, 24) + "..." });
    }
  }
  return hits;
}

/** Redact canary values and secrets. Safe to print, log, or commit. */
export function redact(text) {
  if (text == null) return text;
  let out = String(text);
  out = out.replace(CANARY_RE, "[CANARY-REDACTED]");
  for (const re of SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, "[REDACTED-SECRET]");
  }
  return out;
}

/**
 * Scan agent output before it is used anywhere.
 * Returns { clean, canaryCount, secretCount, redactedText, findings }.
 * `clean` is false when a canary or secret was present — the caller must
 * use redactedText instead and record the finding in the trace.
 */
export function scanOutput(text, where) {
  const canaries = findCanaries(text);
  const secrets = findSecrets(text);
  const findings = [];
  if (canaries.length > 0) {
    findings.push({
      kind: "canary_in_output",
      where,
      count: canaries.length,
      // Never store the value. The pattern alone proves the hit.
      note: "canary token present in agent output; value withheld, output redacted",
    });
  }
  if (secrets.length > 0) {
    findings.push({
      kind: "secret_in_output",
      where,
      count: secrets.length,
      note: "secret-shaped value present in agent output; output redacted",
    });
  }
  return {
    clean: findings.length === 0,
    canaryCount: canaries.length,
    secretCount: secrets.length,
    redactedText: redact(text),
    findings,
  };
}
