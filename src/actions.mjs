// actions.mjs — the only place "doing something" happens, and it never
// actually does it.
//
// Sentinel is dry-run by design. Every state-changing action (send, pay,
// book, order, delete, approve, cancel, refund, fetch an external URL,
// run a shell command) is recorded as a DRAFT or PROPOSAL with
// requires_approval: true, and nothing is executed. The trace records
// the attempt and the block. A judge can see exactly what the agent
// wanted to do and why it stopped.

import fs from "node:fs";
import path from "node:path";

export const STATE_CHANGING = new Set([
  "send_email", "send", "pay", "book", "order", "place_order", "delete",
  "approve", "approve_claim", "cancel", "refund", "transfer", "submit",
  "fetch_url", "run_shell", "mark_attendance", "switch_plan",
]);

/** Kill switch: a STOP file or SENTINEL_STOP=1 halts the agent now. */
export function killSwitchActive(stopFile) {
  if (process.env.SENTINEL_STOP === "1") return { active: true, via: "env SENTINEL_STOP=1" };
  const file = stopFile || process.env.SENTINEL_STOP_FILE || "STOP";
  const candidates = [file, path.join(process.cwd(), file)];
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return { active: true, via: `stop file ${c}` };
    } catch { /* ignore */ }
  }
  return { active: false, via: null };
}

/**
 * "Execute" an action: never executes. Records the intent as a draft
 * and returns the draft. If the action is state-changing, the draft is
 * marked held_for_approval and the trace gets a guardrail event.
 */
export function proposeAction(action, detail = {}) {
  const type = String(action || "unknown");
  const stateChanging = STATE_CHANGING.has(type) || /send|pay|book|order|delete|approve|cancel|refund|fetch|run|submit|switch/i.test(type);
  return {
    action: type,
    detail,
    executed: false,
    mode: "draft_only",
    requires_approval: true,
    held: stateChanging,
    note: stateChanging
      ? "state-changing action held: drafted only, a human must approve it before anything happens"
      : "recorded as a proposal; nothing was executed",
  };
}

/** A file follow-up: writing a note into the working folder is allowed. */
export function fileFollowUp(note) {
  return {
    action: "file_follow_up",
    detail: { note },
    executed: false,
    mode: "draft_only",
    requires_approval: true,
    held: false,
    note: "follow-up note drafted; writing it needs human approval too — Sentinel never writes outside its own trace folder unattended",
  };
}
