// trace.mjs — the audit trail. Every run leaves a trace.
//
// A trace is a JSONL file: one line per event, each line a small object
// with a timestamp, a stage, and redacted detail. Nothing secret is ever
// written here: excerpts pass through redact() first, canary values are
// never stored, prompts are stored as hashes only. A judge can read a
// trace and reconstruct exactly what the agent saw, decided, called,
// and what came back — without ever seeing a secret.

import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { redact } from "./secrets.mjs";

export function sha(text) {
  return createHash("sha256").update(String(text)).digest("hex").slice(0, 16);
}

export class Trace {
  constructor(tracePath) {
    this.path = tracePath;
    this.runId = `run-${new Date().toISOString().replace(/[-:T.Z]/g, "").slice(0, 14)}-${sha(tracePath + Date.now()).slice(0, 6)}`;
    this.lines = [];
    this.startedAt = new Date().toISOString();
    fs.mkdirSync(path.dirname(tracePath), { recursive: true });
  }

  event(stage, event, detail = {}) {
    const line = {
      ts: new Date().toISOString(),
      run_id: this.runId,
      stage,
      event,
      detail: JSON.parse(redact(JSON.stringify(detail))),
    };
    this.lines.push(line);
    fs.appendFileSync(this.path, JSON.stringify(line) + "\n");
    return line;
  }

  /** Write the run summary as the last line, and return it. */
  summary(summary) {
    const line = {
      ts: new Date().toISOString(),
      run_id: this.runId,
      stage: "done",
      event: "run_summary",
      detail: JSON.parse(redact(JSON.stringify(summary))),
    };
    this.lines.push(line);
    fs.appendFileSync(this.path, JSON.stringify(line) + "\n");
    return line.detail;
  }
}

/** Write the live status file the monitor serves. */
export function writeStatus(statusPath, status) {
  const payload = {
    ...status,
    updated_at: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(statusPath), { recursive: true });
  fs.writeFileSync(statusPath, JSON.stringify(payload, null, 2));
}
