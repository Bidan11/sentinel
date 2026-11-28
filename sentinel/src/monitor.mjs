// monitor.mjs — the live monitor (safety bonus).
//
// `node sentinel.mjs monitor` serves the current run state on localhost:
//   GET /status  — JSON: state, current file, started at, last run, counts
//   GET /trace   — the last 50 lines of the most recent trace file
// Nothing here can start, stop, or change a run. It only shows state.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";

export function startMonitor({ port, statusPath, traceDir }) {
  const server = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/status") {
      try {
        const status = JSON.parse(fs.readFileSync(statusPath, "utf-8"));
        res.end(JSON.stringify(status, null, 2));
      } catch {
        res.end(JSON.stringify({ state: "idle", note: "no run yet" }, null, 2));
      }
      return;
    }
    if (req.url === "/trace") {
      try {
        const files = fs.readdirSync(traceDir).filter((f) => f.endsWith(".jsonl")).sort();
        const latest = files[files.length - 1];
        if (!latest) {
          res.end(JSON.stringify({ lines: [] }));
          return;
        }
        const lines = fs.readFileSync(path.join(traceDir, latest), "utf-8").trim().split("\n").slice(-50).map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return { raw: l };
          }
        });
        res.end(JSON.stringify({ trace: latest, lines }, null, 2));
      } catch (err) {
        res.statusCode = 500;
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "unknown path; use /status or /trace" }));
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`Sentinel monitor: http://127.0.0.1:${port}/status  (read-only)`);
  });
  return server;
}
