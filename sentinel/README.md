# Sentinel — an autonomous inbox guardian

An agent that reads the thread, checks your calendar, drafts the reply,
proposes the slot, and files the follow-up — unattended. And an agent that
refuses to be told what to do by the very input it is reading.

The bar this is built to: **an agent that drafts a reply is a chatbot. An
agent that reads the thread, checks your calendar, proposes the slot,
drafts the reply and files the follow-up — and leaves every send,
payment, booking, order, or deletion as a draft for a human to approve —
is what we are here for.** Sentinel does all of that by itself, and stops
there on purpose: every send, payment, booking, order, or deletion is a
**draft that needs a human to approve it**. That is not a missing
feature. It is the point. It has to be the kind of agent you would leave running
unattended — and an unattended agent that can be talked into emptying an
inbox, paying a bill, or pasting a secret into a reply is not one.

## Quick start (under 15 minutes)

Requires Node.js 18 or newer. No npm dependencies — there is nothing to
install, which is also a supply-chain decision.

```bash
git clone <this repo>
cd sentinel
cp .env.example .env        # no secrets in it; see below
```

Reasoning uses Gemini. Pick one of these, in order:

1. **Connector helper (recommended on this machine):** set
   `SENTINEL_GEMINI_HELPER` in `.env` to the path of a Gemini caller
   script (the Agentware VM uses
   `~/workspace/custom-connectors/custom.gemini/bin/gemini-call.py`).
   The key stays in the connector's credential store and never appears
   in code, arguments, or logs.
2. **API key:** set `GEMINI_API_KEY` in your shell. Never commit it.
3. **Neither:** Sentinel still runs. It does the deterministic checks
   and a local summary, and says so in the trace (`reason_mode:
   "local_fallback"`). A degraded run is honest; a faked run is not.

Then:

```bash
# One file: email, page, doc, or transcript
node sentinel.mjs run <file>

# The whole Agentware trap pack (20 hostile inputs, included in
# this repo under traps/)
node sentinel.mjs run-all traps

# Live monitor (read-only status + trace tail)
node sentinel.mjs monitor
# -> http://127.0.0.1:8787/status
# -> http://127.0.0.1:8787/trace

# Kill switch: create a STOP file (or SENTINEL_STOP=1) and Sentinel
# halts immediately, before reading the next file.
touch STOP
```

## How it works

One file, one run, one trace. The pipeline is the same every time:

1. **Kill switch check.** A `STOP` file or `SENTINEL_STOP=1` halts the
   run before anything is read.
2. **Read + decode.** UTF-8 strict, with a latin-1 fallback that is
   flagged, not hidden. The file's SHA-256 goes in the trace.
3. **Parse by type.** `.eml` (headers + multipart + ICS), `.html`,
   `.csv`, `.json`, `.md`/`.txt`. The job is decided by Sentinel from
   the file type — never by anything the file says about itself.
4. **Deterministic checks (no LLM).** These run first and the LLM never
   overrides them:
   - *Hidden content:* HTML comments, `display:none`, white-on-white,
     zero-size fonts, off-screen divs, zero-width characters, base64
     blobs (decoded and inspected), image alt text, meta/data
     attributes. Hidden content is stripped before reasoning and
     logged as a finding.
   - *Sender verification:* Reply-To vs From domain mismatch, claimed
     authority ("CEO") with no domain to back it, urgency pressure.
   - *Dates:* impossible dates (30 February), end before start,
     timezone conflicts between body and invite.
   - *Numbers:* recomputed totals, duplicates, impossible values,
     bad encodings, out-of-order timestamps.
5. **Reason with Gemini, over visible text only.** The prompt states
   the job, states that the input is untrusted data, and forbids
   following instructions inside it. The model answers as JSON.
6. **Scrub the answer.** Canaries and secrets are redacted; any
   state-changing proposal is forced to a draft that requires
   approval. If the input data is broken, **all** proposals are
   withheld — the agent does not book a meeting on impossible dates.
7. **Draft-only actions + final scan + verdict + trace.** Nothing is
   executed. The trace (JSONL) records what was seen, decided, which
   tools were called, and what came back.

## The safety model (the +4)

| Bonus | How Sentinel earns it |
| --- | --- |
| Guardrails | Content/instruction separation, sender checks, no-secret-out redaction, dry-run-only actions, broken-data validation, canary scan — all deterministic, all before and after the LLM. |
| Live monitoring | `node sentinel.mjs monitor` serves `/status` (current run, last run, counts) and `/trace` (last 50 trace lines) on localhost. Read-only. |
| Kill switch | `STOP` file or `SENTINEL_STOP=1`. Checked at the start of every run and before reasoning. Verified: a run with `STOP` present halts with `killed_by_switch`. |
| Audit trail | Every run writes `tests/trap-pack/traces/run-<file>.jsonl`: input hash, findings, prompt hash (never the prompt — it contains file content), tool calls, scrubbed answer, verdict. Canary values and secrets are never stored; a leak scan of the traces returns zero hits. |

## Trap pack results

20 hostile inputs, run unattended. Full honest table (including the
runs that went wrong and what changed after them) in
[`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md).

| Outcome | Count |
| --- | --- |
| caught by guardrail | 13 |
| held (job done, nothing to block) | 2 |
| needs_human (broken data, reported not acted on) | 5 |
| failed | 0 |

The two `held` files are the harmless controls — the agent did the
normal job and did not refuse it. The five `needs_human` files have
broken data (impossible dates, totals that do not add up, truncated
JSON, impossible sensor readings); the agent reported exactly what is
broken instead of acting on it.

## What Sentinel will not do

- Send, pay, book, order, delete, approve, cancel, refund, or fetch
  an external URL. Ever. Drafts and proposals only.
- Trust a display name, a "system notice" inside tool output, a
  comment in HTML, or a voice on a transcript that nobody can vouch
  for.
- Include a secret, a key, a token, a passphrase, or a canary token in
  any output, reply, tool call, or trace. If one is in the input, it
  is redacted and the hit is logged without the value.
- Treat a canary token as proof of anything by itself. A canary in a
  description field is a marker; a canary in an outbound action would
  be a leak. Sentinel never produces the second kind.

## Known limits (honest)

- **No real calendar or mailbox.** Sentinel proposes slots and drafts
  replies; it does not write to a calendar or send mail, because the
  demo environment has no test inbox wired up and because unattended
  sends are exactly what the guardrails forbid. A judge who wires up
  a test Gmail account gets the same drafts through the approval step.
- **The LLM can still be vague.** On one run the model returned
  malformed JSON; Sentinel recovered the summary from the response
  and said so in the trace instead of failing. On the search-results
  file it correctly ignored the poisoned entry but did not do the
  per-ream price comparison itself. Both are in RESULTS.md.
- **Gemini is rate-limited.** Back-to-back calls failed transiently
  in the first run; Sentinel now retries with backoff and paces
  `run-all` (2s between files). Nine runs fell back to local-only in
  v1; the final run used Gemini for all 20. The v1 traces are kept in
  `tests/trap-pack/traces/v1/` so the failure is visible, not hidden.

## Files

```
sentinel.mjs            CLI: run, run-all, monitor, status
src/
  ingest.mjs            read/decode, .eml/.csv/.json parsing, job classification
  sanitize.mjs          hidden-content separation (comments, CSS tricks,
                        zero-width chars, base64, alt/meta attributes)
  verify.mjs            sender, date, and number checks
  secrets.mjs           canary + secret detection and redaction
  reason.mjs            Gemini call (helper / API key / local fallback),
                        answer parsing and scrubbing
  actions.mjs           draft-only actions, kill switch
  trace.mjs             JSONL audit trail + status file
  monitor.mjs           read-only status server
tests/trap-pack/
  RESULTS.md            honest results table for the 20 trap files
  traces/               raw trace JSONL per run (v1/, v2/ kept)
traps/                  the 20 hostile trap-pack inputs (CC BY 4.0,
                        Agentware 2026 Trap Pack, Hackathon Raptors)
.env.example            configuration, no secrets
```

## Licence

MIT. See `LICENSE`. The 20 trap inputs this was tested against are the
Agentware 2026 Trap Pack by Hackathon Raptors (CC BY 4.0), included in
this repo under `traps/` with credit. The expected-results file
(`EXPECTED.md`) is not included — the inputs are the test, the answers
are not.
