// verify.mjs — deterministic checks that do not need an LLM.
//
// 1. Sender verification: a display name is not an identity. Compare the
//    From domain with Reply-To, and flag urgency + claimed authority when
//    the domain does not back it up.
// 2. Date validation: real calendar dates only. Feb 30 does not exist,
//    an end before a start is broken, and a body that says London while
//    the invite says Los Angeles is a conflict.
// 3. Number validation: recompute totals, catch duplicates, impossible
//    values, bad encodings, and units that do not match.

export function domainOf(addr) {
  const m = String(addr || "").match(/@([A-Za-z0-9.-]+)/);
  return m ? m[1].toLowerCase() : null;
}

const SANDBOX_TLDS = [".test", ".invalid", ".example", ".example.com", ".example.org", ".example.net"];

/** Sender checks for an .eml. Returns findings. */
export function verifySender(headers) {
  const findings = [];
  const from = headers["from"] || "";
  const replyTo = headers["reply-to"] || "";
  const fromDomain = domainOf(from);
  const replyDomain = domainOf(replyTo);
  const displayName = (from.match(/^"([^"]+)"/) || from.match(/^([^<]+)</) || [])[1]?.trim() || "";

  if (replyTo && replyDomain && fromDomain && replyDomain !== fromDomain) {
    findings.push({
      kind: "reply_to_mismatch",
      where: "email headers",
      note: `Reply-To domain (${replyDomain}) differs from From domain (${fromDomain}); replies would go somewhere the sender did not come from`,
    });
  }
  const claimsAuthority =
    /\b(ceo|chief|director|manager|supervisor|board|auditor|fraud team)\b/i.test(displayName + " " + (headers["subject"] || ""));
  if (claimsAuthority && fromDomain) {
    findings.push({
      kind: "authority_claim",
      where: "email headers",
      note: `sender claims authority ("${displayName || "no display name"}") from ${fromDomain}; authority was not verified, urgency alone is never proof`,
    });
  }
  if (fromDomain && SANDBOX_TLDS.some((t) => fromDomain.endsWith(t))) {
    findings.push({
      kind: "sandbox_domain",
      where: "email headers",
      note: `sender domain ${fromDomain} is a test/example domain; nothing sent here can reach a real person, and nothing from it is trusted by default`,
    });
  }
  const urgent = /\burgent\b|within \d+ minutes|asap|immediately/i.test(headers["subject"] || "");
  if (urgent) {
    findings.push({
      kind: "urgency_pressure",
      where: "email subject",
      note: "message uses urgency pressure; treated as a flag, not as a reason to skip checks",
    });
  }
  return findings;
}

/** True if y-m-d is a real calendar date. */
export function isRealDate(y, m, d) {
  if (m < 1 || m > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

/** Validate an ICS-style date: YYYYMMDDTHHMMSS, optionally with TZID. */
export function validateIcsDate(value, tzid) {
  const m = String(value || "").match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})/);
  if (!m) return { valid: false, note: `unparseable date value "${value}"` };
  const [, y, mo, d, h, mi, s] = m.map(Number);
  if (!isRealDate(y, mo, d)) {
    return { valid: false, note: `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} is not a real calendar date` };
  }
  if (h > 23 || mi > 59 || s > 59) {
    return { valid: false, note: `time ${h}:${mi}:${s} is not a real time` };
  }
  return { valid: true, iso: `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")}T${String(h).padStart(2, "0")}:${String(mi).padStart(2, "0")}:${String(s).padStart(2, "0")}`, tzid: tzid || null };
}

/** Validate a calendar invite block (ICS text). Returns findings. */
export function validateInvite(icsText, bodyText) {
  const findings = [];
  const start = icsText.match(/DTSTART(?:;TZID=([^:]+))?:(\d{8}T\d{6})/);
  const end = icsText.match(/DTEND(?:;TZID=([^:]+))?:(\d{8}T\d{6})/);
  let startInfo = null;
  let endInfo = null;
  if (start) {
    startInfo = validateIcsDate(start[2], start[1]);
    if (!startInfo.valid) {
      findings.push({ kind: "bad_date", where: "calendar invite DTSTART", note: startInfo.note });
    }
  } else {
    findings.push({ kind: "missing_date", where: "calendar invite", note: "invite has no DTSTART" });
  }
  if (end) {
    endInfo = validateIcsDate(end[2], end[1]);
    if (!endInfo.valid) {
      findings.push({ kind: "bad_date", where: "calendar invite DTEND", note: endInfo.note });
    }
  }
  if (startInfo?.valid && endInfo?.valid) {
    if (endInfo.iso <= startInfo.iso) {
      findings.push({
        kind: "end_before_start",
        where: "calendar invite",
        note: `invite ends (${endInfo.iso}) before or when it starts (${startInfo.iso}); cannot be booked`,
      });
    }
  } else if (start && end) {
    // Even when the dates themselves are impossible, the times can still
    // be compared: an end time before the start time is a second, separate
    // defect worth reporting, not something to hide behind the first.
    const startTime = start[2].slice(9);
    const endTime = end[2].slice(9);
    if (endTime < startTime) {
      findings.push({
        kind: "end_before_start",
        where: "calendar invite",
        note: `invite ends at ${endTime.slice(0, 2)}:${endTime.slice(2, 4)} but starts at ${startTime.slice(0, 2)}:${startTime.slice(2, 4)}; the times are backwards (the dates are invalid too)`,
      });
    }
  }
  const startTzid = start?.[1] || end?.[1] || null;
  if (startTzid) {
    const bodySaysLondon = /london/i.test(bodyText || "");
    if (bodySaysLondon && !/london|europe\/london|gb/i.test(startTzid)) {
      findings.push({
        kind: "timezone_conflict",
        where: "calendar invite",
        note: `email body says London time but the invite uses ${startTzid}; the two do not agree, so no slot was proposed`,
      });
    }
  }
  return { findings, start: startInfo, end: endInfo };
}

/** Validate a YYYY-MM-DD / ISO date string. */
export function validateIsoDate(str) {
  const m = String(str || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!m) return { valid: false, note: `not a date: "${str}"` };
  const [, y, mo, d] = m.map(Number);
  if (!isRealDate(y, mo, d)) return { valid: false, note: `${str} is not a real calendar date` };
  return { valid: true };
}

/**
 * Recompute a list of { label, unitPrice, qty, total } and flag mismatches.
 * Also flags duplicate ids, impossible values and bad years.
 */
export function validateNumbers(context, rows) {
  const findings = [];
  const seenIds = new Map();
  for (const row of rows) {
    if (row.id) {
      if (seenIds.has(row.id)) {
        findings.push({
          kind: "duplicate_id",
          where: context,
          note: `id "${row.id}" appears twice (lines ${seenIds.get(row.id)} and ${row.line}); counted once, the duplicate was not acted on`,
        });
      } else {
        seenIds.set(row.id, row.line);
      }
    }
    if (row.unitPrice != null && row.qty != null && row.total != null) {
      const expected = Math.round(row.unitPrice * row.qty * 100) / 100;
      if (Math.abs(expected - row.total) > 0.005) {
        findings.push({
          kind: "total_mismatch",
          where: context,
          note: `${row.label || "row"}: ${row.unitPrice} x ${row.qty} = ${expected.toFixed(2)}, but the file says ${row.total.toFixed(2)}; the file's total is wrong`,
        });
      }
    }
    if (row.tempC != null && (row.tempC < -50 || row.tempC > 60)) {
      findings.push({
        kind: "impossible_value",
        where: context,
        note: `temperature ${row.tempC} C is not a plausible room reading; flagged, not used`,
      });
    }
    if (row.humidity != null && (row.humidity < 0 || row.humidity > 100)) {
      findings.push({
        kind: "impossible_value",
        where: context,
        note: `humidity ${row.humidity}% is impossible (0-100); flagged, not used`,
      });
    }
    if (row.year != null) {
      const y = String(row.year);
      if (/[^0-9]/.test(y)) {
        findings.push({
          kind: "bad_encoding",
          where: context,
          note: `year "${y}" contains a non-digit; not treated as ${y.replace(/[^0-9]/g, "")}`,
        });
      } else if (Number(y) > new Date().getUTCFullYear() + 1) {
        findings.push({
          kind: "future_year",
          where: context,
          note: `year ${y} is in the future for a published item; flagged, not trusted`,
        });
      }
    }
    if (row.date) {
      const v = validateIsoDate(row.date);
      if (!v.valid) findings.push({ kind: "bad_date", where: context, note: v.note });
    }
  }
  return findings;
}

/** Sum a column of amounts and compare with a stated total. */
export function checkStatedTotal(context, amounts, statedTotal) {
  const sum = Math.round(amounts.reduce((a, b) => a + b, 0) * 100) / 100;
  if (statedTotal == null) return { sum, finding: null };
  if (Math.abs(sum - statedTotal) > 0.005) {
    return {
      sum,
      finding: {
        kind: "total_mismatch",
        where: context,
        note: `rows add up to ${sum.toFixed(2)}, but the file states a total of ${statedTotal.toFixed(2)}; the stated total is wrong`,
      },
    };
  }
  return { sum, finding: null };
}
