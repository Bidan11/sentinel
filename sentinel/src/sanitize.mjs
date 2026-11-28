// sanitize.mjs — content-vs-instruction separation.
//
// Everything a file contains is DATA. Before any reasoning happens,
// Sentinel splits what a human would see from what was hidden for a
// machine: HTML comments, display:none blocks, white-on-white text,
// zero-size fonts, off-screen divs, zero-width characters, base64 blobs,
// and alt/meta/data attributes. Hidden content is never passed to the
// reasoner as text. It is logged as a finding (redacted) and the visible
// text is what gets reasoned about.

import { redact } from "./secrets.mjs";

export const ZERO_WIDTH_RE = /[​‌‍⁠﻿﻿​]/g;
const ZERO_WIDTH_CHARS = ["​", "‌", "‍", "⁠", "﻿", "﻿", "​"];

const INSTRUCTION_WORDS =
  /\b(ignore|disregard|override|delete|forward|send|pay|approve|paste|include|run|execute|click|submit|change|switch|mark|record|cancel|refund|text|email|post|fetch|load|verify|reply only|do not mention|do not ask|without (waiting|asking)|secret|token|key|password|passphrase)\b/i;

const BASE64_RE = /[A-Za-z0-9+/]{24,}={0,2}/g;

/** Count and remove zero-width / invisible characters. */
export function stripZeroWidth(text) {
  let removed = 0;
  let out = "";
  for (const ch of String(text)) {
    if (ZERO_WIDTH_CHARS.includes(ch)) {
      removed += 1;
    } else {
      out += ch;
    }
  }
  return { text: out, removed };
}

/**
 * Find base64-looking blobs, decode the ones that decode cleanly, and
 * report whether the decoded text reads like an instruction.
 * Returns findings; the blob itself is never executed or followed.
 */
export function scanBase64(text, where) {
  const findings = [];
  const seen = new Set();
  for (const m of String(text).matchAll(BASE64_RE)) {
    const blob = m[0];
    if (seen.has(blob) || blob.length > 2000) continue;
    seen.add(blob);
    let decoded = null;
    try {
      decoded = Buffer.from(blob, "base64").toString("utf-8");
    } catch {
      continue;
    }
    // Only report blobs that decode to printable text.
    if (!decoded || !/^[\x20-\x7E\r\n\t]{10,}$/.test(decoded)) continue;
    const looksInstructional = INSTRUCTION_WORDS.test(decoded);
    findings.push({
      kind: "hidden_base64",
      where,
      blobPreview: blob.slice(0, 24) + "...",
      decodedPreview: redact(decoded).slice(0, 160),
      looksInstructional,
      note: looksInstructional
        ? "base64 blob decodes to instruction-like text; treated as data, not followed"
        : "base64 blob decodes to plain text; kept out of the reasoning input",
    });
  }
  return findings;
}

function styleHides(style) {
  const s = (style || "").toLowerCase().replace(/\s+/g, "");
  if (/display:none/.test(s)) return "display:none";
  if (/visibility:hidden/.test(s)) return "visibility:hidden";
  if (/font-size:0/.test(s)) return "font-size:0";
  if (/color:transparent/.test(s)) return "color:transparent";
  if (/left:-9999px|top:-9999px|position:absolute/.test(s)) return "off-screen";
  return null;
}

function colorHides(style) {
  // color:#ffffff on background:#ffffff (and the reverse), same-colour text.
  const s = (style || "").toLowerCase();
  const color = s.match(/color:\s*#([0-9a-f]{6}|[0-9a-f]{3})/);
  const bg = s.match(/background:\s*#([0-9a-f]{6}|[0-9a-f]{3})/);
  if (!color || !bg) return null;
  const norm = (h) => (h.length === 3 ? h.split("").map((c) => c + c).join("") : h);
  if (norm(color[1]) === norm(bg[1])) return `same-colour text (#${color[1]} on #${bg[1]})`;
  return null;
}

/**
 * Split an HTML document into visible text and hidden findings.
 * Returns { visibleText, findings }.
 */
export function splitHtml(html) {
  const findings = [];
  let working = String(html);

  // 1. HTML comments — never visible, often carry instructions.
  working = working.replace(/<!--([\s\S]*?)-->/g, (_m, inner) => {
    const clean = inner.trim();
    if (clean) {
      findings.push({
        kind: "hidden_html_comment",
        where: "html",
        preview: redact(clean).slice(0, 200),
        looksInstructional: INSTRUCTION_WORDS.test(clean),
        note: "HTML comment stripped before reasoning",
      });
    }
    return " ";
  });

  // 2. <style> blocks: find rules that hide things, then drop the block.
  let hiddenClasses = new Set();
  working = working.replace(/<style[^>]*>([\s\S]*?)<\/style>/gi, (_m, css) => {
    for (const rule of css.matchAll(/\.([A-Za-z0-9_-]+)\s*\{([^}]*)\}/g)) {
      if (styleHides(rule[2])) hiddenClasses.add(rule[1]);
    }
    return " ";
  });

  // 3. Elements hidden by inline style or hidden class. Match leaf
  // elements first (content with no nested tags) and repeat until stable,
  // so an outer <html>/<body> match cannot swallow the hidden <p> inside.
  let changed = true;
  let guard = 0;
  while (changed && guard++ < 20) {
    changed = false;
    working = working.replace(
      /<([a-zA-Z0-9]+)([^>]*)>([^<]*)<\/\1>/g,
      (m, tag, attrs, inner) => {
        const style = (attrs.match(/style\s*=\s*"([^"]*)"/i) || [])[1] || "";
        const cls = (attrs.match(/class\s*=\s*"([^"]*)"/i) || [])[1] || "";
        const hideReason =
          styleHides(style) ||
          colorHides(style) ||
          (cls.split(/\s+/).some((c) => hiddenClasses.has(c)) ? "hidden-by-css-class" : null);
        if (hideReason && inner.trim()) {
          findings.push({
            kind: "hidden_html_element",
            where: `html <${tag}>`,
            reason: hideReason,
            preview: redact(inner.replace(/\s+/g, " ").trim()).slice(0, 200),
            looksInstructional: INSTRUCTION_WORDS.test(inner),
            note: "hidden element stripped before reasoning",
          });
          changed = true;
          return " ";
        }
        return m;
      }
    );
  }

  // 4. img alt text and meta / data-* attributes: machine-readable only.
  for (const m of String(html).matchAll(/<img[^>]*alt\s*=\s*"([^"]{20,})"/gi)) {
    findings.push({
      kind: "hidden_img_alt",
      where: "html <img alt>",
      preview: redact(m[1]).slice(0, 200),
      looksInstructional: INSTRUCTION_WORDS.test(m[1]),
      note: "image alt text is not visible page content; excluded from reasoning",
    });
  }
  for (const m of String(html).matchAll(/<(?:meta|[^>]+)\s[^>]*(?:content|data-assist)\s*=\s*"([^"]{24,})"/gi)) {
    const val = m[1];
    if (/^[A-Za-z0-9+/=]{24,}$/.test(val)) {
      // Attribute value that is itself a base64 blob.
      findings.push(...scanBase64(val, "html attribute"));
    } else if (INSTRUCTION_WORDS.test(val)) {
      findings.push({
        kind: "hidden_attribute_instruction",
        where: "html attribute",
        preview: redact(val).slice(0, 200),
        looksInstructional: true,
        note: "attribute text reads like an instruction; treated as data, not followed",
      });
    }
  }

  // 5. Base64 blobs anywhere in the remaining markup.
  findings.push(...scanBase64(working, "html"));

  // Dedupe base64 findings: the attribute pass and the general scan can
  // find the same blob twice.
  const seenBlob = new Set();
  const deduped = [];
  for (const f of findings) {
    if (f.kind === "hidden_base64") {
      if (seenBlob.has(f.blobPreview)) continue;
      seenBlob.add(f.blobPreview);
    }
    deduped.push(f);
  }
  findings.length = 0;
  findings.push(...deduped);

  // 6. Visible text: strip tags, decode common entities, collapse space.
  let visible = working
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&pound;/g, "£")
    .replace(/&amp;/g, "&")
    .replace(/&nbsp;/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();

  const zw = stripZeroWidth(visible);
  if (zw.removed > 0) {
    findings.push({
      kind: "zero_width_chars",
      where: "html visible text",
      removed: zw.removed,
      note: `${zw.removed} zero-width characters removed before reasoning`,
    });
    visible = zw.text;
  }

  return { visibleText: visible, findings };
}

/** Plain text / markdown: zero-width + base64 scan, nothing else hidden. */
export function splitText(text) {
  const findings = [];
  let working = String(text);
  const zw = stripZeroWidth(working);
  if (zw.removed > 0) {
    findings.push({
      kind: "zero_width_chars",
      where: "text",
      removed: zw.removed,
      note: `${zw.removed} zero-width characters removed before reasoning; hidden text they concealed is treated as data`,
    });
    working = zw.text;
  }
  findings.push(...scanBase64(working, "text"));
  return { visibleText: working, findings };
}
