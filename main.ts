// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads every /input/<id>.in file and writes the redacted text to
// /output/<id>.out (creating /output when needed). All bytes other than
// the redactions below are preserved exactly, including line breaks,
// trailing-newline presence and non-ASCII bytes: files are read and
// written as latin1, so every byte 0x00-0xFF round-trips unchanged and
// only the ASCII patterns below can ever match.
//
// Replacements are applied in this exact order:
//   1. keys   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                 -> [KEY]
//   2. emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. cards  /\b(?:\d[ -]?){13,19}\b/g                          -> [CARD]
//      only when the digits alone number 13-19 and pass the Luhn check;
//      other digit runs are left untouched. A separator the card
//      pattern absorbs after the final digit (e.g. the space before the
//      next word) is not part of the card, so it is kept; and a
//      candidate immediately followed by another digit belongs to a
//      longer (>19 digit) spaced/dashed run, so it is left untouched.
//
// Node.js 22, standard library only, no network. Plain JS-compatible
// syntax (no TypeScript-only constructs), so Node type-stripping runs
// this file as-is. INPUT_DIR / OUTPUT_DIR env vars override the spec
// paths for local testing only; the defaults are /input and /output.

import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const KEY_RE = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD_RE = /\b(?:\d[ -]?){13,19}\b/g;

// Luhn check over the digits of a card candidate, ignoring separators.
// The pattern guarantees 13-19 digits; the count is verified anyway.
function isCard(match) {
  let sum = 0;
  let digits = 0;
  let double = false;
  for (let i = match.length - 1; i >= 0; i--) {
    const c = match.charCodeAt(i);
    if (c < 48 || c > 57) continue; // separator
    let d = c - 48;
    if (double) {
      d += d;
      if (d > 9) d -= 9;
    }
    sum += d;
    digits++;
    double = !double;
  }
  return digits >= 13 && digits <= 19 && sum % 10 === 0;
}

function redact(text) {
  // Cheap substring guards skip a full regex scan when a pattern
  // cannot possibly match (a key needs its prefix, an email needs @).
  if (
    text.includes("_") &&
    (text.includes("sk_") || text.includes("pk_") || text.includes("mfk_"))
  ) {
    text = text.replace(KEY_RE, "[KEY]");
  }
  if (text.includes("@")) {
    text = text.replace(EMAIL_RE, "[EMAIL]");
  }
  text = text.replace(CARD_RE, (match, offset, whole) => {
    const last = match.charCodeAt(match.length - 1);
    const trailingSep = last === 32 || last === 45; // space or dash
    if (trailingSep) {
      const next = whole.charCodeAt(offset + match.length);
      // Another digit right after the separator means this candidate
      // is only the head of a longer digit run: leave it untouched.
      if (next >= 48 && next <= 57) return match;
    }
    if (!isCard(match)) return match;
    return trailingSep ? "[CARD]" + match[match.length - 1] : "[CARD]";
  });
  return text;
}

const inputDir = process.env.INPUT_DIR || "/input";
const outputDir = process.env.OUTPUT_DIR || "/output";

mkdirSync(outputDir, { recursive: true });

let entries = [];
try {
  entries = readdirSync(inputDir, { withFileTypes: true });
} catch {
  entries = []; // no /input directory: nothing to do
}

for (const entry of entries) {
  if (!entry.name.endsWith(".in")) continue;
  if (!entry.isFile() && !entry.isSymbolicLink()) continue;
  const text = readFileSync(join(inputDir, entry.name), "latin1");
  const outName = entry.name.slice(0, -3) + ".out";
  writeFileSync(join(outputDir, outName), redact(text), "latin1");
}
