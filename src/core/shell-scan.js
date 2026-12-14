'use strict';

/**
 * Quote-and-comment-aware shell view shared by the auditor and the fix planner.
 * maskShell() returns a string of the SAME length and the SAME newlines as the input in which the
 * text inside single quotes, double quotes and `#` comments is replaced by MASK. Rules match against
 * the masked text so a command that only appears inside a string or a comment never fires a rule
 * and is never rewritten; offsets in the masked text are valid offsets in the original.
 * Quoted text handed to a shell (`sh -c "..."`, `bash -c '...'`, `eval "..."`) is code, so it stays visible.
 */

const MASK = '\u0001';
const CODE_QUOTE = /(?:\b(?:ba|da|z|k|a)?sh\s+(?:-\S+\s+)*-[A-Za-z]*c[A-Za-z]*\s+(?:-\S+\s+)*|\beval\s+)$/;

function blank(body) {
  return body.replace(/[^\n]/g, MASK);
}

function maskShell(src) {
  const s = String(src == null ? '' : src);
  let out = '';
  let segStart = 0;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '\\') {
      out += s.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (c === '#' && (i === 0 || /[\s;&|(]/.test(s[i - 1]))) {
      let j = i + 1;
      while (j < s.length && s[j] !== '\n') j++;
      out += '#' + blank(s.slice(i + 1, j));
      i = j;
      continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      if (c === "'") while (j < s.length && s[j] !== "'") j++;
      else while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      const closed = j < s.length;
      const body = s.slice(i + 1, Math.min(j, s.length));
      const code = CODE_QUOTE.test(out.slice(segStart));
      out += c + (code ? body : blank(body)) + (closed ? c : '');
      i = closed ? j + 1 : s.length;
      continue;
    }
    out += c;
    if (c === ';' || c === '&' || c === '|' || c === '\n' || c === '(') segStart = out.length;
    i++;
  }
  return out;
}

/** Mask only `#` comments (quotes stay readable). Used where a quoted path or value matters. */
function maskComments(src) {
  const s = String(src == null ? '' : src);
  let out = '';
  let q = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && q !== "'") {
      out += s.slice(i, i + 2);
      i++;
    } else if (q) {
      if (c === q) q = null;
      out += c;
    } else if (c === "'" || c === '"') {
      q = c;
      out += c;
    } else if (c === '#' && (i === 0 || /[\s;&|(]/.test(s[i - 1]))) {
      let j = i + 1;
      while (j < s.length && s[j] !== '\n') j++;
      out += '#' + blank(s.slice(i + 1, j));
      i = j - 1;
    } else out += c;
  }
  return out;
}

module.exports = { MASK, maskShell, maskComments };
