'use strict';

/**
 * Line-preserving Dockerfile parser. Every instruction keeps its physical start and end line,
 * so findings and ignore comments map back to real editor lines. Handles `#` comments, `\` (or
 * `# escape=`) continuations, heredocs, CRLF, a UTF-8 BOM, multi-stage builds and syntax errors.
 */

const KNOWN = new Set([
  'FROM', 'RUN', 'CMD', 'LABEL', 'MAINTAINER', 'EXPOSE', 'ENV', 'ADD', 'COPY', 'ENTRYPOINT', 'VOLUME',
  'USER', 'WORKDIR', 'ARG', 'ONBUILD', 'STOPSIGNAL', 'HEALTHCHECK', 'SHELL',
]);
const HEREDOC_CMDS = new Set(['RUN', 'COPY', 'ADD']);
const IGNORE_TAIL = /\s+#\s*dockerguard-ignore\b.*$/i;

function tryJsonArray(args) {
  const s = String(args).trim();
  if (!s.startsWith('[')) return null;
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) && v.every((x) => typeof x === 'string') ? v : null;
  } catch {
    return null;
  }
}

/** Split on whitespace, honouring simple '...' and "..." quoting. Quotes are removed. */
function shellSplit(s) {
  const out = [];
  let cur = '';
  let q = null;
  let has = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
      else if (c === '\\' && q === '"' && i + 1 < s.length) cur += s[++i];
      else cur += c;
    } else if (c === '"' || c === "'") {
      q = c;
      has = true;
    } else if (/\s/.test(c)) {
      if (cur || has) out.push(cur);
      cur = '';
      has = false;
    } else cur += c;
  }
  if (cur || has) out.push(cur);
  return out;
}

/** Parse `KEY=value K2="v 2"` or the legacy `KEY value` form. With `bare`, `NAME` alone is allowed (ARG). */
function parseKeyValues(args, bare) {
  const s = String(args).trim();
  const first = /^([^\s=]+)(=|\s|$)/.exec(s);
  if (!first) return [];
  if (!bare && first[2] !== '=') {
    let v = s.slice(first[1].length).trim();
    if (/^(["']).*\1$/.test(v)) v = v.slice(1, -1);
    return [{ key: first[1], value: v }];
  }
  const out = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;
    let key = '';
    while (i < s.length && s[i] !== '=' && !/\s/.test(s[i])) key += s[i++];
    if (s[i] !== '=') {
      out.push({ key, value: null });
      continue;
    }
    i++;
    let value = '';
    while (i < s.length && !/\s/.test(s[i])) {
      const c = s[i];
      if (c === '"' || c === "'") {
        i++;
        while (i < s.length && s[i] !== c) {
          if (s[i] === '\\' && c === '"' && i + 1 < s.length) i++;
          value += s[i++];
        }
        i++;
      } else if (c === '\\' && i + 1 < s.length) {
        value += s[i + 1];
        i += 2;
      } else value += s[i++];
    }
    out.push({ key, value });
  }
  return out.filter((kv) => kv.key);
}

/** Split an image reference into name / tag / digest. `localhost:5000/app` has no tag. */
function parseImageRef(raw) {
  const ref = String(raw || '').trim();
  const at = ref.indexOf('@');
  const digest = at >= 0 ? ref.slice(at + 1) : null;
  const rest = at >= 0 ? ref.slice(0, at) : ref;
  const colon = rest.lastIndexOf(':');
  const hasTag = colon > rest.lastIndexOf('/');
  return { raw: ref, name: hasTag ? rest.slice(0, colon) : rest, tag: hasTag ? rest.slice(colon + 1) : null, digest, hasVar: /\$/.test(ref) };
}

function parseFrom(instr) {
  const toks = shellSplit(instr.args);
  const flags = toks.filter((t) => t.startsWith('--'));
  const rest = toks.filter((t) => !t.startsWith('--'));
  const ok = rest.length === 1 || (rest.length === 3 && rest[1].toUpperCase() === 'AS');
  return { ok, image: rest[0] || '', name: rest.length === 3 ? rest[2] : null, flags };
}

function parseDockerfile(source) {
  let text = String(source == null ? '' : source);
  const bom = text.charCodeAt(0) === 0xfeff;
  if (bom) text = text.slice(1);
  const eol = text.includes('\r\n') ? 'crlf' : 'lf';
  const lines = text.split('\n').map((l) => l.replace(/\r$/, ''));
  if (lines.length && lines[lines.length - 1] === '' && text.endsWith('\n')) lines.pop();

  const errors = [];
  const instructions = [];
  const comments = [];
  const stages = [];
  const globalArgs = {};
  let esc = '\\';
  let directives = true;
  let current = null;
  const err = (line, endLine, message) => errors.push({ line, endLine, col: 0, message });

  let i = 0;
  while (i < lines.length) {
    const raw = lines[i];
    const t = raw.trim();
    if (t === '') {
      i++;
      continue;
    }
    if (t.startsWith('#')) {
      comments.push({ line: i + 1, text: t });
      const d = directives && /^#\s*escape\s*=\s*(\\|`)\s*$/i.exec(t);
      if (d) esc = d[1];
      else if (!/^#\s*[a-z]+\s*=/i.test(t)) directives = false;
      i++;
      continue;
    }
    directives = false;
    const kw = /^\s*([A-Za-z]+)(?=\s|$)/.exec(raw);
    if (!kw) {
      err(i + 1, i + 1, `Unrecognized line "${t.slice(0, 40)}"`);
      i++;
      continue;
    }
    const start = i;
    const parts = [];
    let cur = raw;
    let end = i;
    let broken = false;
    for (;;) {
      // The escape token must be the last character of the line. Test it BEFORE trimming trailing
      // spaces, so `RUN echo hi \<space>` does not swallow the next instruction.
      const body = cur.replace(IGNORE_TAIL, '');
      if (body.endsWith(esc)) {
        parts.push(body.slice(0, -1).replace(/\s+$/, ''));
        let j = end + 1;
        while (j < lines.length && (lines[j].trim() === '' || lines[j].trim().startsWith('#'))) j++;
        if (j >= lines.length) {
          err(start + 1, lines.length, 'Line continuation reaches end of file');
          broken = true;
          end = lines.length - 1;
          break;
        }
        cur = lines[j];
        end = j;
      } else {
        parts.push(body.replace(/\s+$/, ''));
        break;
      }
    }
    const cmd = kw[1].toUpperCase();
    parts[0] = parts[0].replace(/^\s*[A-Za-z]+\s*/, '');
    const args = parts.join(' ').trim();
    const instr = { cmd, keyword: kw[1], args, line: start + 1, endLine: end + 1, col: raw.length - raw.trimStart().length, json: null, heredocs: [], script: args };
    i = end + 1;

    if (HEREDOC_CMDS.has(cmd) && !broken) {
      const re = /(?<!<)<<(-?)(["']?)([A-Za-z_][\w.-]*)\2(?!<)/g;
      let m;
      while ((m = re.exec(args))) {
        const word = m[3];
        const body = [];
        let found = false;
        while (i < lines.length) {
          const l = m[1] ? lines[i].replace(/^\t+/, '') : lines[i];
          i++;
          if (l === word) {
            found = true;
            break;
          }
          body.push(lines[i - 1]);
        }
        instr.endLine = i;
        if (!found) err(instr.line, instr.endLine, `Heredoc "${word}" is never terminated`);
        instr.heredocs.push({ word, body: body.join('\n') });
      }
      if (instr.heredocs.length) instr.script = [args, ...instr.heredocs.map((h) => h.body)].join('\n');
    }

    if (!KNOWN.has(cmd)) {
      err(instr.line, instr.endLine, `Unknown instruction "${kw[1]}"`);
      continue;
    }
    if (args === '' && !instr.heredocs.length) err(instr.line, instr.endLine, `${cmd} requires arguments`);
    if (['RUN', 'CMD', 'ENTRYPOINT', 'COPY', 'ADD', 'SHELL', 'VOLUME'].includes(cmd)) instr.json = tryJsonArray(args);
    instructions.push(instr);

    if (cmd === 'ARG' && !current) {
      for (const kv of parseKeyValues(args, true)) globalArgs[kv.key] = kv.value;
    }
    if (cmd === 'FROM') {
      const f = parseFrom(instr);
      if (!f.ok) err(instr.line, instr.endLine, 'FROM requires one image, or `image AS name`');
      if (f.name && stages.some((s) => s.name && s.name.toLowerCase() === f.name.toLowerCase())) err(instr.line, instr.endLine, `Duplicate stage name "${f.name}"`);
      current = { index: stages.length, name: f.name, image: f.image, flags: f.flags, line: instr.line, endLine: instr.endLine, col: instr.col, from: instr, instrs: [] };
      stages.push(current);
    } else if (current) current.instrs.push(instr);
    else if (cmd !== 'ARG') err(instr.line, instr.endLine, `${cmd} before the first FROM`);
  }
  return { lines, bom, eol, instructions, comments, stages, globalArgs, errors };
}

module.exports = { parseDockerfile, parseKeyValues, parseImageRef, shellSplit, tryJsonArray };
