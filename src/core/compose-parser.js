'use strict';

/**
 * Compact line-preserving parser for the YAML subset used by docker-compose.yml / compose.yaml:
 * block maps and lists, quoted scalars, flow `[a, b]` / `{k: v}`, block scalars, comments, anchors
 * (ignored). Not a full YAML parser: tabs, multi-document files and odd indentation are reported.
 */

function stripComment(s) {
  let q = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}

function unquote(v) {
  const s = String(v).trim();
  if (s.length >= 2 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) {
    return s[0] === '"' ? s.slice(1, -1).replace(/\\(["\\])/g, '$1') : s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

/** Index of the `:` that separates key from value (followed by space or end, outside quotes). */
function keyColon(s) {
  let q = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
    } else if (c === '"' || c === "'") {
      if (i === 0) q = c;
    } else if (c === ':' && (i === s.length - 1 || /\s/.test(s[i + 1]))) return i;
    else if (i === 0 && (c === '[' || c === '{')) return -1;
  }
  return -1;
}

function splitTop(s) {
  const out = [];
  let depth = 0;
  let q = null;
  let cur = '';
  for (const c of s) {
    if (q) {
      if (c === q) q = null;
      cur += c;
    } else if (c === '"' || c === "'") {
      q = c;
      cur += c;
    } else if (c === '[' || c === '{') {
      depth++;
      cur += c;
    } else if (c === ']' || c === '}') {
      depth--;
      cur += c;
    } else if (c === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur.trim() !== '') out.push(cur);
  return out;
}

/** Net open brackets in `s`, ignoring quoted text. */
function depthOf(s) {
  let d = 0;
  let q = null;
  for (const c of s) {
    if (q) q = c === q ? null : q;
    else if (c === '"' || c === "'") q = c;
    else if (c === '[' || c === '{') d++;
    else if (c === ']' || c === '}') d--;
  }
  return d;
}

function flow(text, line, col) {
  const s = text.trim();
  if (s.startsWith('[') && s.endsWith(']')) return { t: 'l', line, col, items: splitTop(s.slice(1, -1)).map((x) => flow(x, line, col)) };
  if (s.startsWith('{') && s.endsWith('}')) {
    const entries = splitTop(s.slice(1, -1)).map((x) => {
      const k = keyColon(x.trim() + ' ');
      const t = x.trim();
      return k < 0 ? { key: unquote(t), keyLine: line, value: { t: 's', value: '', line, col } } : { key: unquote(t.slice(0, k)), keyLine: line, value: flow(t.slice(k + 1), line, col) };
    });
    return { t: 'm', line, col, entries };
  }
  return { t: 's', value: unquote(s), raw: s, line, col };
}

function parseCompose(source) {
  let text = String(source == null ? '' : source);
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const raw = text.split('\n').map((l) => l.replace(/\r$/, ''));
  const errors = [];
  const L = [];
  let stop = false;
  let blockIndent = -1;
  for (let i = 0; i < raw.length && !stop; i++) {
    const t = raw[i].trim();
    if (blockIndent >= 0) {
      if (t === '' || raw[i].length - raw[i].trimStart().length > blockIndent) continue;
      blockIndent = -1;
    }
    if (t === '' || t.startsWith('#')) continue;
    if (/^---(\s|$)/.test(raw[i])) {
      if (L.length) {
        errors.push({ line: i + 1, endLine: i + 1, col: 0, message: 'Multiple YAML documents are not supported; only the first document was audited' });
        stop = true;
      }
      continue;
    }
    if (/^\.\.\.\s*$/.test(raw[i])) continue;
    if (/^\s*\t/.test(raw[i])) {
      errors.push({ line: i + 1, endLine: i + 1, col: 0, message: 'Tab indentation is not valid YAML' });
      stop = true;
      continue;
    }
    const body = stripComment(raw[i]);
    const bare = body.replace(/"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'/g, (m) => '_'.repeat(m.length));
    if (/^\s*(?:-\s+)?<<\s*:/.test(bare)) {
      errors.push({ line: i + 1, endLine: i + 1, col: 0, message: 'YAML merge key (<<) is not expanded, so inherited settings were not audited; write the keys out in full' });
    } else if (/(?:^|[\s,[{])\*[^\s,\]}]+/.test(bare)) {
      errors.push({ line: i + 1, endLine: i + 1, col: 0, message: 'YAML alias (*name) is not expanded, so its value was not audited; write the value out in full' });
    }
    if (/:\s*(?:&\S+\s+)?[|>][+-]?\d*\s*$/.test(bare) || /^\s*-\s+[|>][+-]?\d*\s*$/.test(bare)) blockIndent = raw[i].length - raw[i].trimStart().length;
    L.push({ indent: raw[i].length - raw[i].trimStart().length, text: body.trim(), line: i + 1, idx: i });
  }
  let p = 0;

  const isItem = (s) => s === '-' || s.startsWith('- ');

  function nested(indent, line) {
    if (p < L.length && L[p].indent > indent) return parseNode(L[p].indent);
    if (p < L.length && L[p].indent === indent && isItem(L[p].text)) return parseList(indent);
    return { t: 's', value: '', raw: '', line, col: 0 };
  }

  function blockScalar(indent, idxAfter) {
    let k = idxAfter;
    const body = [];
    while (k < raw.length && (raw[k].trim() === '' || raw[k].length - raw[k].trimStart().length > indent)) body.push(raw[k++]);
    while (p < L.length && L[p].idx < k) p++;
    return body.join('\n').trim();
  }

  /** A flow collection may continue over several physical lines until its brackets balance. */
  function multiFlow(text, line, idx) {
    let r = text;
    let k = idx + 1;
    while (depthOf(r) > 0 && k < raw.length) r += ' ' + stripComment(raw[k++]).trim();
    while (p < L.length && L[p].idx < k) p++;
    return flow(r, line, 0);
  }

  function valueOf(rest, indent, line, idx) {
    let r = rest.replace(/^(?:&\S+|!\S+)\s*/, '');
    if (r === '') return nested(indent, line);
    if (/^[|>][+-]?\d*$/.test(r)) return { t: 's', value: blockScalar(indent, idx + 1), raw: r, line, col: 0 };
    if (r[0] === '[' || r[0] === '{') return multiFlow(r, line, idx);
    return { t: 's', value: unquote(r), raw: r, line, col: 0 };
  }

  function parseMap(indent) {
    const node = { t: 'm', line: L[p].line, col: indent, entries: [] };
    while (p < L.length && L[p].indent === indent && !isItem(L[p].text)) {
      const e = L[p];
      const c = keyColon(e.text);
      if (c < 0) break;
      p++;
      const key = unquote(e.text.slice(0, c));
      const value = valueOf(e.text.slice(c + 1).trim(), indent, e.line, e.idx);
      node.entries.push({ key, keyLine: e.line, keyCol: indent, value });
    }
    return node;
  }

  function parseList(indent) {
    const node = { t: 'l', line: L[p].line, col: indent, items: [] };
    while (p < L.length && L[p].indent === indent && isItem(L[p].text)) {
      const e = L[p];
      const item = e.text.slice(1).trimStart();
      if (item === '') {
        p++;
        node.items.push(nested(indent, e.line));
      } else if (keyColon(item) >= 0 && !/^[[{]/.test(item)) {
        L[p] = { indent: indent + (e.text.length - item.length), text: item, line: e.line, idx: e.idx };
        node.items.push(parseMap(L[p].indent));
      } else {
        p++;
        node.items.push(item[0] === '[' || item[0] === '{' ? flow(item, e.line, indent) : { t: 's', value: unquote(item), raw: item, line: e.line, col: indent });
      }
    }
    return node;
  }

  function parseNode(indent) {
    if (isItem(L[p].text)) return parseList(indent);
    if (keyColon(L[p].text) >= 0) return parseMap(indent);
    const e = L[p++];
    if (e.text[0] === '[' || e.text[0] === '{') return multiFlow(e.text, e.line, e.idx);
    return { t: 's', value: unquote(e.text), raw: e.text, line: e.line, col: indent };
  }

  let root = null;
  if (L.length) {
    root = parseNode(L[0].indent);
    if (p < L.length && !stop) errors.push({ line: L[p].line, endLine: L[p].line, col: 0, message: 'Unexpected indentation or structure; the rest of the file was not audited' });
  }

  const get = (node, key) => {
    if (!node || node.t !== 'm') return null;
    let hit = null;
    for (const e of node.entries) if (e.key === key) hit = e;
    return hit;
  };
  const scalar = (e) => (e && e.value && e.value.t === 's' ? { value: e.value.value, line: e.keyLine } : null);
  const services = [];
  const sv = get(root, 'services');
  if (sv && sv.value.t === 'm') {
    for (const e of sv.value.entries) {
      if (e.value.t !== 'm') continue;
      const n = e.value;
      const listOf = (key) => {
        const x = get(n, key);
        if (!x || x.value.t !== 'l') return [];
        return x.value.items.map((it) => {
          if (it.t === 's') return { line: it.line, value: it.value, map: null };
          const map = {};
          let line = it.line;
          if (it.t === 'm') for (const en of it.entries) (map[en.key] = en.value.t === 's' ? en.value.value : ''), (line = Math.min(line, en.keyLine));
          return { line, value: null, map };
        });
      };
      const env = [];
      const ev = get(n, 'environment');
      if (ev && ev.value.t === 'm') for (const en of ev.value.entries) env.push({ key: en.key, value: en.value.t === 's' ? en.value.value : '', line: en.keyLine });
      if (ev && ev.value.t === 'l') {
        for (const it of ev.value.items) {
          if (it.t !== 's') continue;
          const eq = it.value.indexOf('=');
          env.push({ key: eq < 0 ? it.value : it.value.slice(0, eq), value: eq < 0 ? '' : it.value.slice(eq + 1), line: it.line });
        }
      }
      const dep = get(n, 'deploy');
      const res = dep && dep.value.t === 'm' ? get(dep.value, 'resources') : null;
      const lim = res && res.value.t === 'm' ? get(res.value, 'limits') : null;
      const limits = {};
      if (lim && lim.value.t === 'm') for (const en of lim.value.entries) limits[en.key] = en.value.t === 's' ? en.value.value : '';
      services.push({
        name: e.key,
        line: e.keyLine,
        image: scalar(get(n, 'image')),
        hasBuild: !!get(n, 'build'),
        privileged: scalar(get(n, 'privileged')),
        networkMode: scalar(get(n, 'network_mode')),
        pid: scalar(get(n, 'pid')),
        user: scalar(get(n, 'user')),
        readOnly: scalar(get(n, 'read_only')),
        restart: scalar(get(n, 'restart')),
        ports: listOf('ports'),
        volumes: listOf('volumes'),
        environment: env,
        limits,
      });
    }
  }
  const isCompose = !!sv;
  return { isCompose, services, errors, root, lines: raw };
}

const isTrue = (s) => !!s && /^(true|yes|on)$/i.test(String(s.value).trim());

module.exports = { parseCompose, unquote, keyColon, isTrue };
