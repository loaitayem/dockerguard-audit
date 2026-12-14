import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import Module, { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const require = createRequire(import.meta.url);
export const ORG_ID = '123e4567-e89b-12d3-a456-426614174000';
export const KEY = 'DKRG-TEST-KEY-0001';

export function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

/**
 * Compile a (possibly mutated) copy of a source file in memory and return its exports.
 * Relative requires resolve against the real file location, so un-mutated siblings load normally.
 * `hooks` maps a request string to a replacement export (used for the `vscode` mock).
 */
export function loadSource(rel, mutate = (s) => s, hooks = {}) {
  const file = path.join(ROOT, rel);
  const src = fs.readFileSync(file, 'utf8');
  const out = mutate(src);
  const m = new Module(file, null);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  const origLoad = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (parent === m && Object.prototype.hasOwnProperty.call(hooks, request)) return hooks[request];
    return origLoad.call(this, request, parent, isMain);
  };
  try {
    m._compile(out, file);
  } finally {
    Module._load = origLoad;
  }
  return m.exports;
}

/** Return a mutate function that replaces `from` with `to` and throws if `from` is absent. */
export function swap(from, to) {
  return (s) => {
    if (!s.includes(from)) throw new Error(`mutation anchor not found: ${from}`);
    return s.replace(from, to);
  };
}

export const ids = (result) => result.findings.map((f) => f.ruleId);

export function tmpDir(prefix = 'dg-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** Local fake Polar server. `handler(body, req) -> { status, body (object|string), headers }`. */
export async function startPolar(handler) {
  const calls = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = null;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        body = null;
      }
      calls.push({ url: req.url, method: req.method, body });
      const out = handler(body, req, calls.length);
      res.statusCode = out.status;
      for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
      if (!res.hasHeader('content-type') && typeof out.body === 'object') res.setHeader('content-type', 'application/json');
      res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, calls, close: () => new Promise((r) => server.close(r)), server };
}

export const GRANTED = (extra = {}) => ({ status: 200, body: Object.assign({ id: 'lic_1', organization_id: ORG_ID, status: 'granted', expires_at: null }, extra) });

/** Load license.js as if Sitting 1 had injected the real org id (and optionally a local API base). */
export function loadLicense(apiBase) {
  return loadSource('src/core/license.js', (s) => {
    let out = s.replace("'POLAR_ORG_ID_PLACEHOLDER'", `'${ORG_ID}'`);
    if (apiBase) out = out.replace("'https://api.polar.sh'", `'${apiBase}'`);
    return out;
  });
}

// ---------------------------------------------------------------- vscode mock

export function createVsCode({ root, docs = [], config = {}, files = [] } = {}) {
  const q = { info: [], warn: [], error: [], input: [], pick: [], save: [] };
  const log = { info: [], warn: [], error: [], opened: [], external: [], shown: [] };
  const commands = new Map();
  const listeners = { open: [], save: [], change: [], close: [] };
  const diagStore = new Map();
  const secretStore = new Map();
  const stateStore = new Map();
  const hoverProviders = [];
  const status = { text: '', shown: false };
  const subscriptions = [];

  class Range {
    constructor(a, b, c, d) {
      this.start = { line: a, character: b };
      this.end = { line: c, character: d };
    }
  }
  class Diagnostic {
    constructor(range, message, severity) {
      Object.assign(this, { range, message, severity });
    }
  }
  class MarkdownString {
    constructor(v) {
      this.value = v || '';
    }
  }
  class Hover {
    constructor(contents) {
      this.contents = contents;
    }
  }
  const take = (list) => (list.length ? list.shift() : undefined);
  const vscode = {
    Range, Diagnostic, MarkdownString, Hover,
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    Uri: { file: (p) => ({ scheme: 'file', fsPath: p, toString: () => `file://${p}` }), parse: (s) => ({ scheme: s.split(':')[0], str: s, toString: () => s }) },
    env: { openExternal: async (u) => (log.external.push(u.toString()), true) },
    commands: {
      registerCommand: (id, fn) => (commands.set(id, fn), { dispose() {} }),
      executeCommand: async (id, ...a) => {
        if (!commands.has(id)) throw new Error(`command not found: ${id}`);
        return commands.get(id)(...a);
      },
    },
    languages: {
      createDiagnosticCollection: (name) => ({
        name,
        set: (uri, d) => diagStore.set(uri.fsPath, d),
        delete: (uri) => diagStore.delete(uri.fsPath),
        clear: () => diagStore.clear(),
        dispose() {},
      }),
      registerHoverProvider: (selector, provider) => (hoverProviders.push({ selector, provider }), { dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem: () => ({
        set text(v) { status.text = v; },
        get text() { return status.text; },
        show: () => { status.shown = true; },
        dispose() {},
      }),
      showInformationMessage: async (m, ...items) => (log.info.push(m), take(q.info)),
      showWarningMessage: async (m, ...items) => (log.warn.push(m), take(q.warn)),
      showErrorMessage: async (m, ...items) => (log.error.push(m), take(q.error)),
      showInputBox: async (o) => take(q.input),
      showQuickPick: async (items, o) => take(q.pick),
      showSaveDialog: async (o) => take(q.save),
      showTextDocument: async (d) => (log.shown.push(d), d),
    },
    workspace: {
      workspaceFolders: root ? [{ uri: { fsPath: root } }] : [],
      textDocuments: docs,
      getConfiguration: () => ({ get: (k, d) => (k in config ? config[k] : d) }),
      findFiles: async () => files.map((f) => ({ scheme: 'file', fsPath: f })),
      openTextDocument: async (o) => {
        const d = { languageId: o.language, getText: () => o.content, uri: { scheme: 'untitled', fsPath: 'Untitled-1' } };
        log.opened.push(d);
        return d;
      },
      onDidOpenTextDocument: (cb) => (listeners.open.push(cb), { dispose() {} }),
      onDidSaveTextDocument: (cb) => (listeners.save.push(cb), { dispose() {} }),
      onDidChangeTextDocument: (cb) => (listeners.change.push(cb), { dispose() {} }),
      onDidCloseTextDocument: (cb) => (listeners.close.push(cb), { dispose() {} }),
    },
  };
  const context = {
    subscriptions,
    secrets: {
      get: async (k) => secretStore.get(k),
      store: async (k, v) => void secretStore.set(k, v),
      delete: async (k) => void secretStore.delete(k),
    },
    globalState: {
      get: (k) => stateStore.get(k),
      update: async (k, v) => (v === undefined ? stateStore.delete(k) : stateStore.set(k, v)),
    },
  };
  return { vscode, context, q, log, commands, listeners, diagStore, secretStore, stateStore, hoverProviders, status };
}

export function makeDoc(fsPath, text, scheme = 'file', languageId = 'plaintext') {
  const lines = text.split('\n');
  return { uri: { scheme, fsPath }, fileName: fsPath, languageId, getText: () => text, lineAt: (n) => ({ text: lines[n] || '' }) };
}

export function loadExtension(vs, { mutateExtension, licenseSource } = {}) {
  const hooks = { vscode: vs.vscode };
  if (licenseSource) hooks['./core/license'] = licenseSource;
  return loadSource('src/extension.js', mutateExtension || ((s) => s), hooks);
}

/** Count every network entry point while `fn` runs. */
export async function countNetworkCalls(fn) {
  const https = require('node:https');
  const httpMod = require('node:http');
  const net = require('node:net');
  const counts = { https: 0, http: 0, net: 0, fetch: 0 };
  const saved = { hr: https.request, hq: httpMod.request, nc: net.connect, f: globalThis.fetch };
  https.request = () => { counts.https++; throw new Error('network call in free mode'); };
  httpMod.request = () => { counts.http++; throw new Error('network call in free mode'); };
  net.connect = () => { counts.net++; throw new Error('network call in free mode'); };
  globalThis.fetch = () => { counts.fetch++; throw new Error('network call in free mode'); };
  try {
    await fn();
  } finally {
    https.request = saved.hr;
    httpMod.request = saved.hq;
    net.connect = saved.nc;
    globalThis.fetch = saved.f;
  }
  return counts;
}
