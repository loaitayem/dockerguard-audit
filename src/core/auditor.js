'use strict';

/**
 * LayerLantern Free audit core (offline, zero dependencies): DG-001..DG-015 plus DG-000 syntax.
 * Dockerfile rules look at the final runtime stage where a builder stage cannot ship the problem.
 */

const { parseDockerfile, parseKeyValues, parseImageRef, shellSplit } = require('./dockerfile-parser');
const { parseCompose, isTrue } = require('./compose-parser');
const { maskShell, maskComments } = require('./shell-scan');

const R = (id, severity, category, title, help) => Object.freeze({ id, severity, category, title, help });
const RULES = Object.freeze([
  R('DG-000', 'error', 'Syntax', 'Syntax problem', 'The file could not be parsed as written; fix the syntax so every rule can run.'),
  R('DG-001', 'error', 'Security', 'Final stage runs as root', 'Add a non-root USER in the final stage (for example `USER 10001:10001`). Root in a builder stage is fine.'),
  R('DG-002', 'warning', 'Reproducibility', 'Unpinned or :latest base image', 'Pin a version tag or an @sha256 digest so rebuilds are reproducible. `scratch` and digests are accepted.'),
  R('DG-003', 'error', 'Security', 'Secret baked into an image layer', 'ENV and ARG values are stored in image metadata. Use BuildKit `--mount=type=secret` or a runtime secret instead.'),
  R('DG-004', 'error', 'Supply Chain', 'Unverified pipe-to-shell', 'Download to a file, verify a checksum or signature, then run it. Never pipe curl or wget into a shell.'),
  R('DG-005', 'warning', 'Best Practice', 'ADD instead of COPY', 'Use COPY for local files. ADD is for local tar auto-extract or a checksummed remote file (`--checksum`).'),
  R('DG-006', 'warning', 'Image Size', 'apt-get install without --no-install-recommends or list cleanup', 'Use `--no-install-recommends` and end the same RUN with `rm -rf /var/lib/apt/lists/*`.'),
  R('DG-007', 'warning', 'Build Cache', 'COPY . . before dependency install', 'Copy only the dependency manifest first, install, then COPY the rest so code edits do not reinstall everything.'),
  R('DG-008', 'info', 'Reliability', 'No HEALTHCHECK in the final stage', 'Add a HEALTHCHECK so orchestrators can detect a hung container. Skipped for scratch and distroless.'),
  R('DG-009', 'warning', 'Security', 'sudo or chmod 777 in a build step', 'Builds already run as root and need no sudo; grant the narrowest permission instead of 777.'),
  R('DG-010', 'warning', 'Reliability', 'Shell-form CMD or ENTRYPOINT', 'Use the exec form `["cmd", "arg"]` so the app is PID 1 and receives SIGTERM for graceful shutdown.'),
  R('DG-011', 'error', 'Security', 'Privileged container', '`privileged: true` gives the container nearly full host access. Grant only the specific capabilities needed.'),
  R('DG-012', 'error', 'Security', 'Docker socket mounted', 'Mounting docker.sock gives the container root-equivalent control of the host, even with `:ro`.'),
  R('DG-013', 'warning', 'Security', 'Host network or PID namespace', '`network_mode: host` and `pid: host` remove container isolation. Publish specific ports instead.'),
  R('DG-014', 'warning', 'Reproducibility', 'Unpinned :latest service image', 'Pin the image to a version tag or digest so a docker compose pull cannot change behavior.'),
  R('DG-015', 'warning', 'Security', 'Database or cache port bound to all interfaces', 'Bind to `127.0.0.1:` (for example `127.0.0.1:5432:5432`) or leave the port unpublished.'),
]);
const RULE = Object.freeze(Object.fromEntries(RULES.map((r) => [r.id, r])));
const DB_PORTS = new Set([5432, 3306, 6379, 27017, 9200]);
const SECRET_KEY = /(?:^|_)(?:SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|SECRET_ACCESS_KEY|API_KEY|APIKEY)$/i;
const ARCHIVE = /\.(?:tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst)$/i;
// A download piped (directly, or through any further pipe stage such as `tee`) into a shell.
const PIPE_SHELL = [
  /\b(?:curl|wget)\b[^|;&\n]*(?:(?<!\|)\|(?!\|)[^|;&\n]*)*?(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+\s+)?(?:ba|da|z|k|a)?sh\b/,
  /\b(?:ba|da|z)?sh\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b/,
  /\b(?:ba|da|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/,
];
const INSTALL = /\b(?:npm\s+(?:ci|install|i)\b(?![^|;&]*(?:\s-g\b|--global))|yarn\s+install\b|pnpm\s+(?:install|i)\b|pip3?\s+install\s+[^|;&]*(?:-r\b|\s\.(?:\s|$))|poetry\s+install\b|bundle\s+install\b|go\s+mod\s+(?:download|vendor)\b|composer\s+install\b|dotnet\s+restore\b)/;

function ruleFinding(id, line, endLine, col, endCol, message, extra) {
  const r = RULE[id];
  return Object.assign({ ruleId: id, severity: r.severity, category: r.category, line, endLine, col, endCol, message, help: r.help, fixable: false, meta: {} }, extra || {});
}

// ---------------------------------------------------------------- ignore comments

/** `# dockerguard-ignore DG-002` (no ids = all rules) and `# dockerguard-ignore-file DG-002`. */
function scanIgnores(lines) {
  const out = [];
  lines.forEach((text, i) => {
    const m = /(?:^|\s)#\s*dockerguard-ignore(-file)?\b(.*)$/i.exec(text);
    if (!m) return;
    const ids = (m[2].match(/DG-\d{3}/gi) || []).map((x) => x.toUpperCase());
    out.push({ line: i + 1, file: !!m[1], ids, full: text.trim().startsWith('#') });
  });
  return out;
}

function applyIgnores(findings, lines, ignoreRules) {
  const ig = scanIgnores(lines);
  const fileIds = ig.filter((x) => x.file);
  const local = ig.filter((x) => !x.file);
  const global = new Set((ignoreRules || []).map((x) => String(x).toUpperCase()));
  const isComment = (n) => n >= 1 && n <= lines.length && lines[n - 1].trim().startsWith('#');
  const covers = (rule, f) => {
    if (global.has(f.ruleId)) return true;
    if (fileIds.some((x) => !x.ids.length || x.ids.includes(f.ruleId))) return true;
    return local.some((x) => {
      if (x.ids.length && !x.ids.includes(f.ruleId)) return false;
      if (x.line >= f.line && x.line <= f.endLine) return true;
      if (!x.full) return false;
      let n = x.line + 1;
      while (n < f.line && isComment(n)) n++;
      return n === f.line;
    });
  };
  const kept = findings.filter((f) => !covers(f.ruleId, f));
  return { kept, suppressed: findings.length - kept.length };
}

// ---------------------------------------------------------------- Dockerfile

function lineEnd(lines, n) {
  return (lines[n - 1] || '').length;
}

function resolveVars(raw, args) {
  return String(raw).replace(/\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)/g, (m, a, dflt, b) => {
    const k = a || b;
    if (Object.prototype.hasOwnProperty.call(args, k) && args[k] !== null && args[k] !== '') return args[k];
    return dflt !== undefined ? dflt : m;
  });
}

function runParts(instr) {
  if (instr.json) return { flags: '', script: instr.json.join(' ') };
  const m = /^((?:--\S+\s+)*)([\s\S]*)$/.exec(instr.script);
  return { flags: m[1], script: m[2] };
}

/** Chainguard build images that ship with root: wolfi-base, chainguard-base and every `-dev` image or tag. */
function chainguardRoot(ref) {
  return /^cgr\.dev\/chainguard\/(?:wolfi-base|chainguard-base|[^/:@]*-dev)$/i.test(ref.name) || /(?:^|-)dev$/i.test(ref.tag || '');
}

function nonRootBase(ref) {
  if (!ref) return false;
  if (/(^|-)nonroot$/i.test(ref.tag || '')) return true;
  return /^cgr\.dev\/chainguard\//i.test(ref.name) && !chainguardRoot(ref);
}

function auditDockerfile(source, opts = {}) {
  const p = parseDockerfile(source);
  const lines = p.lines;
  const out = [];
  const add = (id, instr, message, extra) => out.push(ruleFinding(id, instr.line, instr.endLine, instr.col, Math.max(instr.col + 1, lineEnd(lines, instr.line)), message, extra));
  const unknownLines = p.errors.filter((e) => /^Unrecognized line|^Unknown instruction/.test(e.message));
  if (!p.stages.length && unknownLines.length >= 3) {
    out.push(ruleFinding('DG-000', 1, 1, 0, Math.max(1, lineEnd(lines, 1)), `This file does not look like a Dockerfile (${unknownLines.length} unrecognized lines, no FROM).`));
  } else {
    for (const e of p.errors) out.push(ruleFinding('DG-000', e.line, e.endLine, 0, Math.max(1, lineEnd(lines, e.line)), e.message));
  }

  const stages = p.stages;
  const byName = new Map();
  stages.forEach((s) => {
    s.ref = null;
    s.base = null;
    const resolved = resolveVars(s.image, p.globalArgs);
    const prior = byName.get(resolved.toLowerCase());
    if (prior !== undefined) s.ref = prior;
    else s.base = parseImageRef(resolved);
    if (s.name) byName.set(s.name.toLowerCase(), s.index);
  });
  const real = (s) => s.instrs.filter((x) => x.cmd !== 'ONBUILD');
  const final = stages[stages.length - 1];
  const chain = (s) => (s.ref !== null ? [s, ...chain(stages[s.ref])] : [s]);
  const shipped = new Set(final ? chain(final).map((s) => s.index) : []);
  const rootBase = (s) => chain(s)[chain(s).length - 1].base;
  /** Nearest `cmd` instruction on the stage chain (final stage first) with its distance from the final stage. */
  const effective = (s, cmd) => {
    const ch = chain(s);
    for (let k = 0; k < ch.length; k++) {
      const x = real(ch[k]).filter((i) => i.cmd === cmd).pop();
      if (x) return { x, depth: k };
    }
    return null;
  };

  for (const x of p.instructions) {
    if (x.cmd !== 'ARG' || (stages.length && x.line > stages[0].line)) continue;
    for (const kv of parseKeyValues(x.args, true)) {
      const v = String(kv.value == null ? '' : kv.value).trim();
      if (SECRET_KEY.test(kv.key) && v !== '' && !/^\$\{?[A-Za-z_]\w*\}?$/.test(v)) add('DG-003', x, `ARG ${kv.key} holds a literal secret-shaped value in the Dockerfile.`, { meta: { key: kv.key, shipped: false } });
    }
  }
  stages.forEach((s) => {
    const isFinal = s === final;
    const sh = shipped.has(s.index);
    const sv = { shipped: sh };
    // DG-002
    if (s.base && !s.base.hasVar && s.base.name.toLowerCase() !== 'scratch' && !s.base.digest && (s.base.tag === null || s.base.tag.toLowerCase() === 'latest')) {
      add('DG-002', s.from, s.base.tag === null ? `Base image "${s.base.raw}" has no tag, so it floats to :latest.` : `Base image "${s.base.raw}" uses :latest.`, { meta: sv });
    }
    let recommendsOff = false;
    let copiedAll = null;
    let installSeen = false;
    for (const x of real(s)) {
      if (x.cmd === 'ENV' || x.cmd === 'ARG') {
        for (const kv of parseKeyValues(x.args, x.cmd === 'ARG')) {
          if (!SECRET_KEY.test(kv.key) || kv.value === null) continue;
          const v = String(kv.value).trim();
          if (v === '' || /^\$\{?[A-Za-z_]\w*\}?$/.test(v)) continue;
          add('DG-003', x, `${x.cmd} ${kv.key} stores a literal secret-shaped value in the image.`, { meta: Object.assign({ key: kv.key }, sv) });
        }
      }
      if (x.cmd === 'RUN') {
        const { flags, script: rawScript } = runParts(x);
        // Rules read the quote-and-comment-masked view, so text inside a string or after `#` never fires.
        const script = maskShell(rawScript);
        if (/Install-Recommends\s*"?\s*(?:false|0)/i.test(maskComments(rawScript))) recommendsOff = true;
        if (PIPE_SHELL.some((re) => re.test(script))) add('DG-004', x, 'A download is piped straight into a shell without verification.', { meta: sv });
        if (sh) {
          const segs = script.split(/&&|\|\||;|\||\n/).filter((g) => /\bapt(?:-get)?\b[^\n]*?\binstall\b/.test(g));
          if (segs.length) {
            const noRec = !recommendsOff && segs.some((g) => !/--no-install-recommends/.test(g));
            const cacheMount = /--mount=[^\s]*type=cache[^\s]*\/var\/lib\/apt/.test(flags);
            const clean = cacheMount || /\brm\s+(?:-\S+\s+)+(?:\S+\s+)*["']?\/var\/lib\/apt\/lists\b/.test(maskComments(rawScript));
            if (noRec || !clean) {
              const why = [noRec ? 'is missing --no-install-recommends' : '', !clean ? 'does not remove /var/lib/apt/lists/* in the same RUN' : ''].filter(Boolean).join(' and ');
              add('DG-006', x, `apt-get install ${why}.`, { fixable: true, meta: { shipped: sh, noRecommends: noRec, noCleanup: !clean } });
            }
          }
        }
        if (/(?:^|[;&|(]\s*|\bthen\s+|\bdo\s+)sudo\b/m.test(script)) add('DG-009', x, 'RUN uses sudo; build steps already run as root.', { meta: Object.assign({ kind: 'sudo' }, sv) });
        if (/\bchmod\s+(?:-\S+\s+)*(?:0?777|a\+rwx|ugo\+rwx)\b/.test(script)) {
          add('DG-009', x, 'RUN sets mode 777, which makes files writable by every user.', { meta: Object.assign({ kind: 'chmod', recursive: /\bchmod\s+(?:-\w*R\w*|--recursive)\s/.test(script) }, sv) });
        }
        if (copiedAll && !installSeen && INSTALL.test(script)) {
          installSeen = true;
          add('DG-007', copiedAll, 'COPY of the whole build context comes before the dependency install, so every code edit reinstalls dependencies.', { meta: sv });
        }
      }
      if (x.cmd === 'COPY' || x.cmd === 'ADD') {
        const toks = x.json || shellSplit(x.args);
        const flags = toks.filter((t) => t.startsWith('--'));
        const srcs = toks.filter((t) => !t.startsWith('--')).slice(0, -1);
        if (flags.some((f) => /^--chmod=0?777$/.test(f))) add('DG-009', x, `${x.cmd} sets --chmod=777.`, { meta: Object.assign({ kind: 'chmod', recursive: true }, sv) });
        if (x.cmd === 'COPY' && !flags.some((f) => /^--from=/.test(f)) && !copiedAll && srcs.some((t) => t === '.' || t === './' || t === './.')) copiedAll = x;
        if (x.cmd === 'ADD' && !x.heredocs.length) {
          const urls = srcs.filter((t) => /^https?:\/\//i.test(t));
          const gitSrc = (t) => /^git@|\.git(?:#|$)/i.test(t);
          const checksum = flags.some((f) => /^--checksum=/.test(f));
          const badLocal = srcs.filter((t) => !/^https?:\/\//i.test(t) && !gitSrc(t) && !/\$/.test(t) && !ARCHIVE.test(t));
          const badUrl = urls.filter((t) => !gitSrc(t) && !checksum);
          if (srcs.length && (badLocal.length || badUrl.length)) {
            const safeFix = !urls.length && !badUrl.length && !flags.some((f) => /^--(?:checksum|keep-git-dir|unpack)\b/.test(f)) && srcs.every((t) => !gitSrc(t) && !/\$/.test(t) && !ARCHIVE.test(t));
            add('DG-005', x, badUrl.length ? 'ADD downloads a remote URL without a checksum.' : 'ADD is used for local files; COPY is explicit and has no hidden extraction.', { fixable: safeFix, meta: Object.assign({ remote: badUrl.length > 0 }, sv) });
          }
        }
      }
    }
    if (isFinal) {
      // DG-001
      let user = null;
      for (let c = s; c && !user; c = c.ref !== null ? stages[c.ref] : null) {
        const u = real(c).filter((x) => x.cmd === 'USER').pop();
        if (u) user = u;
        else if (c.ref === null && nonRootBase(c.base)) user = { args: 'nonroot', implicit: true };
      }
      if (!user) add('DG-001', s.from, 'The final stage never sets a non-root USER, so the container runs as root.', { fixable: true, meta: { kind: 'missing' } });
      else if (!user.implicit && /^(?:root|0)(?::.*)?$/i.test(user.args.trim())) add('DG-001', user, `The final stage ends with USER ${user.args.trim()}, so the container runs as root.`, { meta: { kind: 'root' } });
      // DG-008: the nearest HEALTHCHECK on the stage chain decides; `HEALTHCHECK NONE` disables the check.
      const rb = rootBase(s);
      const minimal = rb && (rb.name.toLowerCase() === 'scratch' || /distroless/i.test(rb.name) || /^cgr\.dev\/chainguard\/static/i.test(rb.name));
      const health = effective(s, 'HEALTHCHECK');
      if (!minimal && (!health || /^NONE\s*$/i.test(health.x.args.trim()))) add('DG-008', s.from, 'The final stage has no HEALTHCHECK.', { meta: { shipped: true } });
      // DG-010: judge the effective CMD and ENTRYPOINT, walking the stage chain like USER.
      const entry = effective(s, 'ENTRYPOINT');
      const cmdHit = effective(s, 'CMD');
      const cmdLive = cmdHit && !(entry && entry.depth < cmdHit.depth);
      for (const x of [cmdLive ? cmdHit.x : null, entry && entry.x]) {
        if (!x || x.json || /^exec\s/.test(x.args)) continue;
        const tokens = shellSplit(x.args);
        const simple = /^[\w./:@%+,=-]+(?:\s+[\w./:@%+,=-]+)*$/.test(x.args) && !/^\w+=/.test(x.args) && !x.heredocs.length;
        add('DG-010', x, `${x.cmd} uses shell form, so the app does not receive SIGTERM as PID 1.`, { fixable: simple && x.line === x.endLine, meta: { shipped: true, tokens: simple ? tokens : null } });
      }
    }
  });
  const ignored = applyIgnores(out, lines, opts.ignoreRules);
  return finish('dockerfile', ignored, { isDockerfile: p.instructions.length > 0 || p.errors.length > 0, parsed: p });
}

// ---------------------------------------------------------------- compose

function portInfo(entry) {
  if (entry.map) return { host: entry.map.host_ip || '', published: entry.map.published || '', target: entry.map.target || '' };
  let s = String(entry.value).replace(/\/(?:tcp|udp|sctp)$/i, '');
  let ip = '';
  const br = /^(\[[^\]]*\]):/.exec(s);
  if (br) {
    ip = br[1];
    s = s.slice(br[0].length);
  }
  const parts = s.split(':');
  if (!br && parts.length === 3) ip = parts.shift();
  return parts.length === 2 ? { host: ip, published: parts[0], target: parts[1] } : null;
}

/** True when a port field (`5432` or a range `5430-5439`) contains a database or cache port. */
function hasDbPort(field) {
  const m = /^(\d+)(?:-(\d+))?$/.exec(String(field).trim());
  if (!m) return false;
  const lo = Number(m[1]);
  const hi = m[2] === undefined ? lo : Number(m[2]);
  for (const p of DB_PORTS) if (p >= Math.min(lo, hi) && p <= Math.max(lo, hi)) return true;
  return false;
}

function auditCompose(source, opts = {}) {
  const p = parseCompose(source);
  const lines = p.lines;
  const out = [];
  const at = (id, line, message, extra) => out.push(ruleFinding(id, line, line, (lines[line - 1] || '').length - (lines[line - 1] || '').trimStart().length, Math.max(1, (lines[line - 1] || '').length), message, extra));
  for (const e of p.errors) out.push(ruleFinding('DG-000', e.line, e.endLine, 0, Math.max(1, (lines[e.line - 1] || '').length), e.message, { severity: 'warning' }));
  for (const s of p.services) {
    if (isTrue(s.privileged)) at('DG-011', s.privileged.line, `Service "${s.name}" runs privileged.`);
    const socket = (src) => /(?:^|[/\\])docker\.sock$/.test(String(src || '').trim().replace(/["']/g, ''));
    for (const v of s.volumes) {
      const src = v.map ? v.map.source : String(v.value).split(':')[0];
      if (socket(src)) at('DG-012', v.line, `Service "${s.name}" mounts the Docker socket.`);
    }
    if (s.networkMode && /^host$/i.test(s.networkMode.value)) at('DG-013', s.networkMode.line, `Service "${s.name}" uses network_mode: host.`);
    if (s.pid && /^host$/i.test(s.pid.value)) at('DG-013', s.pid.line, `Service "${s.name}" shares the host PID namespace.`);
    if (s.image && !s.hasBuild) {
      const ref = parseImageRef(s.image.value);
      if (!ref.hasVar && !ref.digest && ref.name && (ref.tag === null || ref.tag.toLowerCase() === 'latest')) at('DG-014', s.image.line, `Service "${s.name}" uses the unpinned image "${ref.raw}".`);
    }
    for (const entry of s.ports) {
      const pi = portInfo(entry);
      if (!pi || pi.published === '') continue;
      const loop = /^(?:127\.|\[?::1\]?$|localhost)/.test(pi.host);
      if ([pi.published, pi.target].some(hasDbPort) && !loop) {
        const where = pi.host === '' ? 'all interfaces (no host IP)' : pi.host;
        at('DG-015', entry.line, `Service "${s.name}" publishes ${pi.published}:${pi.target} on ${where}.`);
      }
    }
  }
  const ignored = applyIgnores(out, lines, opts.ignoreRules);
  return finish('compose', ignored, { isCompose: p.isCompose, services: p.services.map((s) => s.name) });
}

function finish(kind, { kept, suppressed }, extra) {
  const findings = kept.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  const counts = { error: 0, warning: 0, info: 0 };
  findings.forEach((f) => (counts[f.severity] += 1));
  return Object.assign({ kind, findings, counts, suppressed }, extra);
}

function detectKind(file, languageId) {
  const base = String(file || '').split(/[\\/]/).pop();
  if (/^(?:docker-)?compose(?:[.-].+)?\.ya?ml$/i.test(base)) return 'compose';
  if (languageId === 'dockerfile' || (/^(?:Dockerfile|Containerfile)(?:\..+)?$|\.(?:dockerfile|containerfile)$/i.test(base) && !/\.(?:json|xml|md|txt|ya?ml|tmLanguage|js|ts|py|png|svg)$/i.test(base))) return 'dockerfile';
  return null;
}

function audit(text, opts = {}) {
  const kind = opts.kind || detectKind(opts.file, opts.languageId) || (/^\s*services\s*:/m.test(text) ? 'compose' : 'dockerfile');
  return kind === 'compose' ? auditCompose(text, opts) : auditDockerfile(text, opts);
}

module.exports = { RULES, RULE, DB_PORTS, audit, auditDockerfile, auditCompose, detectKind, scanIgnores, resolveVars, runParts };
