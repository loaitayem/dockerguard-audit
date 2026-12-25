'use strict';

/**
 * LayerLantern Pro features (unlocked by a Polar.sh license, enforced by the extension layer):
 *   - health score 0-100 and a MODELED image-bloat savings estimate (assumptions are explicit)
 *   - safe dry-run auto-fix planner (unified diff only; never writes files)
 *   - SARIF 2.1.0, Markdown and RFC 4180 formula-safe CSV exporters
 */

const crypto = require('crypto');
const { RULES, auditDockerfile } = require('./auditor');
const { maskShell } = require('./shell-scan');

const PENALTY = Object.freeze({ error: 15, warning: 7, info: 2 });
const VERSION = '1.0.0';
const NO_RECOMMENDS = ' --no-install-recommends';
const CLEANUP = ' && rm -rf /var/lib/apt/lists/*';
const NON_ROOT = 'USER 10001:10001';

/** Per-rule modeled assumptions. They are estimates for a typical Debian or Ubuntu base, not measurements. */
const DEFAULT_ASSUMPTIONS = Object.freeze({
  recommendedPackagesMB: 40,
  aptListsMB: 30,
  chmodDuplicateLayerMB: 25,
});

function grade(score) {
  return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
}

/** Health score 0-100 per file and for the workspace (mean of file scores). */
function scoreFiles(fileResults) {
  const files = fileResults.map(({ file, result }) => {
    let score = 100;
    for (const f of result.findings) score -= PENALTY[f.severity] || 0;
    score = Math.max(0, score);
    return { file, score, grade: grade(score), counts: result.counts };
  });
  const score = files.length ? Math.round(files.reduce((a, f) => a + f.score, 0) / files.length) : 100;
  const totals = { error: 0, warning: 0, info: 0 };
  files.forEach((f) => Object.keys(totals).forEach((k) => (totals[k] += f.counts[k])));
  return { score, grade: grade(score), files, totals };
}

/** Modeled image-size savings if the shipped-stage findings were fixed. Estimates only, never measured sizes. */
function estimateBloat(fileResults, overrides = {}) {
  const a = Object.assign({}, DEFAULT_ASSUMPTIONS, overrides);
  const items = [];
  for (const { file, result } of fileResults) {
    for (const f of result.findings) {
      if (!f.meta || f.meta.shipped === false) continue;
      let mb = 0;
      let basis = '';
      if (f.ruleId === 'DG-006') {
        if (f.meta.noRecommends) (mb += a.recommendedPackagesMB), (basis += `${a.recommendedPackagesMB} MB of recommended packages per install RUN`);
        if (f.meta.noCleanup) (mb += a.aptListsMB), (basis += `${basis ? ' + ' : ''}${a.aptListsMB} MB of apt package lists left in the layer`);
      } else if (f.ruleId === 'DG-009' && f.meta.kind === 'chmod' && f.meta.recursive) {
        mb = a.chmodDuplicateLayerMB;
        basis = `${a.chmodDuplicateLayerMB} MB: a recursive chmod after COPY rewrites the copied files into a second layer`;
      }
      if (mb > 0) items.push({ ruleId: f.ruleId, file, line: f.line, mb, basis });
    }
  }
  const total = items.reduce((s, i) => s + i.mb, 0);
  return { mbPerImage: total, items, assumptions: a, note: 'Modeled estimate from the stated per-rule assumptions, not a measured image size.' };
}

// ---------------------------------------------------------------- auto-fix planner

/**
 * Rewrite a RUN's physical lines so every real apt install gets --no-install-recommends. Returns null if unsure.
 * Matching runs on the quote-and-comment-masked view, so `echo "apt-get install -y x"` and a `# apt-get install`
 * comment are never edited; the edit itself is spliced into the original text at the same offsets.
 */
function fixRecommends(phys) {
  const re = /\b(apt(?:-get)?(?:\s+-\S+)*\s+install)\b/g;
  const masked = maskShell(phys.join('\n')).split('\n');
  let hits = 0;
  const out = phys.map((line, idx) => {
    const view = masked[idx];
    let res = '';
    let last = 0;
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(view))) {
      const end = m.index + m[0].length;
      const tail = [view.slice(end), ...masked.slice(idx + 1)].join(' ').split(/&&|\|\||;|\|/)[0];
      if (/--no-install-recommends/.test(tail)) continue;
      hits++;
      res += line.slice(last, end) + NO_RECOMMENDS;
      last = end;
    }
    return res + line.slice(last);
  });
  return hits ? out : null;
}

function planFixes(text, opts = {}) {
  const file = opts.file || 'Dockerfile';
  const source = String(text);
  const res = auditDockerfile(source, opts);
  const applied = [];
  const skipped = [];
  const notes = [];
  const eofNl = source.endsWith('\n');
  const orig = source.split('\n');
  if (eofNl) orig.pop();
  const fileCr = source.includes('\r\n') ? '\r' : '';
  const body = (i) => orig[i].replace(/\r$/, '');
  const crOf = (i) => (orig[i].endsWith('\r') ? '\r' : '');
  const ops = new Map();
  const op = (i) => {
    if (!ops.has(i)) ops.set(i, { before: [], replace: null, after: [] });
    return ops.get(i);
  };
  const instrAt = (line) => res.parsed.instructions.find((x) => x.line === line);
  const skip = (f, reason) => skipped.push({ ruleId: f.ruleId, line: f.line, reason });

  if (res.findings.some((f) => f.ruleId === 'DG-000')) {
    notes.push('Syntax errors (DG-000) are present, so no automatic fixes were planned.');
  } else {
    const stages = res.parsed.stages;
    for (const f of res.findings) {
      const x = instrAt(f.line);
      if (f.ruleId === 'DG-006' && x) {
        if (x.json || x.heredocs.length) {
          skip(f, 'RUN uses exec form or a heredoc');
          continue;
        }
        const idxs = [];
        for (let n = x.line - 1; n <= x.endLine - 1; n++) idxs.push(n);
        let phys = idxs.map(body);
        let did = [];
        if (f.meta.noRecommends) {
          const fixed = fixRecommends(phys);
          if (fixed) (phys = fixed), did.push('--no-install-recommends');
          else skip(f, 'could not place --no-install-recommends on a single line');
        }
        if (f.meta.noCleanup) {
          const lastLine = phys[phys.length - 1].trimEnd();
          const view = maskShell(phys.join('\n')).split('\n').pop().trimEnd();
          if (/(?:;|&&|\|\||\||\\)$/.test(view) || /(?:^|\s)#/.test(view)) skip(f, 'the RUN ends in an operator or comment');
          else (phys[phys.length - 1] = lastLine + CLEANUP), did.push('apt lists cleanup');
        }
        if (did.length) {
          idxs.forEach((n, k) => {
            if (phys[k] !== body(n)) op(n).replace = [phys[k] + crOf(n)];
          });
          applied.push({ ruleId: 'DG-006', line: f.line, description: `Added ${did.join(' and ')}` });
        }
      } else if (f.ruleId === 'DG-005') {
        if (!f.fixable) skip(f, f.meta.remote ? 'remote ADD needs a checksum or a download step' : 'ADD uses a feature COPY does not support');
        else {
          const n = f.line - 1;
          const kw = /^\s*(ADD)/i.exec(body(n))[1];
          op(n).replace = [body(n).replace(/^(\s*)ADD/i, `$1${kw === 'ADD' ? 'COPY' : kw === 'add' ? 'copy' : 'Copy'}`) + crOf(n)];
          applied.push({ ruleId: 'DG-005', line: f.line, description: 'Replaced ADD with COPY' });
        }
      } else if (f.ruleId === 'DG-010') {
        if (!f.fixable || !f.meta.tokens) skip(f, 'complex shell form; convert by hand');
        else {
          const n = f.line - 1;
          const indent = /^\s*/.exec(body(n))[0];
          op(n).replace = [`${indent}${x.keyword} [${f.meta.tokens.map((t) => JSON.stringify(t)).join(', ')}]${crOf(n)}`];
          applied.push({ ruleId: 'DG-010', line: f.line, description: `Converted ${x.cmd} to exec form` });
        }
      } else if (f.ruleId === 'DG-001') {
        if (f.meta.kind !== 'missing') skip(f, 'explicit USER root: choose the right user by hand');
        else {
          const fin = stages[stages.length - 1];
          const anchor = fin.instrs.filter((i) => ['RUN', 'COPY', 'ADD', 'WORKDIR'].includes(i.cmd)).pop() || fin.from;
          op(anchor.endLine - 1).after.push(NON_ROOT + fileCr);
          applied.push({ ruleId: 'DG-001', line: f.line, description: `Added ${NON_ROOT} after line ${anchor.endLine}` });
          notes.push('A numeric USER needs no /etc/passwd entry, but check file ownership and writable paths before shipping.');
        }
      }
    }
  }

  // Expand every original line into its new lines (shared by the diff and the patched text).
  const last = orig.length - 1;
  const noEolLast = !eofNl && last >= 0;
  const expand = (i) => {
    const o = ops.get(i) || { before: [], replace: null, after: [] };
    const base = o.replace || [orig[i]];
    let news = [...o.before, ...base, ...o.after];
    if (noEolLast && i === last && (o.replace || o.after.length)) {
      news = news.map((l, k) => (k === news.length - 1 ? l.replace(/\r$/, '') : fileCr && !l.endsWith('\r') ? l + fileCr : l));
    }
    return { o, news };
  };

  const keyed = [...ops.keys()].sort((a, b) => a - b);
  const patched = [];
  for (let i = 0; i < orig.length; i++) patched.push(...expand(i).news);
  const patchedText = keyed.length ? patched.join('\n') + (eofNl ? '\n' : '') : source;

  const CTX = 3;
  const hunks = [];
  for (const i of keyed) {
    const lo = Math.max(0, i - CTX);
    const hi = Math.min(orig.length - 1, i + CTX);
    const prev = hunks[hunks.length - 1];
    if (prev && lo <= prev.hi + 1) prev.hi = Math.max(prev.hi, hi);
    else hunks.push({ lo, hi });
  }
  const NOEOL = '\\ No newline at end of file';
  const out = [];
  let delta = 0;
  for (const h of hunks) {
    const lines = [];
    let oldCount = 0;
    let newCount = 0;
    for (let i = h.lo; i <= h.hi; i++) {
      const { o, news } = expand(i);
      const atEnd = noEolLast && i === last;
      const changed = !!(o.replace || o.before.length || o.after.length);
      if (!changed) {
        lines.push(` ${orig[i]}`);
        oldCount++;
        newCount++;
        if (atEnd) lines.push(NOEOL);
        continue;
      }
      const origIdx = o.before.length;
      news.forEach((l, k) => {
        if (k === origIdx) {
          if (o.replace || (atEnd && o.after.length)) {
            lines.push(`-${orig[i]}`);
            oldCount++;
            if (atEnd) lines.push(NOEOL);
            lines.push(`+${l}`);
            newCount++;
          } else {
            lines.push(` ${l}`);
            oldCount++;
            newCount++;
          }
        } else {
          lines.push(`+${l}`);
          newCount++;
        }
      });
      if (atEnd && news.length) lines.push(NOEOL);
    }
    out.push(`@@ -${h.lo + 1},${oldCount} +${h.lo + 1 + delta},${newCount} @@`, ...lines);
    delta += newCount - oldCount;
  }
  const diff = hunks.length ? [`--- a/${file}`, `+++ b/${file}`, ...out].join('\n') + '\n' : '';
  return { file, diff, patchedText, applied, skipped, notes: [...new Set(notes)], changed: hunks.length > 0 };
}

// ---------------------------------------------------------------- exporters

const SARIF_LEVEL = Object.freeze({ error: 'error', warning: 'warning', info: 'note' });

function sarifUri(file) {
  return String(file).replace(/\\/g, '/').replace(/^\.\//, '').split('/').map((seg) => encodeURIComponent(seg)).join('/');
}

function toSarif(fileResults, opts = {}) {
  const rules = RULES.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.title },
    fullDescription: { text: r.help },
    help: { text: r.help },
    defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
    properties: { category: r.category, tags: ['docker', r.category.toLowerCase().replace(/\s+/g, '-')] },
  }));
  const results = [];
  for (const { file, result } of fileResults) {
    for (const f of result.findings) {
      const uri = sarifUri(file);
      results.push({
        ruleId: f.ruleId,
        ruleIndex: rules.findIndex((r) => r.id === f.ruleId),
        level: SARIF_LEVEL[f.severity] || 'warning',
        message: { text: f.message },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line, startColumn: f.col + 1, endLine: f.line, endColumn: f.endCol + 1 } } }],
        partialFingerprints: { 'dockerguardFingerprint/v1': crypto.createHash('sha256').update(`${uri}|${f.ruleId}|${f.message}`).digest('hex').slice(0, 32) },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'LayerLantern', version: opts.version || VERSION, rules } }, columnKind: 'utf16CodeUnits', results }],
  };
}

const PLAIN_NUMBER = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;
const LEADING_INVISIBLE = /^[\p{Cc}\p{Cf}\p{Z}\uFEFF]/u;

/** Neutralize spreadsheet formula injection while leaving plain numbers untouched. */
function neutralizeFormula(value) {
  const s = String(value);
  if (s === '' || PLAIN_NUMBER.test(s)) return s;
  if (LEADING_INVISIBLE.test(s) || '=+-@\t\r\n'.includes(s[0])) return `'${s}`;
  return s;
}

function csvCell(value) {
  const s = neutralizeFormula(value == null ? '' : value);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(fileResults) {
  const rows = [['file', 'line', 'column', 'rule', 'category', 'severity', 'message', 'help']];
  for (const { file, result } of fileResults) {
    for (const f of result.findings) rows.push([file, f.line, f.col + 1, f.ruleId, f.category, f.severity, f.message, f.help]);
  }
  return rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

/** Escape untrusted text for Markdown: no HTML, links, images, tables or emphasis can be injected. */
function escapeMd(value) {
  return String(value == null ? '' : value)
    .replace(/\r?\n/g, ' ')
    .replace(/[\\`|<>[\]()*_&!~]/g, (c) => `\\${c}`);
}

function toMarkdown(fileResults, opts = {}) {
  const health = scoreFiles(fileResults);
  const bloat = estimateBloat(fileResults, opts.assumptions);
  const out = [];
  out.push('# LayerLantern report', '');
  out.push(`**Health score:** ${health.score}/100 (${health.grade})  `);
  out.push(`**Findings:** ${health.totals.error} error, ${health.totals.warning} warning, ${health.totals.info} info across ${health.files.length} file(s)  `);
  out.push(`**Modeled image bloat:** about ${bloat.mbPerImage} MB (estimate from stated per-rule assumptions, not measured sizes)`, '');
  out.push('| File | Score | Errors | Warnings | Info |', '| --- | ---: | ---: | ---: | ---: |');
  for (const f of health.files) out.push(`| ${escapeMd(f.file)} | ${f.score} | ${f.counts.error} | ${f.counts.warning} | ${f.counts.info} |`);
  for (const { file, result } of fileResults) {
    if (!result.findings.length) continue;
    out.push('', `## ${escapeMd(file)}`, '', '| Line | Rule | Severity | Message |', '| ---: | --- | --- | --- |');
    for (const f of result.findings) out.push(`| ${f.line} | ${f.ruleId} | ${f.severity} | ${escapeMd(f.message)} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = { PENALTY, DEFAULT_ASSUMPTIONS, scoreFiles, estimateBloat, planFixes, toSarif, toCsv, toMarkdown, neutralizeFormula, csvCell, escapeMd, sarifUri };
