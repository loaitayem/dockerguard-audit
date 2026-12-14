// Pure helpers for the page (no DOM, no Node built-ins): audit one pasted file and build every report from the result.
import { RULES, audit, detectKind, scoreFiles, estimateBloat, planFixes, toSarif, toCsv, toMarkdown } from './dockerguard-engine.js';

export const LIMITS = Object.freeze({ maxChars: 200000 });
export const RULE_IDS = Object.freeze(RULES.map((r) => r.id));
export const MODELED_NOTE = 'Modeled estimate from stated per-rule assumptions (40 MB of recommended packages per apt install, 30 MB of apt lists, 25 MB for a recursive chmod after COPY). It is not a measured image size.';

/** Keep only a short base name so a dropped file name cannot smuggle a path into a report. */
export function safeFileName(name, kind) {
  const base = String(name || '').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 80);
  return base || (kind === 'compose' ? 'docker-compose.yml' : 'Dockerfile');
}

export function resolveKind(text, file, requested) {
  if (requested === 'dockerfile' || requested === 'compose') return requested;
  return detectKind(file) || (/^\s*services\s*:/m.test(text) ? 'compose' : 'dockerfile');
}

/** Audit one file. Returns everything the page and the downloads need. */
export function analyze(text, { file = '', kind = 'auto' } = {}) {
  let source = String(text == null ? '' : text);
  const warnings = [];
  if (source.length > LIMITS.maxChars) {
    source = source.slice(0, LIMITS.maxChars);
    warnings.push(`Input was cut to the first ${LIMITS.maxChars} characters.`);
  }
  const resolved = resolveKind(source, file, kind);
  const name = safeFileName(file, resolved);
  const result = audit(source, { file: name, kind: resolved });
  const fileResults = [{ file: name, result }];
  const health = scoreFiles(fileResults);
  const bloat = estimateBloat(fileResults);
  const plan = resolved === 'dockerfile' ? planFixes(source, { file: name }) : null;
  return { kind: resolved, file: name, source, result, fileResults, health, bloat, plan, warnings };
}

export function findingRows(a) {
  return a.result.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, category: f.category, line: f.line, message: f.message, help: f.help }));
}

export function severityCounts(a) {
  return { error: a.result.counts.error, warning: a.result.counts.warning, info: a.result.counts.info };
}

export function filterRows(rows, { severity = 'all', text = '' } = {}) {
  const q = String(text).trim().toLowerCase();
  return rows.filter((r) => (severity === 'all' || r.severity === severity) && (!q || `${r.ruleId} ${r.category} ${r.message}`.toLowerCase().includes(q)));
}

export function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

export function verdictText(a) {
  const c = severityCounts(a);
  const total = c.error + c.warning + c.info;
  const kind = a.kind === 'compose' ? 'Compose file' : 'Dockerfile';
  if (!total) return `No findings in this ${kind}: health score ${a.health.score}/100 (${a.health.grade}).`;
  return `${plural(total, 'finding', 'findings')} in this ${kind} (${c.error} error, ${c.warning} warning, ${c.info} info): health score ${a.health.score}/100 (${a.health.grade}).`;
}

export function autoFixSummary(a) {
  if (!a.plan) return 'The auto-fix preview covers Dockerfiles. Compose findings (privileged mode, docker.sock, host network, exposed ports, :latest) need a hand edit, and each message says what to change.';
  if (a.plan.changed) return `${plural(a.plan.applied.length, 'safe fix', 'safe fixes')} planned. This is a preview only: nothing is edited, and review the diff before you apply it.`;
  if (a.plan.skipped.length || a.plan.notes.length) return 'No automatic fix is safe here; see the notes below.';
  return 'Nothing to fix automatically.';
}

export function reports(a) {
  return {
    sarif: `${JSON.stringify(toSarif(a.fileResults), null, 2)}\n`,
    csv: toCsv(a.fileResults),
    markdown: toMarkdown(a.fileResults),
  };
}
