import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { require, tmpDir } from './helpers.mjs';

const pro = require('../src/core/pro-features.js');
const { audit } = require('../src/core/auditor.js');

const D = (...l) => l.join('\n') + '\n';
const fr = (file, text) => ({ file, result: audit(text, { file }) });
const BASE = D('FROM ubuntu:22.04', 'RUN apt-get update && \\', '    apt-get install -y curl git', 'ADD app.js /app/', 'WORKDIR /app', 'CMD node server.js');

/** Apply the plan's diff with the real `patch` tool in an empty temp dir and return the resulting file text. */
function applyWithPatch(original, plan) {
  const dir = tmpDir('dg-patch-');
  fs.writeFileSync(path.join(dir, 'Dockerfile'), original);
  fs.writeFileSync(path.join(dir, 'fix.diff'), plan.diff);
  const r = spawnSync('patch', ['-p1', '-i', 'fix.diff'], { cwd: dir, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(!/fuzz|offset|rej/i.test(r.stdout + r.stderr), r.stdout);
  return fs.readFileSync(path.join(dir, 'Dockerfile'), 'utf8');
}

// ---------------------------------------------------------------- score and bloat

test('health score: penalties 15/7/2, floor at 0, grades, workspace mean and an empty workspace', () => {
  const r = (counts) => ({ file: 'f', result: { counts, findings: [...Array(counts.error).fill({ severity: 'error' }), ...Array(counts.warning).fill({ severity: 'warning' }), ...Array(counts.info).fill({ severity: 'info' })] } });
  const s = pro.scoreFiles([r({ error: 1, warning: 1, info: 1 })]);
  assert.deepEqual([s.score, s.grade], [76, 'B']);
  assert.equal(pro.scoreFiles([r({ error: 9, warning: 0, info: 0 })]).score, 0);
  assert.equal(pro.scoreFiles([r({ error: 0, warning: 0, info: 0 }), r({ error: 2, warning: 0, info: 0 })]).score, 85);
  assert.equal(pro.scoreFiles([]).score, 100);
  assert.deepEqual([0, 1, 2, 3, 5].map((n) => pro.scoreFiles([r({ error: n, warning: 0, info: 0 })]).grade), ['A', 'B', 'C', 'D', 'F']);
  assert.equal(pro.scoreFiles([fr('Dockerfile', D('FROM a:1', 'USER x', 'HEALTHCHECK CMD true', 'CMD ["x"]'))]).grade, 'A');
});

test('bloat estimator: modeled MB per rule from stated assumptions, shipped stages only, overridable', () => {
  const both = pro.estimateBloat([fr('Dockerfile', D('FROM ubuntu:22.04', 'RUN apt-get install -y curl'))]);
  assert.equal(both.mbPerImage, 70);
  assert.match(both.items[0].basis, /40 MB.*30 MB/);
  assert.match(both.note, /Modeled estimate/);
  assert.equal(pro.estimateBloat([fr('Dockerfile', D('FROM ubuntu:22.04', 'RUN apt-get install --no-install-recommends -y curl'))]).mbPerImage, 30);
  assert.equal(pro.estimateBloat([fr('Dockerfile', D('FROM ubuntu:22.04 AS b', 'RUN apt-get install -y gcc', 'FROM alpine:3.20', 'USER a'))]).mbPerImage, 0);
  assert.equal(pro.estimateBloat([fr('Dockerfile', D('FROM a:1', 'RUN chmod -R 777 /app'))]).mbPerImage, 25);
  assert.equal(pro.estimateBloat([fr('Dockerfile', D('FROM a:1', 'RUN chmod 777 /app/run.sh'))]).mbPerImage, 0);
  assert.equal(pro.estimateBloat([fr('Dockerfile', D('FROM ubuntu:22.04', 'RUN apt-get install -y curl'))], { recommendedPackagesMB: 10, aptListsMB: 5 }).mbPerImage, 15);
});

// ---------------------------------------------------------------- auto-fix planner

test('planFixes: exact diff for apt flags, cleanup, ADD to COPY, non-root USER and exec-form CMD', () => {
  const plan = pro.planFixes(BASE, { file: 'Dockerfile' });
  assert.equal(plan.diff, D('--- a/Dockerfile', '+++ b/Dockerfile', '@@ -1,6 +1,7 @@', ' FROM ubuntu:22.04', ' RUN apt-get update && \\', '-    apt-get install -y curl git', '+    apt-get install --no-install-recommends -y curl git && rm -rf /var/lib/apt/lists/*', '-ADD app.js /app/', '+COPY app.js /app/', ' WORKDIR /app', '+USER 10001:10001', '-CMD node server.js', '+CMD ["node", "server.js"]'));
  assert.deepEqual(plan.applied.map((a) => a.ruleId).sort(), ['DG-001', 'DG-005', 'DG-006', 'DG-010']);
  assert.ok(plan.notes.some((n) => /numeric USER/.test(n)));
  assert.equal(plan.patchedText.includes('apt-get install --no-install-recommends -y curl git && rm -rf /var/lib/apt/lists/*'), true);
});

test('planFixes: the real patch tool reproduces patchedText for LF, CRLF, and files with no trailing newline', () => {
  const variants = { LF: BASE, CRLF: BASE.replace(/\n/g, '\r\n'), 'LF no EOL': BASE.trimEnd(), 'CRLF no EOL': BASE.replace(/\n/g, '\r\n').replace(/\r\n$/, '') };
  for (const [name, text] of Object.entries(variants)) {
    const plan = pro.planFixes(text, { file: 'Dockerfile' });
    assert.ok(plan.changed, name);
    assert.equal(applyWithPatch(text, plan), plan.patchedText, name);
    assert.ok(plan.patchedText.includes('USER 10001:10001'), name);
    if (name.includes('CRLF')) assert.ok(!/[^\r]\n/.test(plan.patchedText), `${name}: every newline stays CRLF`);
    if (name.includes('no EOL')) assert.ok(!plan.patchedText.endsWith('\n'), name);
    assert.equal(pro.planFixes(plan.patchedText, { file: 'Dockerfile' }).changed, false, `${name}: idempotent`);
  }
});

test('planFixes: the patch tool handles BOM files, multiple distant hunks and an edit on the last line without a newline', () => {
  const far = D('FROM ubuntu:22.04', 'ADD a /a', ...Array(12).fill('ENV A=1'), 'USER app', 'HEALTHCHECK CMD true', 'RUN apt-get install -y x', 'CMD ["x"]').trimEnd();
  const plan = pro.planFixes(far, { file: 'Dockerfile' });
  assert.ok((plan.diff.match(/^@@/gm) || []).length >= 2);
  assert.equal(applyWithPatch(far, plan), plan.patchedText);
  const bom = '\ufeff' + BASE;
  assert.equal(applyWithPatch(bom, pro.planFixes(bom, { file: 'Dockerfile' })), pro.planFixes(bom).patchedText);
  const lastLine = D('FROM a:1', 'USER u', 'HEALTHCHECK NONE', 'CMD echo hi').trimEnd();
  const p2 = pro.planFixes(lastLine);
  assert.match(p2.diff, /\\ No newline at end of file/);
  assert.equal(applyWithPatch(lastLine, p2), p2.patchedText);
});

test('planFixes: apt flags are not duplicated, handle apt/-y forms, several installs and flags on continuation lines', () => {
  const t = D('FROM ubuntu:22.04', 'RUN apt-get install -y \\', '    --no-install-recommends curl && \\', '    apt -y install git && apt-get install -y vim && rm -rf /var/lib/apt/lists/*', 'USER u', 'HEALTHCHECK NONE');
  const plan = pro.planFixes(t);
  assert.equal(plan.patchedText.match(/--no-install-recommends/g).length, 3);
  assert.match(plan.patchedText, /apt -y install --no-install-recommends git/);
  assert.match(plan.patchedText, /apt-get install --no-install-recommends -y vim/);
  assert.equal(pro.planFixes(plan.patchedText).changed, false);
});

test('planFixes: ADD becomes COPY only for plain local files; case is kept; URLs, archives and --checksum are skipped cleanly', () => {
  const t = D('FROM a:1', 'USER u', 'HEALTHCHECK NONE', 'add ./x.txt /x', 'ADD https://example.com/f /f', 'ADD data.tar.gz /d', 'ADD --chown=u:u y.txt /y', 'CMD ["x"]');
  const plan = pro.planFixes(t);
  assert.match(plan.patchedText, /^copy \.\/x\.txt \/x$/m);
  assert.match(plan.patchedText, /^COPY --chown=u:u y\.txt \/y$/m);
  assert.match(plan.patchedText, /^ADD https:\/\/example\.com\/f \/f$/m);
  assert.match(plan.patchedText, /^ADD data\.tar\.gz \/d$/m);
  assert.deepEqual(plan.skipped.map((s) => [s.ruleId, s.line]), [['DG-005', 5]]);
});

test('planFixes: unsafe or complex constructs are skipped with a reason and left byte-identical', () => {
  const t = D('FROM ubuntu:22.04', 'RUN apt-get install -y curl;', 'RUN ["apt-get", "install", "-y", "git"]', 'RUN <<EOF', 'apt-get install -y vim', 'EOF', 'RUN apt-get install -y a # why', 'USER root', 'HEALTHCHECK NONE', 'CMD node a.js && echo done');
  const plan = pro.planFixes(t);
  assert.ok(plan.skipped.length >= 5, JSON.stringify(plan.skipped));
  assert.match(plan.skipped.map((s) => s.reason).join('|'), /operator or comment/);
  assert.match(plan.skipped.map((s) => s.reason).join('|'), /heredoc/);
  assert.match(plan.skipped.map((s) => s.reason).join('|'), /complex shell form/);
  assert.match(plan.skipped.map((s) => s.reason).join('|'), /explicit USER root/);
  assert.ok(plan.patchedText.includes('RUN <<EOF\napt-get install -y vim\nEOF'));
  assert.ok(plan.patchedText.includes('CMD node a.js && echo done'));
  assert.ok(plan.patchedText.includes('USER root'));
});

test('planFixes: USER is added after the last build instruction of the final stage only when no USER exists; builders are untouched', () => {
  const t = D('FROM node:22 AS b', 'RUN npm ci', 'FROM node:22-slim', 'COPY --from=b /a /a', 'HEALTHCHECK CMD true', 'CMD ["node", "a"]');
  const plan = pro.planFixes(t);
  assert.equal(plan.patchedText, D('FROM node:22 AS b', 'RUN npm ci', 'FROM node:22-slim', 'COPY --from=b /a /a', 'USER 10001:10001', 'HEALTHCHECK CMD true', 'CMD ["node", "a"]'));
  assert.equal(pro.planFixes(D('FROM node:22', 'FROM node:22-slim', 'CMD ["a"]')).patchedText.split('\n')[2], 'USER 10001:10001');
});

test('planFixes: suppressed findings are not fixed, syntax errors stop planning, clean files produce an empty diff', () => {
  const ign = D('FROM ubuntu:22.04', '# dockerguard-ignore DG-006', 'RUN apt-get install -y curl', 'USER u', 'HEALTHCHECK NONE');
  assert.equal(pro.planFixes(ign).changed, false);
  const bad = pro.planFixes(D('FROM ubuntu:22.04', 'NOPE x', 'RUN apt-get install -y curl'));
  assert.equal(bad.changed, false);
  assert.match(bad.notes[0], /Syntax errors/);
  const clean = pro.planFixes(D('FROM a:1', 'USER u', 'HEALTHCHECK NONE', 'CMD ["x"]'));
  assert.deepEqual([clean.changed, clean.diff], [false, '']);
});

// ---------------------------------------------------------------- exporters

test('SARIF 2.1.0: schema, version, 16 rules, ruleIndex, levels, encoded uri and 1-based regions', () => {
  const results = [fr('docker dir/Dockerfile', D('FROM node', 'RUN sudo ls', 'ENV A_TOKEN=x'))];
  const s = pro.toSarif(results);
  assert.equal(s.version, '2.1.0');
  assert.match(s.$schema, /sarif-2\.1\.0/);
  const run = s.runs[0];
  assert.equal(run.tool.driver.name, 'LayerLantern');
  assert.equal(run.tool.driver.rules.length, 16);
  for (const r of run.results) {
    assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
    assert.equal(r.locations[0].physicalLocation.artifactLocation.uri, 'docker%20dir/Dockerfile');
    assert.ok(r.locations[0].physicalLocation.region.startColumn >= 1);
    assert.match(r.partialFingerprints['dockerguardFingerprint/v1'], /^[0-9a-f]{32}$/);
  }
  assert.deepEqual([...new Set(run.results.map((r) => r.level))].sort(), ['error', 'note', 'warning']);
  JSON.parse(JSON.stringify(s));
});

test('CSV: RFC 4180 quoting with CRLF, and every formula-leading character is neutralized', () => {
  const inject = ['=1+1', '+SUM(A1)', '-2+3', '@cmd', '\tx', '\rx', '\nx', ' =1+1', '\ufeff=1', '\u200b=1', '\u00a0@x'];
  const results = inject.map((v, i) => ({ file: v, result: { findings: [{ line: i + 1, col: 0, ruleId: 'DG-001', category: 'c', severity: 'error', message: v, help: 'h' }], counts: {} } }));
  const csv = pro.toCsv(results);
  assert.ok(csv.startsWith('file,line,column,rule,category,severity,message,help\r\n'));
  assert.ok(csv.endsWith('\r\n'));
  for (const v of inject) assert.equal(pro.neutralizeFormula(v), `'${v}`, JSON.stringify(v));
  assert.equal(pro.neutralizeFormula('42'), '42');
  assert.equal(pro.neutralizeFormula('-1.5e3'), '-1.5e3');
  assert.equal(pro.neutralizeFormula('plain'), 'plain');
  assert.equal(pro.csvCell('a,"b"'), '"a,""b"""');
  assert.equal(pro.csvCell('a\nb'), '"a\nb"');
  const rows = csv.split('\r\n');
  assert.ok(rows.slice(1, -1).every((r) => !/^[=+\-@]/.test(r)), 'no row starts with a formula character');
});

test('Markdown: escapeMd neutralizes HTML, link, image and table injection; the report labels the bloat as modeled', () => {
  const evil = '<script>alert(1)</script> [x](javascript:alert(1)) ![i](http://e/x.png) | **b** `c`';
  const esc = pro.escapeMd(evil);
  assert.ok(!esc.includes('<script>') && !/(^|[^\\])\[/.test(esc) && !/(^|[^\\])\|/.test(esc) && !/(^|[^\\])!/.test(esc));
  assert.ok(esc.includes('\\]\\(javascript:'));
  assert.equal(pro.escapeMd('a\r\nb'), 'a b');
  assert.equal(pro.escapeMd(null), '');
  const md = pro.toMarkdown([{ file: evil, result: { findings: [{ line: 1, ruleId: 'DG-002', severity: 'warning', message: evil }], counts: { error: 0, warning: 1, info: 0 } } }]);
  assert.ok(!md.includes('<script>'));
  assert.ok(!/\]\(javascript:/.test(md));
  assert.match(md, /Modeled image bloat.*not measured sizes/);
  const real = pro.toMarkdown([fr('Dockerfile', D('FROM node', 'CMD x'))]);
  assert.match(real, /# LayerLantern report/);
  assert.match(real, /\| 1 \| DG-002 \| warning \|/);
});
