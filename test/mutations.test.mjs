import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadSource, swap, ORG_ID, KEY, createVsCode, makeDoc, loadExtension, tmpDir } from './helpers.mjs';

/**
 * Real source-mutation killers. Each case compiles the real source in memory, applies ONE logic-changing
 * text mutation, and proves the invariant (a) passes on the real code and (b) FAILS on the mutant with an
 * assertion error. loadSource throws when the mutation anchor is missing, so drifted source fails loudly.
 */
function killer(name, { load, invariant }) {
  test(`mutation killer: ${name}`, async () => {
    await invariant(load(false));
    const mutant = load(true);
    await assert.rejects(async () => invariant(mutant), (err) => err instanceof assert.AssertionError);
  });
}
const mut = (rel, from, to) => (mutate) => loadSource(rel, mutate ? swap(from, to) : (s) => s);
const AUD = 'src/core/auditor.js';
const PAR = 'src/core/dockerfile-parser.js';
const PRO = 'src/core/pro-features.js';
const LIC = 'src/core/license.js';
const withOrg = (s) => s.replace("'POLAR_ORG_ID_PLACEHOLDER'", `'${ORG_ID}'`);
const licMut = (from, to) => (mutate) => loadSource(LIC, (s) => (mutate ? swap(from, to)(withOrg(s)) : withOrg(s)));
const extMut = (from, to) => (mutate) => (vs) => loadExtension(vs, { mutateExtension: mutate ? swap(from, to) : undefined });

const D = (...l) => l.join('\n') + '\n';
const ids = (m, text, opts) => m.audit(text, opts).findings.map((f) => f.ruleId);
const T0 = Date.UTC(2026, 11, 14, 12);
const GRANT = { id: 'l', organization_id: ORG_ID, status: 'granted', expires_at: null };

// ---------------------------------------------------------------- auditor: Dockerfile rules

killer('DG-001 judges the first stage instead of the final stage', {
  load: mut(AUD, 'const final = stages[stages.length - 1];', 'const final = stages[0];'),
  invariant: (a) => {
    assert.ok(!ids(a, D('FROM node:22 AS b', 'USER root', 'FROM node:22-slim', 'USER n')).includes('DG-001'));
    assert.ok(ids(a, D('FROM node:22 AS b', 'USER n', 'FROM node:22-slim', 'CMD ["x"]')).includes('DG-001'));
  },
});

killer('DG-001 stops treating uid 0 as root', {
  load: mut(AUD, '/^(?:root|0)(?::.*)?$/i', '/^(?:root)(?::.*)?$/i'),
  invariant: (a) => assert.ok(ids(a, D('FROM a:1', 'USER 0')).includes('DG-001')),
});

killer('DG-002 stops recognising :latest', {
  load: mut(AUD, "s.base.tag.toLowerCase() === 'latest'", "s.base.tag.toLowerCase() === 'lates'"),
  invariant: (a) => assert.ok(ids(a, D('FROM node:latest')).includes('DG-002')),
});

killer('DG-002 flags digest-pinned images (digest exemption removed)', {
  load: mut(AUD, '!s.base.digest && (s.base.tag === null', 'true && (s.base.tag === null'),
  invariant: (a) => assert.ok(!ids(a, D(`FROM node@sha256:${'a'.repeat(64)}`)).includes('DG-002')),
});

killer('DG-002 flags scratch (scratch exemption removed)', {
  load: mut(AUD, "s.base.name.toLowerCase() !== 'scratch'", 'true'),
  invariant: (a) => assert.ok(!ids(a, D('FROM scratch')).includes('DG-002')),
});

killer('DG-003 flags empty values (empty-value exemption removed)', {
  load: mut(AUD, "if (v === '' || ", 'if ('),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', 'ENV DB_PASSWORD=')).includes('DG-003')),
});

killer('DG-003 secret key match loses its end anchor (TOKEN_URL becomes a false positive)', {
  load: mut(AUD, '|APIKEY)$/i', '|APIKEY)/i'),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', 'ENV TOKEN_URL=https://x')).includes('DG-003')),
});

killer('DG-004 stops recognising wget', {
  load: mut(AUD, String.raw`/\b(?:curl|wget)\b[^|;&\n]*(?:`, String.raw`/\b(?:curl)\b[^|;&\n]*(?:`),
  invariant: (a) => assert.ok(ids(a, D('FROM a:1', 'RUN wget -qO- https://x | bash')).includes('DG-004')),
});

killer('DG-005 flags .tgz archives (auto-extract exemption narrowed)', {
  load: mut(AUD, 'tar\\.gz|tgz|', 'tar\\.gz|'),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', 'ADD x.tgz /x')).includes('DG-005')),
});

killer('DG-005 ignores --checksum on remote ADD', {
  load: mut(AUD, 'const checksum = flags.some((f) => /^--checksum=/.test(f));', 'const checksum = false;'),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', `ADD --checksum=sha256:${'a'.repeat(64)} https://x.io/f /f`)).includes('DG-005')),
});

killer('DG-006 needs both problems at once (|| turned into &&)', {
  load: mut(AUD, 'if (noRec || !clean) {', 'if (noRec && !clean) {'),
  invariant: (a) => assert.ok(ids(a, D('FROM ubuntu:22.04', 'RUN apt-get install --no-install-recommends -y curl')).includes('DG-006')),
});

killer('DG-006 also flags non-shipped builder stages', {
  load: mut(AUD, '        if (sh) {\n          const segs', '        if (true) {\n          const segs'),
  invariant: (a) => assert.ok(!ids(a, D('FROM ubuntu:22.04 AS b', 'RUN apt-get install -y gcc', 'FROM alpine:3.20', 'USER a')).includes('DG-006')),
});

killer('DG-007 flags global npm installs (lookahead removed)', {
  load: mut(AUD, '(?![^|;&]*(?:\\s-g\\b|--global))', ''),
  invariant: (a) => assert.ok(!ids(a, D('FROM node:22', 'COPY . .', 'RUN npm install -g pnpm')).includes('DG-007')),
});

killer('DG-007 counts COPY --from as a whole-context copy', {
  load: mut(AUD, '!flags.some((f) => /^--from=/.test(f)) && !copiedAll', '!copiedAll'),
  invariant: (a) => assert.ok(!ids(a, D('FROM node:22', 'COPY --from=x . /y', 'RUN npm ci')).includes('DG-007')),
});

killer('DG-008 stops skipping scratch', {
  load: mut(AUD, "rb.name.toLowerCase() === 'scratch' || ", 'false || '),
  invariant: (a) => assert.ok(!ids(a, D('FROM scratch', 'COPY a /a')).includes('DG-008')),
});

killer('DG-009 flags "apt-get install sudo" (command-position check removed)', {
  load: mut(AUD, String.raw`/(?:^|[;&|(]\s*|\bthen\s+|\bdo\s+)sudo\b/m`, String.raw`/\bsudo\b/m`),
  invariant: (a) => {
    assert.ok(!ids(a, D('FROM a:1', 'RUN apt-get install -y --no-install-recommends sudo && rm -rf /var/lib/apt/lists/*')).includes('DG-009'));
    assert.ok(ids(a, D('FROM a:1', 'RUN sudo ls')).includes('DG-009'));
  },
});

killer('DG-010 flags the exec wrapper form', {
  load: mut(AUD, '/^exec\\s/.test(x.args)', 'false'),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', 'CMD exec node x.js')).includes('DG-010')),
});

killer('DG-010 flags JSON exec form (json short-circuit removed)', {
  load: mut(AUD, 'if (!x || x.json || ', 'if (!x || '),
  invariant: (a) => assert.ok(!ids(a, D('FROM a:1', 'CMD ["node", "x.js"]')).includes('DG-010')),
});

killer('ignore: a blank line no longer breaks the comment-above link', {
  load: mut(AUD, 'return n === f.line;', 'return n <= f.line;'),
  invariant: (a) => assert.ok(ids(a, D('FROM a:1', '# dockerguard-ignore DG-009', '', 'RUN sudo ls')).includes('DG-009')),
});

killer('ignore: a comment inside a continued RUN no longer covers the instruction', {
  load: mut(AUD, 'if (x.line >= f.line && x.line <= f.endLine) return true;', 'if (x.line === f.line) return true;'),
  invariant: (a) => assert.ok(!ids(a, D('FROM ubuntu:22.04', 'RUN apt-get update && \\', '    # dockerguard-ignore DG-006', '    apt-get install -y curl')).includes('DG-006')),
});

// ---------------------------------------------------------------- auditor: compose rules

const svc = (...l) => D('services:', '  s:', ...l.map((x) => `    ${x}`));

killer('DG-012 reads the wrong side of a volume mapping', {
  load: mut(AUD, "String(v.value).split(':')[0]", "String(v.value).split(':')[1]"),
  invariant: (a) => assert.ok(ids(a, svc('image: x:1', 'volumes:', '  - /var/run/docker.sock:/sock')).includes('DG-012')),
});

killer('DG-013 stops checking pid: host', {
  load: mut(AUD, '/^host$/i.test(s.pid.value)', '/^hos$/i.test(s.pid.value)'),
  invariant: (a) => assert.ok(ids(a, svc('image: x:1', 'pid: host')).includes('DG-013')),
});

killer('DG-014 flags services that build their own image', {
  load: mut(AUD, 'if (s.image && !s.hasBuild) {', 'if (s.image) {'),
  invariant: (a) => assert.ok(!ids(a, svc('build: .', 'image: app:latest')).includes('DG-014')),
});

killer('DG-015 flags loopback bindings (loopback exemption removed)', {
  load: mut(AUD, '[pi.published, pi.target].some(hasDbPort) && !loop', '[pi.published, pi.target].some(hasDbPort)'),
  invariant: (a) => assert.ok(!ids(a, svc('image: x:1', 'ports:', '  - "127.0.0.1:5432:5432"')).includes('DG-015')),
});

// ---------------------------------------------------------------- parsers

killer('parser: line continuations are not joined', {
  load: mut(PAR, 'if (body.endsWith(esc)) {', 'if (false && body.endsWith(esc)) {'),
  invariant: (p) => {
    const run = p.parseDockerfile(D('FROM a:1', 'RUN echo a \\', '  b', 'USER x')).instructions[1];
    assert.deepEqual([run.line, run.endLine], [2, 3]);
  },
});

killer('parser: a tab-indented <<- heredoc terminator is no longer recognised', {
  load: mut(PAR, "const l = m[1] ? lines[i].replace(/^\\t+/, '') : lines[i];", 'const l = lines[i];'),
  invariant: (p) => assert.equal(p.parseDockerfile('FROM a:1\nRUN <<-EOF\n\techo\n\tEOF\nUSER x\n').errors.length, 0),
});

killer('parser: a UTF-8 BOM is left in front of FROM', {
  load: mut(PAR, 'if (bom) text = text.slice(1);', 'if (bom) text = text;'),
  invariant: (p) => {
    const d = p.parseDockerfile('\ufeffFROM node:22\n');
    assert.deepEqual([d.bom, d.stages[0].line, d.stages[0].col], [true, 1, 0]);
  },
});

// ---------------------------------------------------------------- Pro features

const fr = (A, file, text) => ({ file, result: A.audit(text, { file }) });
const A = loadSource(AUD, (s) => s);

killer('health score: an error costs 5 instead of 15', {
  load: mut(PRO, 'error: 15', 'error: 5'),
  invariant: (p) => assert.equal(p.scoreFiles([fr(A, 'Dockerfile', D('FROM a:1', 'USER 0'))]).score, 83),
});

killer('health score: floor at zero removed', {
  load: mut(PRO, 'score = Math.max(0, score);', ''),
  invariant: (p) => assert.equal(p.scoreFiles([{ file: 'f', result: { counts: { error: 9, warning: 0, info: 0 }, findings: Array(9).fill({ severity: 'error' }) } }]).score, 0),
});

killer('escapeMd: angle brackets are no longer escaped', {
  load: mut(PRO, '/[\\\\`|<>[\\]()*_&!~]/g', '/[\\\\`|[\\]()*_&!~]/g'),
  invariant: (p) => assert.ok(!/(^|[^\\])</.test(p.escapeMd('<script>alert(1)</script>'))),
});

killer('CSV: invisible format characters are no longer treated as a formula prefix', {
  load: mut(PRO, '/^[\\p{Cc}\\p{Cf}\\p{Z}\\uFEFF]/u', '/^[\\p{Cc}\\p{Z}\\uFEFF]/u'),
  invariant: (p) => assert.equal(p.neutralizeFormula('\u200b=1+1'), "'\u200b=1+1"),
});

killer('CSV: a carriage return no longer forces quoting', {
  load: mut(PRO, '/[",\\r\\n]/.test(s)', '/[",\\n]/.test(s)'),
  invariant: (p) => assert.equal(p.csvCell('a\rb'), '"a\rb"'),
});

killer('SARIF: columns become 0-based', {
  load: mut(PRO, 'startColumn: f.col + 1', 'startColumn: f.col'),
  invariant: (p) => assert.ok(p.toSarif([fr(A, 'Dockerfile', D('FROM node'))]).runs[0].results.every((r) => r.locations[0].physicalLocation.region.startColumn >= 1)),
});

killer('bloat estimate: counts findings from non-shipped stages', {
  load: mut(PRO, 'if (!f.meta || f.meta.shipped === false) continue;', 'if (!f.meta) continue;'),
  invariant: (p) => assert.equal(p.estimateBloat([fr(A, 'Dockerfile', D('FROM a:1 AS b', 'RUN chmod -R 777 /x', 'FROM c:1', 'USER u'))]).mbPerImage, 0),
});

const fixInvariant = (p) => {
  const plan = p.planFixes(D('FROM ubuntu:22.04', 'RUN apt-get install -y curl'), { file: 'Dockerfile' });
  assert.equal(p.planFixes(plan.patchedText).patchedText, plan.patchedText);
  assert.ok(!A.audit(plan.patchedText).findings.some((f) => f.ruleId === 'DG-006'));
};
killer('planFixes: the apt cleanup suffix no longer satisfies DG-006', {
  load: mut(PRO, "const CLEANUP = ' && rm -rf /var/lib/apt/lists/*';", "const CLEANUP = ' && rm -rf /var/lib/apt/list';"),
  invariant: fixInvariant,
});

killer('planFixes: remote ADD is rewritten to COPY (fixable guard removed)', {
  load: mut(PRO, 'if (!f.fixable) skip(f, f.meta.remote', 'if (false) skip(f, f.meta.remote'),
  invariant: (p) => assert.ok(p.planFixes(D('FROM a:1', 'USER u', 'HEALTHCHECK NONE', 'ADD https://x.io/f /f', 'CMD ["x"]')).patchedText.includes('ADD https://x.io/f /f')),
});

killer('planFixes: USER is inserted after the wrong instruction', {
  load: mut(PRO, "['RUN', 'COPY', 'ADD', 'WORKDIR']", "['RUN']"),
  invariant: (p) => assert.equal(p.planFixes(D('FROM a:1', 'RUN x', 'COPY a /a', 'CMD ["x"]')).patchedText, D('FROM a:1', 'RUN x', 'COPY a /a', 'USER 10001:10001', 'CMD ["x"]')),
});

killer('planFixes: unified diff context drops from 3 lines to 0', {
  load: mut(PRO, 'const CTX = 3;', 'const CTX = 0;'),
  invariant: (p) => {
    const plan = p.planFixes(D('FROM a:1', 'ENV A=1', 'ENV B=2', 'ENV C=3', 'ADD a /a', 'ENV D=4', 'USER u', 'HEALTHCHECK NONE', 'CMD ["x"]'));
    assert.ok(plan.diff.includes('\n ENV B=2\n') && plan.diff.includes('\n ENV D=4\n'));
  },
});

// ---------------------------------------------------------------- license and extension

killer('license: a non-JSON 404 leaves the Pro cache usable', {
  load: licMut('if (json || code !== 422) this.clear();', 'if (json) this.clear();'),
  invariant: async (l) => {
    let phase = 'grant';
    const c = new l.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'm', nowFn: () => T0, post: async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: 404, json: null, rawBody: '<html>' }) });
    await c.validate(KEY);
    phase = 'deny';
    await c.validate(KEY);
    assert.equal(c.getCachedState(KEY).valid, false);
  },
});

killer('license: HTTP 429 stops falling back to the signed cache', {
  load: licMut('code >= 500 || code === 429', 'code >= 500 || code === 428'),
  invariant: async (l) => {
    let phase = 'grant';
    const c = new l.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'm', nowFn: () => T0, post: async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: 429, json: null, rawBody: '' }) });
    await c.validate(KEY);
    phase = 'busy';
    assert.equal((await c.validate(KEY)).status, 'offline_grace');
  },
});

killer('license: the 30-day grace check is dropped', {
  load: licMut('now > rec.graceUntil', 'false'),
  invariant: (l) => {
    const rec = { version: 1, keyHash: 'k', redactedKey: 'x', organizationId: ORG_ID, licenseId: null, status: 'granted', tier: 'pro', validatedAt: T0, graceUntil: T0 + 1000, expiresAt: null, machineFingerprint: 'm' };
    rec.hmac = l.signRecord(rec);
    const c = new l.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'm', nowFn: () => T0 + 5000, storage: { read: () => rec, write() {}, clear() {} } });
    assert.equal(c.getCachedState().valid, false);
  },
});

killer('extension: Pro commands run without a license (gate always passes)', {
  load: extMut('if (access.allowed) return true;', 'return true;'),
  invariant: async (mk) => {
    const dir = tmpDir('dg-gate-');
    const file = path.join(dir, 'Dockerfile');
    fs.writeFileSync(file, 'FROM node\n');
    const vs = createVsCode({ root: dir, files: [file] });
    mk(vs).activate(vs.context);
    assert.equal(await vs.commands.get('dockerguard.auditWorkspace')(), null);
  },
});

killer('extension: hover Markdown is built from unescaped finding text', {
  load: extMut('${pro.escapeMd(f.message)}', '${f.message}'),
  invariant: (mk) => {
    const doc = makeDoc('/r/Dockerfile', 'FROM evil<img>\n', 'file', 'dockerfile');
    const vs = createVsCode({ root: '/r', docs: [doc] });
    mk(vs).activate(vs.context);
    const md = vs.hoverProviders[0].provider.provideHover(doc, { line: 0 }).contents.value;
    assert.ok(!/(^|[^\\])</.test(md));
  },
});

killer('extension: documents from a non-file scheme are audited', {
  load: extMut("doc.uri.scheme === 'file' && ", ''),
  invariant: (mk) => {
    const doc = makeDoc('/r/Dockerfile', 'FROM node\n', 'git', 'dockerfile');
    const vs = createVsCode({ root: '/r', docs: [doc] });
    mk(vs).activate(vs.context);
    assert.equal(vs.diagStore.has('/r/Dockerfile'), false);
  },
});
