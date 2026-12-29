import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { ROOT, read, require, tmpDir, ORG_ID, KEY, loadLicense, startPolar, GRANTED, createVsCode, makeDoc, loadExtension, countNetworkCalls } from './helpers.mjs';

const real = require('../src/core/license.js');
const lic = loadLicense();
const pkg = JSON.parse(read('package.json'));
const { RULES } = require('../src/core/auditor.js');
const DAY = 86400000;
const T0 = Date.UTC(2026, 11, 14, 12);
const GRANT = { id: 'lic_1', organization_id: ORG_ID, status: 'granted', expires_at: null };

function clientWith(post, extra = {}) {
  const calls = [];
  const clock = { now: T0 };
  const client = new lic.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'machine-A', nowFn: () => clock.now, post: async (u, b) => (calls.push({ u, b }), post(u, b)), ...extra });
  return { client, calls, clock };
}
const reply = (code, body, raw) => async () => ({ statusCode: code, json: body === undefined ? null : body, rawBody: raw !== undefined ? raw : body === undefined ? '' : JSON.stringify(body) });

// ---------------------------------------------------------------- license

test('license: the shipped build has placeholders and fails closed with zero network calls', async () => {
  const calls = [];
  const c = new real.PolarLicenseClient({ post: async () => (calls.push(1), { statusCode: 200, json: GRANT }) });
  assert.equal(real.DEFAULT_ORGANIZATION_ID, 'POLAR_ORG_ID_PLACEHOLDER');
  assert.match(real.DEFAULT_CHECKOUT_URL, /POLAR_CHECKOUT_PLACEHOLDER/);
  const r = await c.validate(KEY);
  assert.deepEqual([r.valid, r.status, calls.length], [false, 'misconfigured', 0]);
  assert.equal(real.checkFeatureAccess('exportReport', r).allowed, false);
});

test('license: a grant sends exactly { key, organization_id } to the validate endpoint and caches a signed record without the key', async () => {
  const { client, calls } = clientWith(reply(200, GRANT));
  const r = await client.validate(`  ${KEY}  `);
  assert.deepEqual([r.valid, r.tier, r.status], [true, 'pro', 'granted']);
  assert.deepEqual(calls[0].b, { key: KEY, organization_id: ORG_ID });
  assert.match(calls[0].u, /\/v1\/customer-portal\/license-keys\/validate$/);
  const rec = client.storage.read();
  assert.ok(rec.hmac && !JSON.stringify(rec).includes(KEY));
  assert.equal(rec.graceUntil - rec.validatedAt, 30 * DAY);
});

test('license: ensureFresh uses the cache for 24h, then revalidates; an unreachable server falls back to the 30-day signed cache', async () => {
  let mode = 'ok';
  const { client, calls, clock } = clientWith(async () => {
    if (mode === 'down') throw new Error('ECONNREFUSED');
    return { statusCode: 200, json: GRANT, rawBody: '{}' };
  });
  await client.validate(KEY);
  clock.now = T0 + DAY / 2;
  assert.equal((await client.ensureFresh(KEY)).status, 'offline_grace');
  assert.equal(calls.length, 1);
  clock.now = T0 + 2 * DAY;
  mode = 'down';
  const off = await client.ensureFresh(KEY);
  assert.deepEqual([off.valid, off.status, off.offline], [true, 'offline_grace', true]);
  clock.now = T0 + 31 * DAY;
  assert.equal((await client.ensureFresh(KEY)).valid, false);
  assert.equal(client.getCachedState(KEY).status, 'grace_expired');
});

test('license: a tampered cache, another machine, a wrong key and a clock set far back are all rejected', async () => {
  const { client, clock } = clientWith(reply(200, GRANT));
  await client.validate(KEY);
  const rec = client.storage.read();
  client.storage.write({ ...rec, tier: 'enterprise' });
  assert.equal(client.getCachedState().valid, false);
  client.storage.write({ ...rec, graceUntil: rec.graceUntil + 99 * DAY });
  assert.equal(client.getCachedState().valid, false);
  client.storage.write(rec);
  assert.equal(client.getCachedState(KEY).valid, true);
  assert.equal(client.getCachedState('other-key-123').status, 'key_mismatch');
  clock.now = T0 - 3 * DAY;
  assert.equal(client.getCachedState(KEY).status, 'clock_skew');
  const other = new lic.PolarLicenseClient({ organizationId: ORG_ID, machineFingerprint: 'machine-B', storage: { read: () => rec, write() {}, clear() {} }, nowFn: () => T0 });
  assert.equal(other.getCachedState().valid, false);
});

test('license: a 404/403/401/400 with an HTML (non-JSON) body clears the Pro cache; JSON 404 too', async () => {
  for (const code of [404, 403, 401, 400]) {
    let phase = 'grant';
    const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: code, json: null, rawBody: '<html>nope</html>' }));
    await client.validate(KEY);
    assert.equal(client.getCachedState(KEY).valid, true);
    phase = 'deny';
    const r = await client.validate(KEY);
    assert.equal(r.valid, false, String(code));
    assert.equal(client.getCachedState(KEY).valid, false, `cache survived a non-JSON ${code}`);
    assert.equal(client.storage.read(), null);
  }
  let phase = 'grant';
  const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: 404, json: { detail: 'gone' }, rawBody: '{"detail":"gone"}' }));
  await client.validate(KEY);
  phase = 'deny';
  assert.equal((await client.validate(KEY)).message, 'gone');
  assert.equal(client.storage.read(), null);
});

test('license: a non-JSON 200 (captive portal) never grants; 5xx and 429 keep the existing cache and never grant alone', async () => {
  const none = clientWith(reply(200, undefined, '<html>login</html>'));
  assert.equal((await none.client.validate(KEY)).valid, false);
  assert.equal(none.client.storage.read(), null);
  for (const code of [500, 503, 429]) {
    let phase = 'grant';
    const { client } = clientWith(async () => (phase === 'grant' ? { statusCode: 200, json: GRANT, rawBody: '{}' } : { statusCode: code, json: null, rawBody: '' }));
    await client.validate(KEY);
    phase = 'err';
    const r = await client.validate(KEY);
    assert.deepEqual([r.valid, r.status], [true, 'offline_grace']);
    assert.ok(client.storage.read());
    assert.equal((await clientWith(reply(code)).client.validate(KEY)).valid, false);
  }
});

test('license: revoked, disabled, wrong-org, expired and unparseable-expiry answers are not granted and clear the cache', async () => {
  for (const body of [{ ...GRANT, status: 'revoked' }, { ...GRANT, disabled: true }, { ...GRANT, organization_id: 'someone-else' }, { ...GRANT, expires_at: '2020-01-01T00:00:00Z' }, { ...GRANT, expires_at: 'not a date' }]) {
    const { client } = clientWith(reply(200, body));
    client.storage.write({ stale: true });
    assert.equal((await client.validate(KEY)).valid, false, JSON.stringify(body));
    assert.equal(client.storage.read(), null);
  }
  assert.equal((await clientWith(reply(200, GRANT)).client.validate('abc')).status, 'invalid');
});

test('license: feature gate separates free and Pro features, rechecking expiry, skew and grace on every call', () => {
  const st = { valid: true, tier: 'pro', status: 'granted', validatedAt: T0, graceUntil: T0 + 30 * DAY, expiresAt: T0 + 5 * DAY };
  for (const f of real.FREE_FEATURES) assert.equal(real.checkFeatureAccess(f, null).allowed, true, f);
  for (const f of real.PRO_FEATURES) {
    assert.equal(real.checkFeatureAccess(f, null).allowed, false, f);
    assert.equal(real.checkFeatureAccess(f, st, T0 + DAY).allowed, true, f);
    assert.equal(real.checkFeatureAccess(f, st, T0 + 6 * DAY).allowed, false, `${f} expired`);
    assert.equal(real.checkFeatureAccess(f, { ...st, expiresAt: null }, T0 + 31 * DAY).allowed, false, `${f} grace`);
    assert.equal(real.checkFeatureAccess(f, st, T0 - 3 * DAY).allowed, false, `${f} skew`);
  }
  assert.deepEqual([...real.PRO_FEATURES].sort(), ['auditWorkspace', 'exportReport', 'healthScore', 'previewFixDiff']);
  assert.equal(real.checkFeatureAccess('mystery', st, T0).allowed, false);
});

test('license: the real HTTP client talks to a local server, refuses plain http to a non-loopback host, and reports timeouts as errors', async () => {
  const polar = await startPolar(() => GRANTED());
  try {
    const l = loadLicense(polar.base);
    const c = new l.PolarLicenseClient({});
    assert.equal((await c.validate(KEY)).valid, true);
    assert.deepEqual(polar.calls[0].body, { key: KEY, organization_id: ORG_ID });
    await assert.rejects(() => real.postJson('http://example.com/x', {}), /must use https/);
  } finally {
    await polar.close();
  }
  const html = await startPolar(() => ({ status: 404, body: '<html>404</html>', headers: { 'content-type': 'text/html' } }));
  try {
    const c = new (loadLicense(html.base).PolarLicenseClient)({});
    assert.equal((await c.validate(KEY)).valid, false);
    assert.equal(c.storage.read(), null);
  } finally {
    await html.close();
  }
});

// ---------------------------------------------------------------- extension

const DF = '/repo/Dockerfile';
const BAD = 'FROM node\nRUN sudo ls\nCMD node x.js\n';
const setup = (o = {}) => {
  const vs = createVsCode({ root: '/repo', ...o });
  return { vs, ext: loadExtension(vs) };
};
const dockerDoc = (p = DF, text = BAD) => makeDoc(p, text, 'file', 'dockerfile');

test('extension: activation registers exactly the declared commands, a hover provider and the status bar; docs list every command', () => {
  const { vs, ext } = setup();
  ext.activate(vs.context);
  assert.deepEqual([...vs.commands.keys()].sort(), pkg.contributes.commands.map((c) => c.command).sort());
  assert.equal(vs.hoverProviders.length, 1);
  assert.equal(vs.status.text, '$(shield) LayerLantern');
  for (const c of pkg.contributes.commands) assert.ok(read('docs/EARLIER-README.md').includes(c.title), c.title);
});

test('extension: Dockerfiles and compose files get diagnostics with codes, source and ranges; other files and non-file schemes are ignored', () => {
  const compose = makeDoc('/repo/docker-compose.yml', 'services:\n  a:\n    image: nginx\n    privileged: true\n', 'file', 'yaml');
  const other = makeDoc('/repo/notes.txt', BAD);
  const remote = makeDoc(DF, BAD, 'git', 'dockerfile');
  const { vs, ext } = setup({ docs: [dockerDoc(), compose, other, remote] });
  ext.activate(vs.context);
  const d = vs.diagStore.get(DF);
  for (const c of ['DG-001', 'DG-002', 'DG-009', 'DG-010']) assert.ok(d.some((x) => x.code === c), c);
  assert.ok(d.every((x) => x.source === 'LayerLantern'));
  assert.equal(d.find((x) => x.code === 'DG-001').severity, 0);
  assert.equal(d.find((x) => x.code === 'DG-009').range.start.line, 1);
  assert.deepEqual(vs.diagStore.get('/repo/docker-compose.yml').map((x) => x.code).sort(), ['DG-011', 'DG-014']);
  assert.equal(vs.diagStore.has('/repo/notes.txt'), false);
  vs.listeners.change.forEach((cb) => cb({ document: dockerDoc(DF, 'FROM node:22\nUSER u\nHEALTHCHECK CMD true\nCMD ["x"]\n') }));
  assert.deepEqual(vs.diagStore.get(DF), []);
  vs.listeners.close.forEach((cb) => cb(dockerDoc()));
  assert.equal(vs.diagStore.has(DF), false);
});

test('extension: dockerguard.enable=false and ignoreRules settings are honored', () => {
  const off = setup({ docs: [dockerDoc()], config: { enable: false } });
  off.ext.activate(off.vs.context);
  assert.equal(off.vs.diagStore.size, 0);
  const ign = setup({ docs: [dockerDoc()], config: { ignoreRules: ['DG-002', 'DG-010'] } });
  ign.ext.activate(ign.vs.context);
  assert.ok(!ign.vs.diagStore.get(DF).some((x) => x.code === 'DG-002' || x.code === 'DG-010'));
});

test('extension: hover text is escaped, so hostile image names, keys and service names cannot inject Markdown or HTML', () => {
  const evil = 'FROM evil[click](https://evil.example)<img src=x onerror=alert(1)>\nENV A_TOKEN="<script>alert(1)</script>"\n';
  const doc = dockerDoc(DF, evil);
  const { vs, ext } = setup({ docs: [doc] });
  ext.activate(vs.context);
  const hover = vs.hoverProviders[0].provider.provideHover(doc, { line: 0 });
  const md = hover.contents.value;
  assert.ok(md.includes('DG-002'));
  assert.ok(md.includes('evil\\[click\\]\\(https') && !/(^|[^\\])</.test(md) && !/(^|[^\\])\[/.test(md) && !/(^|[^\\])\]\(/.test(md));
  assert.equal(hover.contents.isTrusted, undefined);
  const h2 = vs.hoverProviders[0].provider.provideHover(doc, { line: 1 }).contents.value;
  assert.ok(!/(^|[^\\])</.test(h2));
  assert.equal(vs.hoverProviders[0].provider.provideHover(dockerDoc(DF, 'FROM a:1\nUSER u\n'), { line: 0 }) === null, false);
  assert.equal(vs.hoverProviders[0].provider.provideHover(makeDoc('/repo/x.txt', evil), { line: 0 }), null);
  const compose = makeDoc('/repo/compose.yaml', 'services:\n  "x[a](https://e.example)":\n    image: nginx\n', 'file', 'yaml');
  const c = vs.hoverProviders[0].provider.provideHover(compose, { line: 2 }).contents.value;
  assert.ok(!/(^|[^\\])\]\(/.test(c) && c.includes('DG-014'));
  assert.ok(ext._internals.hoverMarkdown([{ ruleId: 'DG-001', severity: 'error', message: '<b>x</b>', help: '[a](b)' }]).includes('\\<b\\>'));
});

test('extension: every Pro command is gated before it does anything, writes nothing and offers to buy or enter a key', async () => {
  const dir = tmpDir('dg-ws-');
  const file = path.join(dir, 'Dockerfile');
  fs.writeFileSync(file, BAD);
  const { vs, ext } = setup({ root: dir, files: [file], docs: [dockerDoc(file)] });
  ext.activate(vs.context);
  vs.vscode.window.activeTextEditor = { document: dockerDoc(file) };
  for (const id of ['dockerguard.auditWorkspace', 'dockerguard.exportReport', 'dockerguard.previewFixDiff']) {
    const before = vs.log.info.length;
    assert.equal(await vs.commands.get(id)(), null, id);
    assert.match(vs.log.info.at(-1), /requires a LayerLantern Pro license key/);
    assert.equal(vs.log.info.length, before + 1);
  }
  assert.equal(vs.log.opened.length, 0);
  assert.deepEqual(fs.readdirSync(dir), ['Dockerfile']);
  vs.q.info.push('Get Pro ($19)');
  await vs.commands.get('dockerguard.auditWorkspace')();
  assert.equal(vs.log.external.length, 0, 'placeholder checkout URL is never opened');
  assert.match(vs.log.warn.at(-1), /checkout link is not configured/);
});

test('extension: Pro flow against a local license server (activate, workspace audit, 3 export formats, diff preview, no files edited)', async () => {
  const polar = await startPolar(() => GRANTED());
  try {
    const dir = tmpDir('dg-ws-');
    const file = path.join(dir, 'Dockerfile');
    fs.writeFileSync(file, 'FROM ubuntu:22.04\nRUN apt-get install -y curl\nADD a.txt /a\nCMD node x.js\n');
    const compose = path.join(dir, 'docker-compose.yml');
    fs.writeFileSync(compose, 'services:\n  db:\n    image: postgres:16\n    ports:\n      - "5432:5432"\n');
    const vs = createVsCode({ root: dir, files: [file, compose], docs: [dockerDoc(file, fs.readFileSync(file, 'utf8'))] });
    const ext = loadExtension(vs, { licenseSource: loadLicense(polar.base) });
    ext.activate(vs.context);
    vs.q.pick.push('Enter license key');
    vs.q.input.push(`  ${KEY} `);
    const st = await vs.commands.get('dockerguard.activateLicense')();
    assert.equal(st.valid, true);
    assert.equal(vs.status.text, '$(shield) LayerLantern Pro');
    assert.equal(vs.secretStore.get('dockerguard.licenseKey'), KEY);
    assert.ok(!JSON.stringify([...vs.stateStore.values()]).includes(KEY));
    const ws = await vs.commands.get('dockerguard.auditWorkspace')();
    assert.equal(ws.health.files.length, 2);
    assert.ok(ws.bloat.mbPerImage >= 70);
    assert.match(vs.log.info.at(-1), /health \d+\/100 \(\w\) across 2 file\(s\).*Modeled image bloat ~\d+ MB \(estimate, not measured\)/);
    for (const [label, ext2, check] of [['SARIF 2.1.0 (.sarif)', 'sarif', (t) => assert.equal(JSON.parse(t).version, '2.1.0')], ['CSV (.csv)', 'csv', (t) => assert.ok(t.startsWith('file,line,column'))], ['Markdown (.md)', 'md', (t) => assert.match(t, /^# LayerLantern report/)]]) {
      const out = path.join(dir, `r.${ext2}`);
      vs.q.pick.push(label);
      vs.q.save.push({ scheme: 'file', fsPath: out });
      assert.equal(await vs.commands.get('dockerguard.exportReport')(), out);
      check(fs.readFileSync(out, 'utf8'));
    }
    const before = fs.readFileSync(file, 'utf8');
    vs.vscode.window.activeTextEditor = { document: dockerDoc(file, before) };
    const plan = await vs.commands.get('dockerguard.previewFixDiff')();
    assert.equal(plan.changed, true);
    assert.equal(vs.log.opened[0].languageId, 'diff');
    assert.equal(fs.readFileSync(file, 'utf8'), before, 'dry run only');
    vs.vscode.window.activeTextEditor = { document: makeDoc(compose, 'services: {}', 'file', 'yaml') };
    assert.equal(await vs.commands.get('dockerguard.previewFixDiff')(), null);
    assert.match(vs.log.warn.at(-1), /Dockerfiles only/);
    vs.q.pick.push('Remove license from this machine');
    await vs.commands.get('dockerguard.activateLicense')();
    assert.equal(vs.secretStore.has('dockerguard.licenseKey'), false);
    assert.equal(vs.status.text, '$(shield) LayerLantern');
  } finally {
    await polar.close();
  }
});

test('extension: Free mode (activation, diagnostics, hover, audit command) makes zero network calls', async () => {
  const doc = dockerDoc();
  const { vs, ext } = setup({ docs: [doc] });
  const counts = await countNetworkCalls(async () => {
    ext.activate(vs.context);
    vs.hoverProviders[0].provider.provideHover(doc, { line: 0 });
    vs.vscode.window.activeTextEditor = { document: doc };
    await vs.commands.get('dockerguard.auditActive')();
    await new Promise((r) => setImmediate(r));
  });
  assert.deepEqual(counts, { https: 0, http: 0, net: 0, fetch: 0 });
  assert.match(vs.log.info.at(-1), /LayerLantern: \d+ errors?, \d+ warnings?, \d+ info/);
});

// ---------------------------------------------------------------- packaging, docs and hygiene

const VSIX = path.join(ROOT, 'dist', `${pkg.name}-${pkg.version}.vsix`);
const pack = () => {
  const r = spawnSync(process.execPath, ['scripts/pack-vsix.mjs'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
};
const unzipP = (name) => spawnSync('unzip', ['-p', VSIX, name], { encoding: 'buffer', maxBuffer: 8 << 20 }).stdout;

test('package: pack-vsix writes dockerguard-audit-1.0.0.vsix, unzip -t reports no errors, and the archive is small', () => {
  assert.equal(path.basename(VSIX), 'dockerguard-audit-1.0.0.vsix');
  assert.match(pack(), /Built VSIX: .*dockerguard-audit-1\.0\.0\.vsix/);
  const t = spawnSync('unzip', ['-t', VSIX], { encoding: 'utf8' });
  assert.equal(t.status, 0, t.stdout);
  assert.match(t.stdout, /No errors detected/);
  assert.ok(fs.statSync(VSIX).size < 120 * 1024);
});

test('package: the vsix has valid OPC parts, every source byte-for-byte, no tests or scripts, and a correct manifest', () => {
  pack();
  const list = spawnSync('unzip', ['-Z1', VSIX], { encoding: 'utf8' }).stdout.split('\n').filter(Boolean);
  for (const r of ['[Content_Types].xml', 'extension.vsixmanifest', 'extension/package.json', 'extension/src/extension.js', 'extension/icon.png', 'extension/README.md', 'extension/LICENSE.txt']) assert.ok(list.includes(r), r);
  const core = fs.readdirSync(path.join(ROOT, 'src/core')).filter((f) => f.endsWith('.js'));
  assert.deepEqual(core.sort(), ['auditor.js', 'compose-parser.js', 'dockerfile-parser.js', 'license.js', 'pro-features.js', 'shell-scan.js']);
  for (const f of core) assert.ok(unzipP(`extension/src/core/${f}`).equals(fs.readFileSync(path.join(ROOT, 'src/core', f))), f);
  assert.ok(unzipP('extension/LICENSE.txt').equals(fs.readFileSync(path.join(ROOT, 'LICENSE'))));
  assert.ok(!list.some((e) => /node_modules|test\/|scripts\/|dist\//.test(e)));
  const manifest = unzipP('extension.vsixmanifest').toString();
  assert.match(manifest, /<Identity Language="en-US" Id="dockerguard-audit" Version="1\.0\.0" Publisher="your-publisher-id"/);
  assert.match(manifest, /Microsoft\.VisualStudio\.Code\.Engine" Value="\^1\.85\.0"/);
  const ct = unzipP('\\[Content_Types\\].xml').toString();
  for (const ext of ['.vsixmanifest', '.json', '.js', '.md', '.png', '.txt']) assert.ok(ct.includes(`Extension="${ext}"`), ext);
  assert.ok(unzipP('extension/package.json').equals(fs.readFileSync(path.join(ROOT, 'package.json'))));
});

test('package: icon.png is a valid 128x128 PNG that equals the deterministic generator output', () => {
  const png = fs.readFileSync(path.join(ROOT, 'icon.png'));
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [128, 128]);
  assert.ok(png.length < 20 * 1024);
  const idat = png.subarray(png.indexOf('IDAT') + 4, png.indexOf('IEND') - 4);
  assert.equal(zlib.inflateSync(idat).length, 128 * (128 * 4 + 1));
  const tmp = path.join(tmpDir('dg-icon-'), 'icon.png');
  assert.equal(spawnSync(process.execPath, ['scripts/make-icon.mjs', tmp], { cwd: ROOT }).status, 0);
  assert.ok(fs.readFileSync(tmp).equals(png), 'generator output is byte-identical');
});

test('package: zero npm dependencies, no node_modules, publisher and Polar ids are still placeholders (fail-closed until publish)', () => {
  assert.deepEqual([pkg.dependencies, pkg.devDependencies], [{}, {}]);
  assert.equal(fs.existsSync(path.join(ROOT, 'node_modules')), false);
  assert.equal(pkg.publisher, 'your-publisher-id');
  const src = read('src/core/license.js');
  const org = /DEFAULT_ORGANIZATION_ID = '([^']+)'/.exec(src)[1];
  const url = /DEFAULT_CHECKOUT_URL = '([^']+)'/.exec(src)[1];
  assert.ok(org === 'POLAR_ORG_ID_PLACEHOLDER' || real.isValidUuid(org), org);
  assert.ok(/PLACEHOLDER/.test(url) || /^https:\/\/\S+$/.test(url), url);
  const setup = read('POLAR-SETUP.md');
  for (const needle of ['DEFAULT_ORGANIZATION_ID', 'DEFAULT_CHECKOUT_URL', 'POLAR_ORG_ID_PLACEHOLDER', 'POLAR_CHECKOUT_PLACEHOLDER', 'your-publisher-id', 'dockerguard-audit-1.0.0.vsix', '$19']) assert.ok(setup.includes(needle), needle);
});

test('package: hygiene gate prints HYGIENE_CLEAN; only license.js imports http/https in src; shipped code never spawns processes', () => {
  const r = spawnSync(process.execPath, ['scripts/hygiene.mjs'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, /^HYGIENE_CLEAN/);
  const spawnWord = ['child', 'process'].join('_');
  for (const f of ['src/extension.js', ...fs.readdirSync(path.join(ROOT, 'src/core')).map((x) => `src/core/${x}`), 'scripts/pack-vsix.mjs', 'scripts/make-icon.mjs']) {
    const text = read(f);
    assert.equal(text.includes(spawnWord), false, f);
    assert.equal(/require\(\s*['"](?:node:)?https?['"]/.test(text), f === 'src/core/license.js', f);
  }
});

test.skip('at rest since December 29, 2026, no longer sold: docs: README documents every rule id, the ignore syntax and the Pro and Free split; every rule has help text', () => {
  const readme = read('docs/EARLIER-README.md');
  for (const r of RULES) {
    assert.ok(readme.includes(`| ${r.id} |`), r.id);
    assert.ok(r.help.length > 20 && r.title.length > 5);
  }
  for (const s of ['# dockerguard-ignore DG-008', '# dockerguard-ignore-file DG-002', 'SARIF 2.1.0', 'formula-safe', 'modeled', '$19']) assert.ok(readme.includes(s), s);
});
