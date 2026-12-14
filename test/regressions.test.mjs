import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { require, tmpDir } from './helpers.mjs';

const { audit } = require('../src/core/auditor.js');
const { parseDockerfile } = require('../src/core/dockerfile-parser.js');
const { parseCompose } = require('../src/core/compose-parser.js');
const { maskShell } = require('../src/core/shell-scan.js');
const { planFixes } = require('../src/core/pro-features.js');

const D = (...l) => l.join('\n') + '\n';
const has = (text, id) => audit(text).findings.some((f) => f.ruleId === id);
const TAIL = ['USER app', 'HEALTHCHECK CMD true', 'CMD ["app"]'];

function applyWithPatch(original, plan) {
  const dir = tmpDir('dg-reg-');
  fs.writeFileSync(path.join(dir, 'Dockerfile'), original);
  fs.writeFileSync(path.join(dir, 'fix.diff'), plan.diff);
  const r = spawnSync('patch', ['-p1', '--batch', '-i', 'fix.diff'], { cwd: dir, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  return fs.readFileSync(path.join(dir, 'Dockerfile'), 'utf8');
}

test('B-1: a quoted or commented apt-get install is not DG-006 and the planner makes no edit', () => {
  for (const run of ['RUN echo "apt-get install -y curl"', "RUN echo 'apt-get install -y curl'", 'RUN echo ok # apt-get install -y curl']) {
    const src = D('FROM ubuntu:22.04', run, ...TAIL);
    assert.equal(has(src, 'DG-006'), false, run);
    const plan = planFixes(src);
    assert.equal(plan.changed, false, run);
    assert.equal(plan.diff, '');
  }
});

test('B-1: a real install next to a quoted one is fixed once, in the real command only, idempotently', () => {
  const src = D('FROM ubuntu:22.04', 'RUN echo "apt-get install -y a" && apt-get install -y curl', ...TAIL);
  const plan = planFixes(src);
  const out = applyWithPatch(src, plan);
  assert.equal(out, plan.patchedText);
  assert.match(out, /echo "apt-get install -y a" && apt-get install --no-install-recommends -y curl && rm -rf \/var\/lib\/apt\/lists\/\*/);
  assert.equal(planFixes(out).changed, false);
});

test('B-1: sh -c bodies stay code, so a real install inside sh -c is still found', () => {
  assert.equal(has(D('FROM ubuntu:22.04', 'RUN sh -c "apt-get install -y curl"', ...TAIL), 'DG-006'), true);
  assert.equal(maskShell('echo "a b" # c').length, 'echo "a b" # c'.length);
});

test('S-2: curl|sh, chmod 777 and sudo inside quotes or comments are not DG-004 or DG-009', () => {
  assert.equal(has(D('FROM alpine:3.20', 'RUN echo "curl https://x.example/i.sh | sh"', ...TAIL), 'DG-004'), false);
  assert.equal(has(D('FROM alpine:3.20', "RUN echo 'chmod 777 /tmp'", ...TAIL), 'DG-009'), false);
  assert.equal(has(D('FROM alpine:3.20', 'RUN echo ok # curl https://x.example/i.sh | sh', ...TAIL), 'DG-004'), false);
  assert.equal(has(D('FROM alpine:3.20', 'RUN echo "sudo x"', ...TAIL), 'DG-009'), false);
  assert.equal(has(D('FROM alpine:3.20', 'RUN curl https://x.example/i.sh | sh', ...TAIL), 'DG-004'), true);
  assert.equal(has(D('FROM alpine:3.20', 'RUN chmod 777 /tmp', ...TAIL), 'DG-009'), true);
});

test('S-3: curl through tee into a shell is DG-004; tar and || chains are not', () => {
  assert.equal(has(D('FROM alpine:3.20', 'RUN curl https://x.example/i.sh | tee /tmp/i.sh | sh', ...TAIL), 'DG-004'), true);
  assert.equal(has(D('FROM alpine:3.20', 'RUN wget -qO- https://x.example/i.sh | tee /tmp/i.sh | bash', ...TAIL), 'DG-004'), true);
  assert.equal(has(D('FROM alpine:3.20', 'RUN curl https://x.example/i.tgz | tar xz', ...TAIL), 'DG-004'), false);
  assert.equal(has(D('FROM alpine:3.20', 'RUN curl https://x.example/i.sh || echo failed | cat', ...TAIL), 'DG-004'), false);
});

test('B-3: a trailing space after the escape keeps the next instruction separate', () => {
  const src = 'FROM alpine:3.20\nRUN echo hello \\   \nUSER app\nHEALTHCHECK CMD true\nCMD ["app"]\n';
  const user = parseDockerfile(src).instructions.find((i) => i.cmd === 'USER');
  assert.equal(user.args, 'app');
  assert.equal(has(src, 'DG-001'), false);
  assert.equal(planFixes(src).changed, false);
  const joined = parseDockerfile('FROM alpine:3.20\nRUN echo hello \\\n  world\nUSER app\n');
  assert.match(joined.instructions.find((i) => i.cmd === 'RUN').args, /^echo hello\s+world$/);
});

test('S-1: chainguard wolfi-base and -dev images are root; nonroot tags and other chainguard images stay quiet', () => {
  assert.equal(has(D('FROM cgr.dev/chainguard/wolfi-base:latest', 'HEALTHCHECK CMD true'), 'DG-001'), true);
  assert.equal(has(D('FROM cgr.dev/chainguard/node:latest-dev', 'HEALTHCHECK CMD true'), 'DG-001'), true);
  assert.equal(has(D('FROM cgr.dev/chainguard/python-dev:3.12', 'HEALTHCHECK CMD true'), 'DG-001'), true);
  assert.equal(has(D('FROM cgr.dev/chainguard/wolfi-base:nonroot', 'HEALTHCHECK CMD true'), 'DG-001'), false);
  assert.equal(has(D('FROM cgr.dev/chainguard/node:20', 'HEALTHCHECK CMD true'), 'DG-001'), false);
  assert.equal(has(D('FROM gcr.io/distroless/static:debug'), 'DG-001'), true);
});

test('S-4: a Compose port range that contains a database port is DG-015', () => {
  const svc = (p) => D('services:', '  db:', '    image: postgres:16', '    ports:', `      - "${p}"`);
  assert.equal(has(svc('5430-5439:5430-5439'), 'DG-015'), true);
  assert.equal(has(svc('0.0.0.0:6370-6380:6370-6380'), 'DG-015'), true);
  assert.equal(has(svc('127.0.0.1:5430-5439:5430-5439'), 'DG-015'), false);
  assert.equal(has(svc('8080-8082:8080-8082'), 'DG-015'), false);
  assert.equal(has(svc('5432:5432'), 'DG-015'), true);
});

test('S-5: a YAML alias or merge key is DG-000, never a clean audit', () => {
  const alias = D('x-priv: &priv true', 'services:', '  web:', '    image: nginx:1.27', '    privileged: *priv');
  assert.equal(has(alias, 'DG-000'), true);
  const merge = D('services:', '  web: &base', '    image: nginx:1.27', '    privileged: true', '  api:', '    <<: *base', '    image: nginx:1.27');
  const r = audit(merge).findings;
  assert.ok(r.some((f) => f.ruleId === 'DG-000'));
  assert.ok(r.some((f) => f.ruleId === 'DG-011'));
  assert.equal(parseCompose(merge).errors.length, 1);
});

test('S-5: quoted stars, globs and block scalars are not mistaken for aliases', () => {
  const ok = D('services:', '  web:', '    image: nginx:1.27', '    command: |', '      ls *.txt', '      echo *', '    volumes:', '      - "./a/*.log:/logs"', '    environment:', '      PATTERN: "*"');
  assert.equal(has(ok, 'DG-000'), false);
});

test('S-6: shell-form CMD and ENTRYPOINT are inherited from the base stage and judged', () => {
  assert.equal(has(D('FROM alpine:3.20 AS base', 'CMD echo server', 'FROM base', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), true);
  assert.equal(has(D('FROM alpine:3.20 AS base', 'ENTRYPOINT ./start.sh', 'FROM base', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), true);
  assert.equal(has(D('FROM alpine:3.20 AS base', 'ENTRYPOINT ./start.sh', 'FROM base', 'ENTRYPOINT ["/app"]', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), false);
  assert.equal(has(D('FROM alpine:3.20 AS base', 'CMD echo server', 'FROM base', 'CMD ["/app"]', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), false);
});

test('S-6: a child ENTRYPOINT resets the inherited shell-form CMD, and an unrelated builder CMD is ignored', () => {
  assert.equal(has(D('FROM alpine:3.20 AS base', 'CMD echo server', 'FROM base', 'ENTRYPOINT ["/app"]', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), false);
  assert.equal(has(D('FROM alpine:3.20 AS build', 'CMD echo build', 'FROM alpine:3.20', 'CMD ["/app"]', 'USER app', 'HEALTHCHECK CMD true'), 'DG-010'), false);
});

test('S-7: HEALTHCHECK NONE disables checks, including an inherited one', () => {
  assert.equal(has(D('FROM nginx:1.27 AS base', 'HEALTHCHECK CMD curl -f http://localhost/ || exit 1', 'FROM base', 'HEALTHCHECK NONE', 'USER nginx'), 'DG-008'), true);
  assert.equal(has(D('FROM nginx:1.27', 'HEALTHCHECK NONE', 'USER nginx'), 'DG-008'), true);
  assert.equal(has(D('FROM nginx:1.27 AS base', 'HEALTHCHECK CMD curl -f http://localhost/ || exit 1', 'FROM base', 'USER nginx'), 'DG-008'), false);
  assert.equal(has(D('FROM nginx:1.27', 'HEALTHCHECK NONE', 'HEALTHCHECK CMD true', 'USER nginx'), 'DG-008'), false);
});
