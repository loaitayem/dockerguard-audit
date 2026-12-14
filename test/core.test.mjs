import test from 'node:test';
import assert from 'node:assert/strict';
import { require, ids } from './helpers.mjs';

const { parseDockerfile, parseKeyValues, parseImageRef, shellSplit } = require('../src/core/dockerfile-parser.js');
const { parseCompose } = require('../src/core/compose-parser.js');
const A = require('../src/core/auditor.js');

const D = (...l) => l.join('\n') + '\n';
const has = (text, id, opts) => ids(A.audit(text, opts)).includes(id);
const count = (text, id, opts) => ids(A.audit(text, opts)).filter((x) => x === id).length;
const SAFE_TAIL = ['USER 10001', 'HEALTHCHECK CMD true', 'CMD ["app"]'];

// ---------------------------------------------------------------- Dockerfile parser

test('parser: continuation keeps physical start and end lines and skips comments inside', () => {
  const p = parseDockerfile(D('FROM alpine:3.20', 'RUN apt-get update && \\', '  # note', '  apt-get install -y curl', 'USER app'));
  const run = p.instructions.find((i) => i.cmd === 'RUN');
  assert.deepEqual([run.line, run.endLine], [2, 4]);
  assert.match(run.args, /apt-get update &&\s+apt-get install -y curl/);
  assert.equal(p.instructions.find((i) => i.cmd === 'USER').line, 5);
});

test('parser: CRLF and a UTF-8 BOM give the same instructions and line numbers as LF', () => {
  const lf = D('FROM alpine:3.20', 'RUN echo a \\', '  b', 'CMD ["x"]');
  const crlf = '\ufeff' + lf.replace(/\n/g, '\r\n');
  const a = parseDockerfile(lf);
  const b = parseDockerfile(crlf);
  assert.equal(b.bom, true);
  assert.equal(b.eol, 'crlf');
  assert.deepEqual(b.instructions.map((i) => [i.cmd, i.args, i.line, i.endLine]), a.instructions.map((i) => [i.cmd, i.args, i.line, i.endLine]));
});

test('parser: heredoc bodies belong to their RUN, extend endLine and join the script', () => {
  const p = parseDockerfile(D('FROM alpine:3.20', 'RUN <<EOF', 'apt-get install -y curl', 'EOF', 'USER app'));
  const run = p.instructions[1];
  assert.equal(run.heredocs[0].word, 'EOF');
  assert.deepEqual([run.line, run.endLine], [2, 4]);
  assert.match(run.script, /apt-get install -y curl/);
  assert.equal(p.instructions[2].line, 5);
  assert.equal(p.errors.length, 0);
});

test('parser: multi-stage stages record names, images and their own instructions', () => {
  const p = parseDockerfile(D('FROM node:22 AS builder', 'RUN npm ci', 'FROM --platform=linux/amd64 nginx:1.27', 'COPY --from=builder /a /b'));
  assert.deepEqual(p.stages.map((s) => [s.name, s.image, s.instrs.length]), [['builder', 'node:22', 1], [null, 'nginx:1.27', 1]]);
  assert.deepEqual(p.stages[1].flags, ['--platform=linux/amd64']);
});

test('parser: syntax errors are reported (unknown instruction, bad FROM, instruction before FROM)', () => {
  const m = (t) => parseDockerfile(t).errors.map((e) => e.message).join(' | ');
  assert.match(m(D('FROM alpine:3', 'BOGUS x')), /Unknown instruction "BOGUS"/);
  assert.match(m(D('FROM')), /FROM requires/);
  assert.match(m(D('FROM a b c')), /FROM requires one image/);
  assert.match(m(D('RUN echo hi')), /RUN before the first FROM/);
  assert.match(m(D('FROM a AS x', 'FROM b AS X')), /Duplicate stage name/);
  assert.match(m('FROM alpine:3\nRUN echo \\\n'), /continuation reaches end of file/);
  assert.match(m(D('FROM alpine:3', 'RUN <<EOF', 'echo')), /never terminated/);
  assert.equal(m(D('ARG V=1', 'FROM alpine:3')), '');
});

test('parser: # escape=` directive switches the continuation character', () => {
  const p = parseDockerfile(D('# escape=`', 'FROM mcr.microsoft.com/windows:ltsc2022', 'RUN echo a `', '  b', 'USER x'));
  assert.deepEqual([p.instructions[1].line, p.instructions[1].endLine], [3, 4]);
  assert.equal(p.instructions[2].cmd, 'USER');
});

test('parser: parseKeyValues handles KEY=v, quotes, multiple pairs, legacy form and bare ARG', () => {
  assert.deepEqual(parseKeyValues('A=1 B="x y" C=\'z\' D=', false), [{ key: 'A', value: '1' }, { key: 'B', value: 'x y' }, { key: 'C', value: 'z' }, { key: 'D', value: '' }]);
  assert.deepEqual(parseKeyValues('KEY some value here', false), [{ key: 'KEY', value: 'some value here' }]);
  assert.deepEqual(parseKeyValues('TOKEN B=2', true), [{ key: 'TOKEN', value: null }, { key: 'B', value: '2' }]);
  assert.deepEqual(shellSplit('a "b c" \'d\' e\\ f'), ['a', 'b c', 'd', 'e\\', 'f']);
});

test('parser: parseImageRef separates registry port, tag and digest', () => {
  assert.equal(parseImageRef('localhost:5000/app').tag, null);
  assert.equal(parseImageRef('localhost:5000/app:1.2').tag, '1.2');
  const d = parseImageRef('node:22@sha256:abc');
  assert.deepEqual([d.name, d.tag, d.digest], ['node', '22', 'sha256:abc']);
  assert.equal(parseImageRef('${BASE}').hasVar, true);
});

// ---------------------------------------------------------------- compose parser

const COMPOSE = D('# top', 'services:', '  db:', '    image: "postgres:16" # pg', '    privileged: true', '    user: "1000"', '    read_only: true', '    restart: always', '    ports:', '    - "127.0.0.1:5432:5432"', '    - target: 6379', '      published: 6379', '    volumes:', '      - /var/run/docker.sock:/var/run/docker.sock:ro', '      - type: bind', '        source: /data', '        target: /d', '    environment:', '      A: b', '      - IGNORED_BAD: x', '  web:', '    build: .', '    environment: [X=1, "Y=2"]', '    deploy:', '      resources:', '        limits:', '          memory: 512m');

test('compose parser: services expose image, privileged, user, read_only, restart, ports, volumes, env and limits with lines', () => {
  const p = parseCompose(COMPOSE.replace('      - IGNORED_BAD: x\n', ''));
  assert.equal(p.isCompose, true);
  const [db, web] = p.services;
  assert.deepEqual([db.name, db.line, db.image.value, db.image.line], ['db', 3, 'postgres:16', 4]);
  assert.deepEqual([db.privileged.value, db.privileged.line, db.user.value, db.readOnly.value, db.restart.value], ['true', 5, '1000', 'true', 'always']);
  assert.deepEqual(db.ports.map((x) => x.value || x.map), ['127.0.0.1:5432:5432', { target: '6379', published: '6379' }]);
  assert.equal(db.volumes[0].line, 14);
  assert.equal(db.volumes[1].map.source, '/data');
  assert.deepEqual(db.environment, [{ key: 'A', value: 'b', line: 19 }]);
  assert.equal(web.hasBuild, true);
  assert.deepEqual(web.environment.map((e) => [e.key, e.value]), [['X', '1'], ['Y', '2']]);
  assert.deepEqual(web.limits, { memory: '512m' });
});

test('compose parser: lists at the key indent, flow lists and block scalars parse', () => {
  const p = parseCompose(D('services:', '  a:', '    image: x:1', '    command: |', '      echo "# not a comment"', '      sleep 1', '    ports: ["80:80", 443]', '    volumes:', '    - ./a:/a', '  b:', '    image: y:2'));
  assert.equal(p.errors.length, 0);
  assert.deepEqual(p.services.map((s) => s.name), ['a', 'b']);
  assert.deepEqual(p.services[0].ports.map((x) => x.value), ['80:80', '443']);
  assert.equal(p.services[0].volumes[0].value, './a:/a');
});

test('compose parser: tabs, a second document and a bad structure produce DG-000 messages and no crash', () => {
  assert.match(parseCompose('services:\n\ta: b\n').errors[0].message, /Tab indentation/);
  assert.match(parseCompose('services:\n  a:\n    image: x:1\n---\nservices:\n  b:\n').errors[0].message, /Multiple YAML documents/);
  assert.match(parseCompose('services:\n  a:\n    image: x:1\n  bad line here\n').errors[0].message, /Unexpected indentation/);
  assert.equal(parseCompose('FROM alpine\nRUN x\n').isCompose, false);
});

// ---------------------------------------------------------------- Dockerfile rules

test('DG-001: a root builder stage is NOT flagged; the final stage is the only one judged', () => {
  const t = D('FROM node:22 AS builder', 'USER root', 'RUN npm ci', 'FROM node:22-slim', 'COPY --from=builder /app /app', 'USER node', 'HEALTHCHECK CMD true', 'CMD ["node", "x.js"]');
  assert.ok(!has(t, 'DG-001'));
});

test('DG-001: final stage with no USER, or ending in USER root / 0, is an error', () => {
  const none = A.audit(D('FROM node:22-slim', 'CMD ["x"]')).findings.find((f) => f.ruleId === 'DG-001');
  assert.equal(none.severity, 'error');
  assert.equal(none.line, 1);
  const root = A.audit(D('FROM node:22-slim', 'USER root', 'CMD ["x"]')).findings.find((f) => f.ruleId === 'DG-001');
  assert.equal(root.line, 2);
  assert.ok(has(D('FROM a:1', 'USER 0:0'), 'DG-001'));
  assert.ok(has(D('FROM a:1', 'USER app', 'USER root'), 'DG-001'));
  assert.ok(!has(D('FROM a:1', 'USER 1000:1000'), 'DG-001'));
});

test('DG-001: a stage-based final inherits the USER of its base stage; nonroot image tags are respected', () => {
  assert.ok(!has(D('FROM node:22 AS base', 'USER node', 'FROM base', 'CMD ["x"]'), 'DG-001'));
  assert.ok(has(D('FROM node:22 AS base', 'FROM base', 'CMD ["x"]'), 'DG-001'));
  assert.ok(!has(D('FROM gcr.io/distroless/static:nonroot', 'COPY a /a'), 'DG-001'));
  assert.ok(has(D('FROM scratch', 'COPY a /a'), 'DG-001'));
});

test('DG-002: :latest and tagless images are warnings; pinned, digest, scratch, stage refs and variables are not', () => {
  assert.equal(count(D('FROM node'), 'DG-002'), 1);
  assert.equal(count(D('FROM node:latest AS a', 'FROM a'), 'DG-002'), 1);
  const f = A.audit(D('FROM ubuntu:LATEST')).findings.find((x) => x.ruleId === 'DG-002');
  assert.equal(f.severity, 'warning');
  for (const ok of ['FROM node:22', 'FROM scratch', `FROM node@sha256:${'a'.repeat(64)}`, 'FROM localhost:5000/app:2', 'FROM ${BASE}']) assert.ok(!has(D(ok), 'DG-002'), ok);
  assert.ok(!has(D('FROM node:22 AS build', 'FROM build'), 'DG-002'));
  assert.ok(!has(D('ARG BASE=node:22', 'FROM $BASE'), 'DG-002'));
  assert.ok(has(D('ARG BASE=node', 'FROM $BASE'), 'DG-002'));
});

test('DG-003: literal secret-shaped ENV/ARG values are errors; empty ARG, $VAR refs and look-alike keys are not', () => {
  for (const line of ['ENV API_TOKEN=abc123', 'ARG DB_PASSWORD=hunter2', 'ENV AWS_SECRET_ACCESS_KEY=wJalr', 'ENV PRIVATE_KEY "x"', 'ENV GITHUB_TOKEN abc', 'ENV A=1 STRIPE_SECRET=sk']) {
    assert.ok(has(D('FROM a:1', line), 'DG-003'), line);
  }
  for (const line of ['ARG DB_PASSWORD', 'ARG TOKEN=', 'ENV TOKEN=$TOKEN', 'ENV X_TOKEN=${X_TOKEN}', 'ENV TOKEN_URL=https://x', 'ENV PASSWORD_FILE=/run/secrets/p', 'ENV NODE_ENV=production']) {
    assert.ok(!has(D('FROM a:1', line), 'DG-003'), line);
  }
  assert.ok(has(D('ARG NPM_TOKEN=abc', 'FROM a:1'), 'DG-003'));
});

test('DG-004: curl|sh, wget|bash, sudo bash and bash <(curl) are errors; download-then-run and curl|tar are not', () => {
  for (const cmd of ['curl -fsSL https://x.io/i.sh | sh', 'wget -qO- https://x.io/i | bash -s --', 'curl https://x | sudo bash', 'bash <(curl -s https://x)', 'sh -c "$(curl -fsSL https://x)"', 'curl -s https://x | env A=1 sh']) {
    assert.ok(has(D('FROM a:1', `RUN ${cmd}`), 'DG-004'), cmd);
  }
  for (const cmd of ['curl -fsSL -o i.sh https://x && sha256sum -c s && sh i.sh', 'curl -s https://x | tar xz', 'echo hi | sh', 'curl -s https://x; sh run.sh']) {
    assert.ok(!has(D('FROM a:1', `RUN ${cmd}`), 'DG-004'), cmd);
  }
});

test('DG-005: ADD for local files and bare URLs warns; archives, git URLs, --checksum and variables do not', () => {
  assert.ok(has(D('FROM a:1', 'ADD app.js /app/'), 'DG-005'));
  assert.ok(has(D('FROM a:1', 'ADD https://x.io/f.bin /f'), 'DG-005'));
  assert.ok(has(D('FROM a:1', 'ADD ["a b.txt", "/x/"]'), 'DG-005'));
  for (const ok of ['ADD app.tar.gz /app/', 'ADD rootfs.tar /', 'ADD https://github.com/o/r.git#v1 /src', `ADD --checksum=sha256:${'a'.repeat(64)} https://x.io/f /f`, 'ADD $FILE /x']) assert.ok(!has(D('FROM a:1', ok), 'DG-005'), ok);
});

test('DG-006: apt-get install needs --no-install-recommends and list cleanup in the same RUN (shipped stages only)', () => {
  const bad = A.audit(D('FROM ubuntu:22.04', 'RUN apt-get update && apt-get install -y curl')).findings.find((f) => f.ruleId === 'DG-006');
  assert.deepEqual([bad.meta.noRecommends, bad.meta.noCleanup, bad.fixable], [true, true, true]);
  const good = D('FROM ubuntu:22.04', 'RUN apt-get update && apt-get install -y --no-install-recommends curl \\', '  && rm -rf /var/lib/apt/lists/*');
  assert.ok(!has(good, 'DG-006'));
  const onlyClean = A.audit(D('FROM ubuntu:22.04', 'RUN apt-get install --no-install-recommends -y curl')).findings.find((f) => f.ruleId === 'DG-006');
  assert.deepEqual([onlyClean.meta.noRecommends, onlyClean.meta.noCleanup], [false, true]);
  assert.ok(!has(D('FROM ubuntu:22.04 AS build', 'RUN apt-get install -y gcc', 'FROM alpine:3.20', 'USER a'), 'DG-006'), 'builder stage is not shipped');
  assert.ok(has(D('FROM ubuntu:22.04 AS base', 'RUN apt-get install -y gcc', 'FROM base'), 'DG-006'), 'a stage the final stage builds on is shipped');
  assert.ok(!has(D('FROM ubuntu:22.04', 'RUN --mount=type=cache,target=/var/lib/apt/lists apt-get install -y --no-install-recommends curl'), 'DG-006'));
  assert.ok(!has(D('FROM ubuntu:22.04', 'RUN apt-get install -y sudo-ldap 2>/dev/null || echo skip # no apt here'.replace('apt-get install', 'echo install')), 'DG-006'));
});

test('DG-007: COPY . . before a dependency install is flagged at the COPY line; manifest-first is not', () => {
  const bad = A.audit(D('FROM node:22', 'WORKDIR /app', 'COPY . .', 'RUN npm ci')).findings.find((f) => f.ruleId === 'DG-007');
  assert.equal(bad.line, 3);
  assert.ok(has(D('FROM python:3.12', 'COPY . /app', 'RUN pip install -r requirements.txt'), 'DG-007'));
  assert.ok(has(D('FROM golang:1.22', 'COPY ./ ./', 'RUN go mod download'), 'DG-007'));
  assert.ok(!has(D('FROM node:22', 'COPY package*.json ./', 'RUN npm ci', 'COPY . .'), 'DG-007'));
  assert.ok(!has(D('FROM node:22', 'COPY . .', 'RUN npm install -g pnpm'), 'DG-007'));
  assert.ok(!has(D('FROM node:22', 'COPY . .', 'RUN npm run build'), 'DG-007'));
  assert.equal(count(D('FROM node:22', 'COPY . .', 'RUN npm ci', 'RUN npm ci'), 'DG-007'), 1);
});

test('DG-008: info when the final stage has no HEALTHCHECK; scratch, distroless, builders and inherited checks are skipped', () => {
  const f = A.audit(D('FROM nginx:1.27', 'USER nginx')).findings.find((x) => x.ruleId === 'DG-008');
  assert.equal(f.severity, 'info');
  assert.ok(!has(D('FROM nginx:1.27', 'HEALTHCHECK CMD curl -f http://localhost/'), 'DG-008'));
  assert.ok(!has(D('FROM scratch', 'COPY a /a'), 'DG-008'));
  assert.ok(!has(D('FROM gcr.io/distroless/base:nonroot', 'COPY a /a'), 'DG-008'));
  assert.ok(!has(D('FROM node:22 AS build', 'FROM nginx:1.27', 'HEALTHCHECK CMD true'), 'DG-008'));
  assert.ok(!has(D('FROM nginx:1.27 AS base', 'HEALTHCHECK CMD true', 'FROM base'), 'DG-008'));
  assert.equal(count(D('FROM a:1 AS b', 'FROM c:1'), 'DG-008'), 1);
});

test('DG-009: sudo as a command and chmod 777 warn; "install sudo" and chmod 755 do not', () => {
  assert.ok(has(D('FROM a:1', 'RUN sudo apt-get update'), 'DG-009'));
  assert.ok(has(D('FROM a:1', 'RUN make && sudo make install'), 'DG-009'));
  assert.ok(has(D('FROM a:1', 'RUN chmod -R 777 /app'), 'DG-009'));
  assert.ok(has(D('FROM a:1', 'COPY --chmod=777 a /a'), 'DG-009'));
  assert.ok(!has(D('FROM a:1', 'RUN apt-get install -y --no-install-recommends sudo && rm -rf /var/lib/apt/lists/*'), 'DG-009'));
  assert.ok(!has(D('FROM a:1', 'RUN chmod 755 /app && echo pseudo'), 'DG-009'));
});

test('DG-010: shell-form CMD/ENTRYPOINT warns in the final stage; exec form, exec wrappers and builder CMDs do not', () => {
  assert.ok(has(D('FROM a:1', 'CMD node server.js'), 'DG-010'));
  assert.ok(has(D('FROM a:1', 'ENTRYPOINT ./start.sh'), 'DG-010'));
  assert.ok(has(D('FROM a:1', 'CMD ["node", "x.js",]'), 'DG-010'), 'invalid JSON is shell form');
  assert.ok(!has(D('FROM a:1', 'CMD ["node", "x.js"]'), 'DG-010'));
  assert.ok(!has(D('FROM a:1', 'CMD exec node x.js'), 'DG-010'));
  assert.ok(!has(D('FROM a:1 AS b', 'CMD echo build', 'FROM c:1', 'CMD ["x"]'), 'DG-010'));
  assert.equal(count(D('FROM a:1', 'CMD echo a', 'CMD echo b'), 'DG-010'), 1);
});

test('a clean multi-stage Dockerfile reports zero findings', () => {
  const t = D('FROM node:22.4 AS builder', 'USER root', 'WORKDIR /app', 'COPY package*.json ./', 'RUN npm ci', 'COPY . .', 'RUN npm run build', 'FROM node:22.4-slim', 'COPY --from=builder /app/dist /app', ...SAFE_TAIL);
  assert.deepEqual(A.audit(t).findings, []);
});

// ---------------------------------------------------------------- compose rules

const SVC = (body) => D('services:', '  s:', '    image: redis:7', ...body.map((l) => `    ${l}`));

test('DG-011/012/013: privileged, docker.sock (short and long form, even :ro) and host namespaces are flagged on their own lines', () => {
  assert.equal(A.audit(SVC(['privileged: true'])).findings.find((f) => f.ruleId === 'DG-011').line, 4);
  assert.ok(!has(SVC(['privileged: false']), 'DG-011'));
  assert.ok(has(SVC(['volumes:', '  - /var/run/docker.sock:/var/run/docker.sock:ro']), 'DG-012'));
  assert.ok(has(SVC(['volumes:', '  - type: bind', '    source: /var/run/docker.sock', '    target: /s']), 'DG-012'));
  assert.ok(!has(SVC(['volumes:', '  - ./data:/data']), 'DG-012'));
  assert.ok(has(SVC(['network_mode: host']), 'DG-013'));
  assert.ok(has(SVC(['pid: "host"']), 'DG-013'));
  assert.ok(!has(SVC(['network_mode: bridge']), 'DG-013'));
});

test('DG-014: unpinned compose images warn; pinned, digest, variable and build-with-image services do not', () => {
  assert.ok(has(D('services:', '  a:', '    image: nginx'), 'DG-014'));
  assert.ok(has(D('services:', '  a:', '    image: nginx:latest'), 'DG-014'));
  for (const img of ['nginx:1.27', `nginx@sha256:${'b'.repeat(64)}`, '${IMAGE}', 'nginx:${TAG}']) assert.ok(!has(D('services:', '  a:', `    image: ${img}`), 'DG-014'), img);
  assert.ok(!has(D('services:', '  a:', '    build: .', '    image: app:latest'), 'DG-014'));
});

test('DG-015: db and cache ports on all interfaces warn; loopback, container-only and unrelated ports do not', () => {
  for (const p of ['"5432:5432"', '"0.0.0.0:3306:3306"', '"6379:6379/tcp"', '"27017:27017"', '"9200:9200"', '"15432:5432"', '"[::]:5432:5432"']) assert.ok(has(SVC(['ports:', `  - ${p}`]), 'DG-015'), p);
  for (const p of ['"127.0.0.1:5432:5432"', '"[::1]:6379:6379"', '"5432"', '"8080:80"', '"127.0.0.1::5432"']) assert.ok(!has(SVC(['ports:', `  - ${p}`]), 'DG-015'), p);
  assert.ok(has(SVC(['ports:', '  - target: 5432', '    published: 5432']), 'DG-015'));
  assert.ok(!has(SVC(['ports:', '  - target: 5432', '    published: 5432', '    host_ip: 127.0.0.1']), 'DG-015'));
});

// ---------------------------------------------------------------- ignores and routing

test('ignore: a trailing comment, the line above, and a comment block above all suppress; other rules still fire', () => {
  assert.ok(!has(D('FROM a:1', 'RUN sudo ls # dockerguard-ignore DG-009'), 'DG-009'));
  assert.ok(!has(D('FROM a:1', '# dockerguard-ignore DG-009', 'RUN sudo ls'), 'DG-009'));
  assert.ok(!has(D('FROM a:1', '# dockerguard-ignore DG-009', '# because reasons', 'RUN sudo ls'), 'DG-009'));
  assert.ok(has(D('FROM a:1', '# dockerguard-ignore DG-002', 'RUN sudo ls'), 'DG-009'));
  assert.ok(has(D('FROM a:1', '# dockerguard-ignore DG-009', '', 'RUN sudo ls'), 'DG-009'), 'a blank line breaks the link');
  assert.equal(A.audit(D('FROM a:1', '# dockerguard-ignore DG-009', 'RUN sudo ls')).suppressed, 1);
});

test('ignore: a comment above a continued multi-line RUN covers findings anywhere in the instruction', () => {
  const t = D('FROM ubuntu:22.04', '# dockerguard-ignore DG-006 DG-009', 'RUN apt-get update && \\', '    apt-get install -y curl && \\', '    sudo true');
  assert.ok(!has(t, 'DG-006') && !has(t, 'DG-009'));
  const mid = D('FROM ubuntu:22.04', 'RUN apt-get update && \\', '    # dockerguard-ignore DG-006', '    apt-get install -y curl');
  assert.ok(!has(mid, 'DG-006'));
  assert.ok(has(D('FROM ubuntu:22.04', 'RUN apt-get install -y a', '# dockerguard-ignore DG-006', 'RUN apt-get install -y b'), 'DG-006'));
});

test('ignore: ignore-file, bare ignore, settings ignoreRules and compose comments', () => {
  assert.ok(!has(D('# dockerguard-ignore-file DG-002', 'FROM node', 'FROM ubuntu'), 'DG-002'));
  assert.ok(!has(D('FROM a:1', 'RUN sudo ls # dockerguard-ignore'), 'DG-009'));
  assert.ok(!has(D('FROM node'), 'DG-002', { ignoreRules: ['dg-002'] }));
  assert.ok(!has(D('services:', '  a:', '    # dockerguard-ignore DG-014', '    image: nginx'), 'DG-014'));
  assert.ok(!has(D('services:', '  a:', '    image: nginx # dockerguard-ignore DG-014'), 'DG-014'));
});

test('audit() routes by file name, language id and content; non-Docker text has no findings', () => {
  assert.equal(A.audit(D('services:', '  a:', '    image: x'), { file: 'x.txt' }).kind, 'compose');
  assert.equal(A.audit('FROM node', { file: 'compose.yaml' }).kind, 'compose');
  assert.equal(A.audit('x', { file: 'weird', languageId: 'dockerfile' }).kind, 'dockerfile');
  for (const [f, k] of [['Dockerfile.dev', 'dockerfile'], ['api.Dockerfile', 'dockerfile'], ['Containerfile', 'dockerfile'], ['docker-compose.prod.yml', 'compose'], ['compose.override.yaml', 'compose'], ['readme.md', null]]) {
    assert.equal(A.detectKind(f), k, f);
  }
  const none = A.audit('just some notes\n', { kind: 'dockerfile' });
  assert.equal(none.isDockerfile, true);
  assert.equal(A.audit('', { kind: 'dockerfile' }).isDockerfile, false);
  assert.equal(A.audit('# only a comment\n', { kind: 'dockerfile' }).findings.length, 0);
});

test('DG-000 surfaces from both parsers with line numbers', () => {
  const d = A.audit(D('FROM alpine:3.20', 'NOPE x'));
  assert.deepEqual(d.findings.filter((f) => f.ruleId === 'DG-000').map((f) => f.line), [2]);
  const c = A.audit('services:\n\ta: b\n', { kind: 'compose' });
  assert.equal(c.findings[0].ruleId, 'DG-000');
  assert.equal(c.findings[0].severity, 'warning');
});

test('findings carry severity, category, help, 1-based lines and per-severity counts', () => {
  const r = A.audit(D('FROM node', 'CMD x'));
  for (const f of r.findings) {
    assert.ok(f.help.length > 10 && f.category && f.line >= 1 && f.endCol > f.col);
    assert.equal(f.severity, A.RULE[f.ruleId].severity);
  }
  assert.equal(r.counts.error + r.counts.warning + r.counts.info, r.findings.length);
  assert.equal(A.RULES.length, 16);
});

test('compose parser: a flow list that spans several lines (real-world command: [...]) parses without DG-000', () => {
  const t = D('services:', '  a:', '    image: x:1', '    command:', '      [', '        "node",', '        "dist/index.js", # c', '      ]', '    ports: [', '      "5432:5432",', '    ]', '  b:', '    image: y:2');
  const p = parseCompose(t);
  assert.equal(p.errors.length, 0);
  assert.deepEqual(p.services.map((x) => x.name), ['a', 'b']);
  assert.deepEqual(p.services[0].ports.map((x) => x.value), ['5432:5432']);
  assert.ok(has(t, 'DG-015'));
});

test('a non-Dockerfile with a Dockerfile-like name collapses to one DG-000; known non-Docker extensions are not routed to the linter', () => {
  const plist = A.audit('<?xml version="1.0"?>\n<plist>\n<dict>\n</dict>\n', { file: 'Dockerfile' });
  assert.deepEqual(plist.findings.map((f) => f.ruleId), ['DG-000']);
  assert.match(plist.findings[0].message, /does not look like a Dockerfile/);
  assert.equal(A.detectKind('Dockerfile.tmLanguage'), null);
  assert.equal(A.detectKind('Dockerfile.json'), null);
  assert.equal(A.detectKind('Dockerfile.dotnet'), 'dockerfile');
});
