# LayerLantern — Dockerfile & Compose Auditor

> LayerLantern was called DockerGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Settings, command ids and ignore comments still use the word `dockerguard`, so you do not need to change anything. LayerLantern is our own tool. It is not made or endorsed by Docker.

Lint your `Dockerfile` and `docker-compose.yml` **offline, inside VS Code**, as you type. No Haskell binary, no Docker daemon, no account, no telemetry. Free mode never touches the network.

## Free (always, offline)

- **15 audit rules** (`DG-001` to `DG-015`) as squiggles, in the Problems panel and on hover.
- **Multi-stage aware**: root, healthcheck and exec-form rules apply to the **final runtime stage**, so `USER root` in a `FROM node AS builder` stage is not flagged.
- Handles line continuations, comments, heredocs, CRLF files and a UTF-8 BOM. Syntax problems appear as `DG-000`.
- Silence a finding with a comment: `# dockerguard-ignore DG-008` on the same line or on the line above (the comment covers a full multi-line `RUN`), or `# dockerguard-ignore-file DG-002` for the whole file. A bare `# dockerguard-ignore` silences every rule for that instruction. Note: a trailing comment is passed to the shell by Docker on `RUN`; on other instructions put the comment on the line above.

## Pro ($19 lifetime, one-time via Polar.sh)

- **Audit all workspace Docker files** with a **0-100 health score** and a **modeled image-bloat estimate** in MB. The estimate is a model with stated per-rule assumptions (40 MB of recommended packages per `apt-get install`, 30 MB of apt lists, 25 MB for a recursive `chmod` after `COPY`), never a measured image size.
- **Safe auto-fix diff preview**: exact unified diffs that add `--no-install-recommends` and the apt-lists cleanup, change `ADD` to `COPY` for plain local files, add a non-root `USER`, and convert simple shell-form `CMD`/`ENTRYPOINT` to exec form. Complex constructs are skipped. Dry run only: your files are never edited. Tested with the real `patch` tool on LF and CRLF files.
- **Export** to **SARIF 2.1.0**, **Markdown** (all untrusted text escaped) and formula-safe **CSV**.

Free users never contact any server. Pro sends only the license key and organization id to Polar.sh and caches the result locally for a 30-day offline grace period.

## Commands

| Command | Tier |
| --- | --- |
| `LayerLantern: Audit Active Dockerfile or Compose File` | Free |
| `LayerLantern: Audit All Workspace Docker Files (Pro)` | Pro |
| `LayerLantern: Export SARIF / CSV / Markdown Report (Pro)` | Pro |
| `LayerLantern: Preview Safe Auto-Fix Diff (Pro)` | Pro |
| `LayerLantern: Activate / Manage Pro License` | Free |

## Rules

| Id | Severity | What it catches |
| --- | --- | --- |
| DG-000 | error | Syntax problem: unknown instruction, missing `FROM`, unterminated continuation or heredoc |
| DG-001 | error | Final stage runs as root (no `USER`, or last `USER` is root). Builder stages are not flagged |
| DG-002 | warning | Base image without a tag or with `:latest`. `scratch`, digests and stage names are accepted |
| DG-003 | error | Secret-shaped `ENV`/`ARG` key (`*_SECRET`, `*_PASSWORD`, `*_TOKEN`, `*_PRIVATE_KEY`, `AWS_SECRET_ACCESS_KEY`, `*_API_KEY`) with a literal value. Empty `ARG` and `$VAR` references are not flagged |
| DG-004 | error | `curl ... \| sh`, `wget ... \| bash`, `bash <(curl ...)` |
| DG-005 | warning | `ADD` for local files or a remote URL. Local `.tar`/`.tgz` auto-extract, git URLs and `--checksum` are accepted |
| DG-006 | warning | `apt-get install` without `--no-install-recommends` or without removing `/var/lib/apt/lists/*` in the same `RUN` (shipped stages only) |
| DG-007 | warning | `COPY . .` before `npm ci` / `pip install -r` / `go mod download`, which busts the layer cache on every edit |
| DG-008 | info | No `HEALTHCHECK` in the final stage. Skipped for `scratch` and distroless |
| DG-009 | warning | `sudo`, `chmod 777` or `--chmod=777` |
| DG-010 | warning | Shell-form `CMD`/`ENTRYPOINT` (use the exec form so `SIGTERM` reaches your app). `exec ...` wrappers are accepted |
| DG-011 | error | Compose `privileged: true` |
| DG-012 | error | Compose mount of `docker.sock` (even `:ro`) |
| DG-013 | warning | Compose `network_mode: host` or `pid: host` |
| DG-014 | warning | Compose image without a tag or with `:latest` (services with `build:` are skipped) |
| DG-015 | warning | Compose publishes `5432`, `3306`, `6379`, `27017` or `9200` on all interfaces. `127.0.0.1:` bindings are accepted |

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `dockerguard.enable` | `true` | Show diagnostics |
| `dockerguard.ignoreRules` | `[]` | Rule ids to silence everywhere |

## Notes and limits

- LayerLantern is a static linter. It does not build images, resolve `ARG` values passed at build time (only defaults declared before the first `FROM`), or expand `include:` files in compose.
- The compose reader understands the common block-style subset of YAML; anchors and exotic syntax are not expanded. A structure it cannot read is reported as `DG-000` instead of guessed.
- Bloat numbers are modeled estimates. The offline license cache is tamper-evident, not anti-piracy.
- Planned: a DevOps bundle with the other DevOps auditors by the same publisher (env files, OpenAPI specs, GitHub Actions). Not available until all of them are published.

Free to use, not to resell: see `LICENSE`.

## Scan a whole repository

This check is one of the six engines in GuardSuite: EnvGuard, SpecGuard, ActionGuard, DockerGuard, SQLGuard and KubeGuard, run together offline over a repository with CI gates and HTML, SARIF, CSV and JSON reports. Try the free in-browser playground at https://loaitayem.github.io/guardsuite-cli/ or get the Pro command line tool ($29, one-time) at https://loaitayem.itch.io/guardsuite-cli.
