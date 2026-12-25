# LayerLantern playground

> LayerLantern was called DockerGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Settings, command ids and ignore comments still use the word `dockerguard`, so you do not need to change anything. LayerLantern is our own tool. It is not made or endorsed by Docker.

Browser demo for [LayerLantern](https://github.com/loaitayem/dockerguard-audit), the VS Code extension that audits `Dockerfile` and `docker-compose.yml` files for security, image-bloat and reproducibility problems. Intended GitHub Pages address: `https://loaitayem.github.io/dockerguard-audit/` (not deployed yet).

Paste a file, pick a sample, or open a local file: the audit runs in the tab. The page's Content-Security-Policy (`connect-src 'none'`) means it cannot make any network request, so there is nothing to upload and no analytics, fonts or CDNs. The "Try to send data out" button shows the browser refusing a request. A dropped or opened file is read with the browser's file reader and kept in memory only.

## What it does

- Four samples: Bloated Root Node Dockerfile (hits DG-001 to DG-010), Exposed Prod Compose Stack (DG-011 to DG-015), Hardened Multi-Stage Distroless Dockerfile (0 findings) and Clean Compose (0 findings).
- Dashboard: health score 0-100, severity counters, a **modeled** reclaimable-MB figure (stated per-rule assumptions, not a measured image size), and a findings table filtered by severity or text.
- Safe auto-fix preview for Dockerfiles: an exact unified diff that adds `--no-install-recommends` and the apt-lists cleanup, swaps `ADD` for `COPY`, adds a non-root `USER` and converts simple shell-form `CMD`/`ENTRYPOINT` to exec form. It is a preview; nothing is edited.
- Downloads: SARIF 2.1.0, CSV (formula-safe, RFC 4180) and Markdown (untrusted text escaped).
- Multi-stage aware: root in a builder stage is fine, a final stage built `FROM` a named stage inherits that stage's `USER`.
- Known limit: the free rules do not inspect Compose environment values, so a hardcoded password in a Compose file is not a finding. The Exposed sample says so.

The audit rules are the extension's own code. `js/dockerguard-engine.js` is generated from the extension core by `scripts/bundle-engine.mjs` (comments removed; the Node `crypto` SARIF fingerprint is replaced by the pure-JS `js/sha256.js`). `js/site-tools.js` adds the page logic and `js/presets.js` the samples.

## Free vs Pro

The extension's free tier audits with 15 rules; Pro ($19, one-time) adds the workspace audit with health score, the bloat estimate, the auto-fix diff preview and the exports. This page shows those on text you give it and has no checkout link: it will be added to the extension README when the listing is ready. It makes no claims about users, installs or reviews. Built with AI assistance and checked with automated tests.

## Run and test

No build step and no dependencies. Serve the folder with any static server (module scripts do not load from `file://`):

```sh
python3 -m http.server 8080      # then open http://127.0.0.1:8080/
node --test test/*.test.mjs      # Node 22 or newer
node scripts/verify-chrome.mjs   # needs Google Chrome; checks "/" and "/dockerguard-audit/"
node scripts/hygiene.mjs         # prints HYGIENE_CLEAN
node scripts/bundle-engine.mjs --check   # needs the extension core next to this folder
```

To publish on GitHub Pages, copy `index.html`, `css/` and `js/` to the root of the `gh-pages` branch. Every asset path is relative (`./`), so it works at `/` and at `/dockerguard-audit/`.

## License

Free to use, not to resell. See [LICENSE](LICENSE).
