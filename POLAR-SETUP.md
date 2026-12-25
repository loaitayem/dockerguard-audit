# Polar.sh License & VS Code Marketplace Setup (LayerLantern)

Do these steps once, in the same publisher account and Polar.sh organization used for the other extensions. Nothing in this build uses real ids yet: two placeholders are intentionally left in `src/core/license.js` and Pro stays locked (fail-closed) until you replace them. Do not invent ids.

## Step 1 — Create the Pro product on Polar.sh

1. Polar.sh Dashboard -> **Products** -> **Create Product**:
   - Name: `LayerLantern Pro (Lifetime License)`
   - Pricing: one-time purchase, **$19 USD**
   - Benefit: **License Keys** (prefix `DKRG`, no expiration, activations not required; LayerLantern validates keys with `/validate` only)
2. Copy the **Organization ID** (UUID) from Polar.sh -> Settings -> General.
3. Create a **Checkout Link** for the product and copy its HTTPS URL.
4. Optional bundle: create a separate **$49 DevOps Bundle** product only after all four extensions are published. Each extension validates its own key against its own product.

## Step 2 — Replace the placeholders

In `src/core/license.js`:

| Constant | Placeholder to replace | With |
| --- | --- | --- |
| `DEFAULT_ORGANIZATION_ID` | `'POLAR_ORG_ID_PLACEHOLDER'` | your Polar organization UUID |
| `DEFAULT_CHECKOUT_URL` | `'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER'` | your Polar checkout link |

In `package.json`, replace `"publisher": "your-publisher-id"` with your Marketplace publisher id (and add `repository` / `bugs` URLs if you have a public repo).

The license constants are compiled in (never a user setting) so a user cannot point validation at a local stub. The request body is exactly `{ "key": "...", "organization_id": "..." }` sent to `https://api.polar.sh/v1/customer-portal/license-keys/validate`.

Then re-run the checks and rebuild:

```bash
node --test test/*.test.mjs
node scripts/pack-vsix.mjs
unzip -t dist/dockerguard-audit-1.0.0.vsix
node scripts/hygiene.mjs
```

(`test/license-extension.test.mjs` asserts that the constant names and placeholder strings documented here match `src/core/license.js`. After you inject real ids it accepts a valid UUID / non-placeholder HTTPS URL in their place, and the pre-publish placeholder test is the one that flips.)

## Step 3 — Publish

- Browser: `https://marketplace.visualstudio.com/manage` -> your publisher -> **New extension** -> Visual Studio Code -> upload `dist/dockerguard-audit-1.0.0.vsix`.
- or CLI: `npx @vscode/vsce publish --packagePath dist/dockerguard-audit-1.0.0.vsix`

## Post-publish checklist

1. Install from Marketplace search (`DockerGuard` until the store listing has the new name). Open a Dockerfile: squiggles appear with no key.
2. Hover a flagged line: rule and help text appear.
3. Buy or generate one test key, run `LayerLantern: Activate / Manage Pro License`, confirm the status bar shows `LayerLantern Pro`, then run `LayerLantern: Audit All Workspace Docker Files (Pro)`.
4. Revoke the test key in Polar.sh so test usage is not counted as revenue.

## Renewal / offline behavior (for support)

The key lives in VS Code SecretStorage. At startup (and when a Pro command is used) with a cache older than 24 hours, or within 7 days of an expiry date, LayerLantern revalidates online. A signed local cache allows 30 days offline. An HTTP 404/403/401/400 answer (JSON or not), a 422 with a JSON body, or a revoked/refunded/expired key removes Pro and clears the cache. Network errors, HTTP 5xx/429 and non-JSON 200 replies (for example a captive portal) never unlock Pro by themselves: they only fall back to the signed cache.
