'use strict';

const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const { audit, detectKind } = require('./core/auditor');
const license = require('./core/license');
const pro = require('./core/pro-features');

const DOCKER_GLOB = '**/{Dockerfile,Dockerfile.*,*.Dockerfile,*.dockerfile,Containerfile,Containerfile.*,docker-compose*.{yml,yaml},compose*.{yml,yaml}}';
const SECRET_KEY = 'dockerguard.licenseKey';
const CACHE_KEY = 'dockerguard.licenseCache';

let clock = () => Date.now();

function severityOf(sev) {
  const S = vscode.DiagnosticSeverity;
  return sev === 'error' ? S.Error : sev === 'warning' ? S.Warning : S.Information;
}

function isDockerDoc(doc) {
  return !!doc && !!doc.uri && doc.uri.scheme === 'file' && !!detectKind(doc.uri.fsPath || doc.fileName || '', doc.languageId);
}

function cfg() {
  const c = vscode.workspace.getConfiguration('dockerguard');
  return { enable: c.get('enable', true), ignoreRules: c.get('ignoreRules', []) };
}

function relPath(fsPath) {
  for (const f of vscode.workspace.workspaceFolders || []) {
    const rel = path.relative(f.uri.fsPath, fsPath);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) return rel.split(path.sep).join('/');
  }
  return path.basename(fsPath);
}

function toDiagnostics(findings) {
  return findings.map((f) => {
    const d = new vscode.Diagnostic(new vscode.Range(f.line - 1, f.col, f.line - 1, f.endCol), `${f.message}\n${f.help}`, severityOf(f.severity));
    d.source = 'LayerLantern';
    d.code = f.ruleId;
    return d;
  });
}

function summarize(c) {
  return `${c.error} error${c.error === 1 ? '' : 's'}, ${c.warning} warning${c.warning === 1 ? '' : 's'}, ${c.info} info`;
}

/** Hover text is built from untrusted file content (image names, keys, paths), so every piece is escaped. */
function hoverMarkdown(findings) {
  return findings.map((f) => `**${pro.escapeMd(f.ruleId)}** (${pro.escapeMd(f.severity)}): ${pro.escapeMd(f.message)}\n\n${pro.escapeMd(f.help)}`).join('\n\n---\n\n');
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('dockerguard');
  context.subscriptions.push(diagnostics);

  const storage = {
    read: () => context.globalState.get(CACHE_KEY) || null,
    write: (r) => context.globalState.update(CACHE_KEY, r),
    clear: () => context.globalState.update(CACHE_KEY, undefined),
  };
  const client = new license.PolarLicenseClient({ storage, nowFn: () => clock() });
  let licenseState = null;

  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  status.command = 'dockerguard.activateLicense';
  context.subscriptions.push(status);

  function paintStatus() {
    const active = license.isLicenseStateActive(licenseState, clock()).active;
    status.text = active ? '$(shield) LayerLantern Pro' : '$(shield) LayerLantern';
    status.tooltip = active ? 'LayerLantern Pro is active' : 'LayerLantern Free - click to activate Pro';
    status.show();
  }

  async function storedKey() {
    try {
      return (await context.secrets.get(SECRET_KEY)) || '';
    } catch {
      return '';
    }
  }

  async function refreshLicense() {
    const key = await storedKey();
    if (!key) {
      licenseState = null;
      paintStatus();
      return licenseState;
    }
    licenseState = await client.ensureFresh(key);
    paintStatus();
    return licenseState;
  }

  async function openCheckout() {
    if (license.DEFAULT_CHECKOUT_URL.includes('PLACEHOLDER')) {
      await vscode.window.showWarningMessage('The LayerLantern Pro checkout link is not configured in this build yet.');
      return;
    }
    await vscode.env.openExternal(vscode.Uri.parse(license.DEFAULT_CHECKOUT_URL));
  }

  async function requirePro(feature) {
    if (!license.isLicenseStateActive(licenseState, clock()).active) await refreshLicense();
    const access = license.checkFeatureAccess(feature, licenseState, clock());
    if (access.allowed) return true;
    const choice = await vscode.window.showInformationMessage(
      `${access.reason} LayerLantern Pro is a one-time $19 lifetime license: health score, image-bloat estimate, safe auto-fix diffs and SARIF/CSV/Markdown export.`,
      'Get Pro ($19)',
      'Enter License Key'
    );
    if (choice === 'Get Pro ($19)') await openCheckout();
    else if (choice === 'Enter License Key') await vscode.commands.executeCommand('dockerguard.activateLicense');
    return false;
  }

  function auditDoc(doc) {
    return audit(doc.getText(), { file: doc.uri.fsPath || doc.fileName, languageId: doc.languageId, ignoreRules: cfg().ignoreRules });
  }

  function refreshDoc(doc, force) {
    if (!doc || !doc.uri) return null;
    if (!force && (!cfg().enable || !isDockerDoc(doc))) return null;
    const result = auditDoc(doc);
    diagnostics.set(doc.uri, toDiagnostics(result.findings));
    return result;
  }

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((d) => refreshDoc(d, false)),
    vscode.workspace.onDidSaveTextDocument((d) => refreshDoc(d, false)),
    vscode.workspace.onDidChangeTextDocument((e) => refreshDoc(e && e.document, false)),
    vscode.workspace.onDidCloseTextDocument((d) => d && d.uri && diagnostics.delete(d.uri))
  );
  (vscode.workspace.textDocuments || []).forEach((d) => refreshDoc(d, false));

  context.subscriptions.push(
    vscode.languages.registerHoverProvider([{ pattern: DOCKER_GLOB }, { language: 'dockerfile' }], {
      provideHover(doc, position) {
        if (!cfg().enable || !isDockerDoc(doc)) return null;
        const here = auditDoc(doc).findings.filter((f) => position.line + 1 >= f.line && position.line + 1 <= f.endLine);
        if (!here.length) return null;
        return new vscode.Hover(new vscode.MarkdownString(hoverMarkdown(here)));
      },
    })
  );

  const reg = (id, fn) => context.subscriptions.push(vscode.commands.registerCommand(id, fn));

  reg('dockerguard.auditActive', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor || !detectKind(editor.document.uri.fsPath || editor.document.fileName || '', editor.document.languageId)) {
      await vscode.window.showWarningMessage('LayerLantern: open a Dockerfile or docker-compose file first.');
      return null;
    }
    const result = refreshDoc(editor.document, true);
    const fixable = result.findings.filter((f) => f.fixable).length;
    const choice = await vscode.window.showInformationMessage(
      `LayerLantern: ${summarize(result.counts)}${fixable ? `; ${fixable} can be fixed automatically with Pro` : ''}.`,
      ...(fixable > 0 ? ['Preview Safe Fix Diff (Pro)'] : [])
    );
    if (choice === 'Preview Safe Fix Diff (Pro)') await vscode.commands.executeCommand('dockerguard.previewFixDiff');
    return result;
  });

  async function auditWorkspaceFiles() {
    const uris = await vscode.workspace.findFiles(DOCKER_GLOB, '**/node_modules/**');
    const results = [];
    diagnostics.clear();
    for (const uri of uris || []) {
      let text;
      try {
        text = fs.readFileSync(uri.fsPath, 'utf8');
      } catch {
        continue;
      }
      const result = audit(text, { file: uri.fsPath, ignoreRules: cfg().ignoreRules });
      diagnostics.set(uri, toDiagnostics(result.findings));
      results.push({ file: relPath(uri.fsPath), result });
    }
    return results;
  }

  reg('dockerguard.auditWorkspace', async () => {
    if (!(await requirePro('auditWorkspace'))) return null;
    const results = await auditWorkspaceFiles();
    if (!results.length) {
      await vscode.window.showInformationMessage('LayerLantern: no Dockerfile or compose files found in this workspace.');
      return null;
    }
    const health = pro.scoreFiles(results);
    const bloat = pro.estimateBloat(results);
    await vscode.window.showInformationMessage(
      `LayerLantern Pro: health ${health.score}/100 (${health.grade}) across ${results.length} file(s): ${summarize(health.totals)}. Modeled image bloat ~${bloat.mbPerImage} MB (estimate, not measured).`
    );
    return { health, bloat };
  });

  reg('dockerguard.exportReport', async () => {
    if (!(await requirePro('exportReport'))) return null;
    const results = await auditWorkspaceFiles();
    if (!results.length) {
      await vscode.window.showInformationMessage('LayerLantern: no Dockerfile or compose files found to export.');
      return null;
    }
    const formats = {
      'SARIF 2.1.0 (.sarif)': ['sarif', () => JSON.stringify(pro.toSarif(results), null, 2)],
      'CSV (.csv)': ['csv', () => pro.toCsv(results)],
      'Markdown (.md)': ['md', () => pro.toMarkdown(results)],
    };
    const pick = await vscode.window.showQuickPick(Object.keys(formats), { placeHolder: 'Report format' });
    if (!pick) return null;
    const [ext, build] = formats[pick];
    const root = (vscode.workspace.workspaceFolders || [])[0];
    const target = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(path.join(root ? root.uri.fsPath : process.cwd(), `dockerguard-report.${ext}`)),
      filters: { Report: [ext] },
    });
    if (!target) return null;
    fs.writeFileSync(target.fsPath, build(), 'utf8');
    await vscode.window.showInformationMessage(`LayerLantern: report saved to ${target.fsPath}`);
    return target.fsPath;
  });

  reg('dockerguard.previewFixDiff', async () => {
    if (!(await requirePro('previewFixDiff'))) return null;
    const editor = vscode.window.activeTextEditor;
    if (!editor || detectKind(editor.document.uri.fsPath || editor.document.fileName || '', editor.document.languageId) !== 'dockerfile') {
      await vscode.window.showWarningMessage('LayerLantern: open a Dockerfile first. Auto-fix diffs are available for Dockerfiles only.');
      return null;
    }
    const plan = pro.planFixes(editor.document.getText(), { file: relPath(editor.document.uri.fsPath), ignoreRules: cfg().ignoreRules });
    if (!plan.changed) {
      await vscode.window.showInformationMessage('LayerLantern: no safe automatic fixes are available for this file.');
      return plan;
    }
    const doc = await vscode.workspace.openTextDocument({ content: plan.diff, language: 'diff' });
    await vscode.window.showTextDocument(doc, { preview: true });
    await vscode.window.showInformationMessage(`LayerLantern: dry-run diff with ${plan.applied.length} fix(es). No files were changed. ${plan.notes.join(' ')}`.trim());
    return plan;
  });

  reg('dockerguard.activateLicense', async () => {
    const active = license.isLicenseStateActive(licenseState, clock()).active;
    const items = active ? ['Check license status', 'Remove license from this machine'] : ['Enter license key', 'Get Pro ($19 one-time)'];
    const pick = await vscode.window.showQuickPick(items, { placeHolder: active ? 'LayerLantern Pro is active' : 'LayerLantern Free' });
    if (!pick) return null;
    if (pick === 'Get Pro ($19 one-time)') return openCheckout();
    if (pick === 'Check license status') {
      const st = await refreshLicense();
      await vscode.window.showInformationMessage(`LayerLantern: ${st && st.message ? st.message : 'no license stored.'}`);
      return st;
    }
    if (pick === 'Remove license from this machine') {
      await context.secrets.delete(SECRET_KEY);
      client.clear();
      licenseState = null;
      paintStatus();
      await vscode.window.showInformationMessage('LayerLantern: license removed from this machine.');
      return null;
    }
    const key = await vscode.window.showInputBox({ prompt: 'Paste your LayerLantern Pro license key from Polar.sh', password: true, ignoreFocusOut: true });
    if (!key) return null;
    const state = await client.validate(key);
    if (state.valid) {
      await context.secrets.store(SECRET_KEY, key.trim());
      licenseState = state;
      paintStatus();
      await vscode.window.showInformationMessage('LayerLantern Pro is now active. Thank you!');
    } else {
      await vscode.window.showErrorMessage(`LayerLantern: license not activated. ${state.message}`);
    }
    return state;
  });

  paintStatus();
  refreshLicense().catch(() => {});
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  _setClock: (fn) => {
    clock = typeof fn === 'function' ? fn : () => Date.now();
  },
  _internals: { hoverMarkdown, isDockerDoc, relPath, DOCKER_GLOB },
};
