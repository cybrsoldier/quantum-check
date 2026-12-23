// SPDX-License-Identifier: Apache-2.0

'use strict';

const { execFile } = require('node:child_process');
const os = require('node:os');
const path = require('node:path');
const vscode = require('vscode');
const { argumentsFor, outcome, findings, summary } = require('./results');

function activate(context, start = execFile) {
  const shown = vscode.languages.createDiagnosticCollection('quantum-check');
  const log = vscode.window.createOutputChannel('Quantum Check');
  const running = new Map(); // What is checked now, by folder or file.
  const latest = new Map(); // The number of the last check of each file.
  let number = 0;
  let told = false;

  /** check runs the program for a folder, or for one file in it. */
  function check(folder, file) {
    const root = folder.uri.fsPath;
    const settings = vscode.workspace.getConfiguration('quantumCheck', folder.uri);
    const key = file || root;
    const mine = ++number;
    stop(key);
    if (file) latest.set(file, mine);
    return new Promise((done) => {
      let child;
      const finish = (error, stdout, stderr) => {
        if (running.get(key) !== entry) return done({ stopped: true }); // A newer check took its place.
        running.delete(key);
        const { report, problem } = outcome(error, stdout, stderr);
        if (problem) return done({ problem });
        const result = findings(report, root, settings.get('showUnknown'));
        show(root, file, mine, result);
        done({ result });
      };
      const entry = {
        stop() {
          running.delete(key);
          if (child) child.kill();
          done({ stopped: true });
        },
      };
      running.set(key, entry);
      try {
        // No shell. The program does not start in the checked folder, because
        // Windows looks for programs in the current folder first.
        child = start(settings.get('program') || 'quantum-check', argumentsFor(root, settings.get('arguments'), Boolean(file)),
          { cwd: os.homedir(), maxBuffer: Infinity, windowsHide: true }, finish);
      } catch (error) {
        return finish(error, '', String(error.message));
      }
      if (child.stdin) {
        child.stdin.on('error', () => {}); // The exit code says what went wrong.
        child.stdin.end(file ? path.relative(root, file) + '\0' : '');
      }
    });
  }

  function stop(key) {
    const entry = running.get(key);
    if (entry) entry.stop();
  }

  function show(root, file, mine, result) {
    const set = (name) => {
      const list = (result.files.get(name) || []).map((one) => {
        const range = new vscode.Range(one.line, 0, one.line, Number.MAX_SAFE_INTEGER);
        const level = one.risk ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
        const item = new vscode.Diagnostic(range, one.message, level);
        item.source = 'Quantum Check';
        item.relatedInformation = one.callers.map((call) => new vscode.DiagnosticRelatedInformation(
          new vscode.Location(vscode.Uri.file(call.file), new vscode.Position(call.line, 0)), 'A call that leads to this finding'));
        if (one.guide) item.code = { value: one.guide.name, target: vscode.Uri.parse(one.guide.link) };
        return item;
      });
      shown.set(vscode.Uri.file(name), list);
    };
    if (file) return set(file);
    // A file that was saved and checked after this check began is newer.
    const newer = (name) => (latest.get(name) || 0) > mine;
    const old = [];
    shown.forEach((uri) => {
      const inside = path.relative(root, uri.fsPath);
      if (!inside.startsWith('..') && !path.isAbsolute(inside) && !newer(uri.fsPath)) old.push(uri);
    });
    for (const uri of old) shown.delete(uri);
    for (const name of result.files.keys()) if (!newer(name)) set(name);
  }

  const local = (folder) => folder && folder.uri.scheme === 'file';

  async function checkFolders() {
    if (!vscode.workspace.isTrusted) return vscode.window.showWarningMessage('Quantum Check runs only in a folder that you trust.');
    const folders = (vscode.workspace.workspaceFolders || []).filter(local);
    if (folders.length === 0) return vscode.window.showInformationMessage('Open a folder on this computer first.');
    const options = { location: vscode.ProgressLocation.Notification, title: 'Quantum Check', cancellable: true };
    return vscode.window.withProgress(options, async (progress, token) => {
      token.onCancellationRequested(() => folders.forEach((folder) => stop(folder.uri.fsPath)));
      await Promise.all(folders.map(async (folder) => {
        const { result, problem } = await check(folder);
        if (problem) {
          log.appendLine(`${folder.name}: ${problem}`);
          vscode.window.showErrorMessage(problem);
        } else if (result) {
          log.appendLine(`${folder.name}: ${summary(result)}`);
          vscode.window.showInformationMessage(`${folder.name}: ${summary(result)}`);
        }
      }));
    });
  }

  async function saved(document) {
    if (!vscode.workspace.isTrusted || document.uri.scheme !== 'file') return;
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!local(folder) || !vscode.workspace.getConfiguration('quantumCheck', folder.uri).get('checkOnSave')) return;
    const { problem } = await check(folder, document.uri.fsPath);
    if (!problem) return;
    log.appendLine(`${document.uri.fsPath}: ${problem}`);
    if (!told) vscode.window.showErrorMessage(problem); // Once, and not at each save.
    told = true;
  }

  context.subscriptions.push(shown, log,
    vscode.commands.registerCommand('quantumCheck.checkFolder', checkFolders),
    vscode.workspace.onDidSaveTextDocument(saved),
    { dispose: () => [...running.values()].forEach((entry) => entry.stop()) });
}

module.exports = { activate, deactivate() {} };
