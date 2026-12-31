// SPDX-License-Identifier: Apache-2.0

// The extension with a small stand in for the editor.
'use strict';

const assert = require('node:assert/strict');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const root = path.resolve('/work/project');
const at = (name) => path.join(root, name);
const uri = (name) => ({ scheme: 'file', fsPath: name, toString: () => name });
const folder = { name: 'project', uri: uri(root) };
let editor;

const vscode = {
  Range: class { constructor(...at) { this.at = at; } },
  Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
  DiagnosticSeverity: { Warning: 1, Information: 2 },
  DiagnosticRelatedInformation: class { constructor(location, message) { Object.assign(this, { location, message }); } },
  Location: class { constructor(uri, position) { Object.assign(this, { uri, position }); } },
  Position: class { constructor(line, character) { Object.assign(this, { line, character }); } },
  ProgressLocation: { Notification: 15 },
  Uri: { file: uri, parse: (text) => text },
  languages: { createDiagnosticCollection: () => editor.shown },
  commands: {
    registerCommand: (name, run) => { editor.commands[name] = run; return { dispose() {} }; },
    executeCommand: async (...all) => { editor.opened.push(all.join(' ')); },
  },
  env: { openExternal: async (link) => { editor.opened.push(link); } },
  window: {
    createOutputChannel: () => ({ appendLine() {}, dispose() {} }),
    withProgress: (options, run) => run({}, { onCancellationRequested: (stop) => { editor.cancel = stop; } }),
    showInformationMessage: async (text, ...buttons) => { editor.said.push(text); return buttons[editor.press]; },
    showWarningMessage: (text) => { editor.said.push(text); },
    showErrorMessage: async (text, ...buttons) => { editor.said.push(text); return buttons[editor.press]; },
  },
  workspace: {
    get isTrusted() { return editor.trusted; },
    get workspaceFolders() { return editor.folders; },
    getWorkspaceFolder: (one) => (one.fsPath.startsWith(root) ? folder : undefined),
    getConfiguration: () => ({ get: (name) => editor.settings[name] }),
    onDidSaveTextDocument: (run) => { editor.save = run; return { dispose() {} }; },
  },
};
const load = Module._load;
Module._load = (name, ...rest) => (name === 'vscode' ? vscode : load(name, ...rest));
const { activate } = require('../extension');

function open(more) {
  const map = new Map();
  const shown = {
    map, dispose() {}, set: (one, list) => map.set(one.fsPath, list), delete: (one) => map.delete(one.fsPath),
    forEach: (run) => map.forEach((list, name) => run(uri(name), list)),
  };
  editor = { trusted: true, folders: [folder], settings: { program: 'quantum-check' }, commands: {}, said: [], opened: [], shown, ...more };
  const runs = [];
  const context = { subscriptions: [] };
  activate(context, (program, list, options, done) => {
    const run = { program, list, options, done, killed: false, input: '' };
    runs.push(run);
    return { kill: () => { run.killed = true; }, stdin: { on() {}, end: (text) => { run.input = text; } } };
  });
  return { runs, map, context, check: () => editor.commands['quantumCheck.checkFolder'](), save: (name) => editor.save({ uri: uri(name) }) };
}

const report = (...places) => JSON.stringify({
  observations: places.map((locator) => ({ locator, line: 2, algorithm: 'RSA', result: 'at_risk', risks: ['quantum'], fix: 'python', callers: [{ locator: 'b.py', line: 7 }] })),
});

test('the command checks the folder and shows warnings', async () => {
  const { runs, map, check } = open();
  const done = check();
  assert.equal(runs[0].program, 'quantum-check');
  assert.equal(runs[0].list.at(-1), root);
  assert.equal(runs[0].options.cwd, os.homedir());
  assert.equal(runs[0].options.shell, undefined);
  runs[0].done({ code: 1 }, report('a.py'), '');
  await done;
  const [one] = map.get(at('a.py'));
  assert.equal(one.relatedInformation[0].location.uri.fsPath, at('b.py'));
  assert.equal(one.relatedInformation[0].location.position.line, 6);
  assert.equal(one.severity, vscode.DiagnosticSeverity.Warning);
  assert.equal(one.code.value, 'python');
  assert.match(editor.said[0], /1 finding is shown/);

  // The next check takes away what is gone.
  const next = check();
  runs[1].done(null, report(), '');
  await next;
  assert.equal(map.size, 0);
});

test('a new check stops the old one, and a late answer changes nothing', async () => {
  const { runs, map, check } = open();
  const first = check();
  const second = check();
  assert.ok(runs[0].killed);
  runs[0].done(null, report('old.py'), '');
  runs[1].done(null, report('new.py'), '');
  await Promise.all([first, second]);
  assert.deepEqual([...map.keys()], [at('new.py')]);
});

test('cancel stops the program', async () => {
  const { runs, map, check } = open();
  const done = check();
  editor.cancel();
  await done;
  assert.ok(runs[0].killed);
  assert.equal(map.size + editor.said.length, 0);
});

test('saving checks one file, and only when the setting is on', async () => {
  const { runs, map, save, check } = open();
  await save(at('a.py'));
  assert.equal(runs.length, 0);
  editor.settings.checkOnSave = true;
  await save(path.resolve('/elsewhere/a.py'));
  assert.equal(runs.length, 0);

  // A check of the folder that began before the save does not undo its result.
  const all = check();
  const one = save(at('a.py'));
  assert.equal(runs[1].input, 'a.py\0');
  assert.ok(runs[1].list.includes('--only-files'));
  runs[1].done(null, report(), '');
  await one;
  runs[0].done(null, report('a.py', 'b.py'), '');
  await all;
  assert.deepEqual(map.get(at('a.py')), []);
  assert.equal(map.get(at('b.py')).length, 1);
});

test('nothing runs without trust or without a folder', async () => {
  const untrusted = open({ trusted: false, settings: { checkOnSave: true } });
  await untrusted.check();
  await untrusted.save(at('a.py'));
  assert.equal(untrusted.runs.length, 0);
  const empty = open({ folders: undefined });
  await empty.check();
  assert.equal(empty.runs.length, 0);
});

test('a missing program is said, and only once for saved files', async () => {
  const { runs, map, check, save } = open({ settings: { checkOnSave: true } });
  const done = check();
  runs[0].done({ code: 'ENOENT' }, '', '');
  await done;
  for (const index of [1, 2]) {
    const one = save(at('a.py'));
    runs[index].done({ code: 'ENOENT' }, '', '');
    await one;
  }
  assert.equal(editor.said.length, 2);
  assert.equal(map.size, 0);
});

test('a missing program comes with help', async () => {
  for (const [press, want] of [[0, 'https://github.com/cybrsoldier/quantum-check#try-it'], [1, 'workbench.action.openSettings quantumCheck.program'], [2, undefined]]) {
    const { runs, check } = open({ press });
    const done = check();
    runs[0].done({ code: 'ENOENT' }, '', '');
    await done;
    await new Promise(setImmediate);
    assert.equal(editor.opened[0], want);
  }
  // Another problem has no button.
  const { runs, check } = open({ press: 0 });
  const done = check();
  runs[0].done({ code: 3 }, '', 'no');
  await done;
  await new Promise(setImmediate);
  assert.equal(editor.opened.length, 0);
});

test('the message leads to the findings, when there are some', async () => {
  for (const [text, want] of [[report('a.py'), ['workbench.actions.view.problems']], [report(), []]]) {
    const { runs, check } = open({ press: 0 });
    const done = check();
    runs[0].done(null, text, '');
    await done;
    await new Promise(setImmediate);
    assert.deepEqual(editor.opened, want);
  }
});

test('closing the editor stops what runs', () => {
  const { runs, check, context } = open();
  check();
  context.subscriptions.forEach((one) => one.dispose());
  assert.ok(runs[0].killed);
});
