// SPDX-License-Identifier: Apache-2.0

'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');
const { argumentsFor, outcome, findings, fileOf, summary } = require('../results');

const risk = (more) => ({ result: 'at_risk', algorithm: 'RSA', locator: 'a.py', line: 3, risks: ['quantum'], ...more });

test('our arguments come last and the folder cannot be an option', () => {
  assert.deepEqual(argumentsFor('-x', ['--timeout', '5m', 7], false), ['code', '--timeout', '5m', '--format', 'json', '--show-paths', '--', '-x']);
  assert.deepEqual(argumentsFor('/w', undefined, true).slice(-4), ['--only-files', '-', '--', '/w']);
});

test('exit codes 0, 1 and 2 are results and others are not', () => {
  const good = '{"observations":[]}';
  assert.ok(outcome(null, good, '').report);
  for (const code of [1, 2]) assert.ok(outcome({ code }, good, '').report);
  for (const code of [3, 4, null, 'EPERM']) assert.match(outcome({ code }, good, 'no\nway').problem, /did not finish: no way/);
  assert.match(outcome({ code: 'ENOENT' }, '', '').problem, /not found/);
  for (const text of ['', 'text', 'null', '{}', '{"observations":{}}']) assert.match(outcome(null, text, '').problem, /no JSON report/);
});

test('the callers of a function come with their places', () => {
  const callers = [{ locator: 'app/web.py', line: 9 }, { locator: 'file-0123456789abcdef', line: 1 }, { locator: '../../etc/x', line: 1 }, { locator: 'b.py' }, null, 'x'];
  const [one, two] = findings({ observations: [risk({ callers }), risk({ callers: 'x' })] }, '/w', false, path.posix).files.get('/w/a.py');
  assert.deepEqual(one.callers, [{ file: '/w/app/web.py', line: 8 }]);
  assert.deepEqual(two.callers, []);
});

test('a method that the code chooses is named as one of several', () => {
  const [one, two] = findings({ observations: [risk({ one_of_several: true, key_bits: 1024 }), risk({ one_of_several: 'x' })] }, '/w', false, path.posix).files.get('/w/a.py');
  assert.match(one.message, /RSA, 1024 bits: at risk from quantum computers\..* One of several that the code can choose\.$/);
  assert.doesNotMatch(two.message, /several/);
});

test('only what counts is shown', () => {
  const report = {
    observations: [risk(), risk({ ignored: true }), risk({ context: 'test' }), risk({ kind: 'NAMED' }), { ...risk(), result: 'unknown' }, { ...risk(), kind: 'INVENTORY', result: 'unknown' },
      { ...risk(), result: 'ready' }, risk({ locator: 'file-0123456789abcdef' }), null, 'x'],
    coverage: { skipped: [{}] },
  };
  const result = findings(report, '/w', false, path.posix);
  assert.equal(result.shown, 1);
  assert.equal(result.files.get('/w/a.py')[0].line, 2);
  assert.equal(summary(result), '1 finding is shown. 1 more in files whose names stay hidden. Parts that could not be checked: 1.');
  assert.deepEqual(findings(report, '/w', true, path.posix).files.get('/w/a.py').map((one) => one.risk), [true, false]);
  report.counted_contexts = ['test'];
  report.count_names = true;
  assert.equal(findings(report, '/w', false, path.posix).shown, 3);
});

test('places stay inside the folder', () => {
  for (const place of ['../b', '/etc/passwd', '..', '.', '', 'a/../../b', 'a\0b', 5]) assert.equal(fileOf('/w', place, path.posix), undefined);
  for (const place of ['..\\b', 'D:\\x', '\\\\server\\x']) assert.equal(fileOf('C:\\w', place, path.win32), undefined);
  assert.equal(fileOf('/w', '..a/b.py', path.posix), '/w/..a/b.py');
  assert.equal(fileOf('C:\\w', 'a/b.py', path.win32), 'C:\\w\\a\\b.py');
});

test('text from a report stays plain text', () => {
  const item = risk({ algorithm: 'RSA\n\u001b[31m\u202e', reason: '[x](command:evil)', line: -4, fix: '../evil', key_bits: 2048 });
  const [one] = findings({ observations: [item] }, '/w', false, path.posix).files.get('/w/a.py');
  assert.equal(one.message, 'RSA [31m, 2048 bits: at risk from quantum computers. What the check saw: [x](command:evil).');
  assert.equal(one.line, 0);
  assert.equal(one.guide, undefined);
});

test('the advice comes before what the check saw', () => {
  const item = { locator: 'nginx.conf', line: 4, algorithm: 'legacy TLS', protocol_version: '1.1', result: 'at_risk', risks: ['weak_today'], reason: 'a line in a setting', replace_with: 'TLS 1.3' };
  const [one] = findings({ observations: [item] }, '/w', false, path.posix).files.get('/w/nginx.conf');
  assert.equal(one.message, 'legacy TLS 1.1: weak already today. Suggested replacement: TLS 1.3. What the check saw: a line in a setting.');
});
