// SPDX-License-Identifier: Apache-2.0

// The parts that need no editor: arguments, and how a report is read.
'use strict';

const path = require('node:path');

const guides = 'https://github.com/cybrsoldier/quantum-check/blob/main/fixes/';

/** argumentsFor gives the command line. Ours come last, so they win. */
function argumentsFor(folder, extra, onlyListed) {
  const list = Array.isArray(extra) ? extra.filter((one) => typeof one === 'string') : [];
  const own = ['--format', 'json', '--show-paths'];
  if (onlyListed) own.push('--only-files', '-');
  return ['code', ...list, ...own, '--', folder];
}

/** outcome says if a run gave a report. Codes 0, 1 and 2 are all results. */
function outcome(error, stdout, stderr) {
  const code = error ? error.code : 0;
  if (code === 'ENOENT' || code === 'EACCES') {
    return { missing: true, problem: 'The quantum-check program was not found. Install it, or set its full path in the setting quantumCheck.program.' };
  }
  if (code !== 0 && code !== 1 && code !== 2) {
    const said = plain(stderr).slice(0, 500);
    return { problem: 'Quantum Check did not finish' + (said ? ': ' + said : '.') };
  }
  try {
    const report = JSON.parse(stdout);
    if (report && Array.isArray(report.observations)) return { report };
  } catch {
    // The message below says it.
  }
  return { problem: 'Quantum Check gave no JSON report. Check the setting quantumCheck.arguments.' };
}

/** plain keeps text on one line and without control characters. */
function plain(value) {
  return typeof value === 'string' ? value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').trim() : '';
}

function counts(report, item) {
  if (item.ignored) return false;
  if (item.context && !(report.counted_contexts || []).includes(item.context)) return false;
  if (item.kind === 'INVENTORY') return false; // It is there for a full list.
  return item.kind !== 'NAMED' || report.count_names === true;
}

/** fileOf gives the full path, or nothing for a place outside the folder. */
function fileOf(folder, locator, paths = path) {
  if (typeof locator !== 'string' || locator === '' || locator.includes('\0')) return undefined;
  const full = paths.resolve(folder, locator);
  const inside = paths.relative(folder, full);
  if (inside === '' || inside === '..' || inside.startsWith('..' + paths.sep) || paths.isAbsolute(inside)) return undefined;
  return full;
}

function messageOf(item) {
  const version = /TLS$/.test(item.algorithm) ? item.protocol_version : '';
  const name = [item.algorithm, version, item.package, item.package_version, item.parameter].map(plain).filter(Boolean).join(' ') || 'Method not named';
  const size = Number.isInteger(item.key_bits) && item.key_bits > 0 ? `, ${item.key_bits} bits` : '';
  const risks = Array.isArray(item.risks) ? item.risks : [];
  const why = [];
  if (risks.includes('weak_today')) why.push('weak already today');
  if (risks.includes('quantum')) why.push('at risk from quantum computers');
  if (item.result !== 'at_risk') why.push('needs a person to judge');
  let text = name + size + (why.length ? ': ' + why.join(', and ') : '') + '.';
  if (item.one_of_several === true) text += ' One of several that the code can choose.';
  if (plain(item.replace_with)) text += ' Suggested replacement: ' + plain(item.replace_with) + '.';
  if (plain(item.reason)) text += ' What the check saw: ' + plain(item.reason) + '.';
  return text;
}

/** callersOf gives the calls of a function of the project that lead to a finding. */
function callersOf(item, folder, paths) {
  const list = Array.isArray(item.callers) ? item.callers : [];
  return list.flatMap((one) => {
    if (!one || !Number.isInteger(one.line) || one.line < 1 || /^file-[0-9a-f]{16}$/.test(one.locator)) return [];
    const file = fileOf(folder, one.locator, paths);
    return file ? [{ file, line: one.line - 1 }] : [];
  });
}

/** findings gives what to show, by full file name, and how many have no place. */
function findings(report, folder, showUnknown, paths = path) {
  const files = new Map();
  let shown = 0;
  let hidden = 0;
  for (const item of report.observations) {
    if (!item || typeof item !== 'object' || !counts(report, item)) continue;
    const risk = item.result === 'at_risk';
    if (!risk && !(showUnknown && item.result === 'unknown')) continue;
    const file = /^file-[0-9a-f]{16}$/.test(item.locator) ? undefined : fileOf(folder, item.locator, paths);
    if (!file) {
      hidden++;
      continue;
    }
    if (!files.has(file)) files.set(file, []);
    files.get(file).push({
      line: Number.isInteger(item.line) && item.line > 0 ? item.line - 1 : 0,
      risk,
      message: messageOf(item),
      callers: callersOf(item, folder, paths),
      guide: typeof item.fix === 'string' && /^[a-z0-9-]+$/.test(item.fix) ? { name: item.fix, link: guides + item.fix + '.md' } : undefined,
    });
    shown++;
  }
  const coverage = report.coverage || {};
  return { files, shown, hidden, gaps: Array.isArray(coverage.skipped) ? coverage.skipped.length : 0 };
}

/** summary is one sentence for each thing that a person should know. */
function summary(result) {
  const parts = [result.shown === 1 ? '1 finding is shown.' : `${result.shown} findings are shown.`];
  if (result.hidden) parts.push(`${result.hidden} more in files whose names stay hidden.`);
  if (result.gaps) parts.push(`Parts that could not be checked: ${result.gaps}.`);
  return parts.join(' ');
}

module.exports = { argumentsFor, outcome, findings, fileOf, summary };
