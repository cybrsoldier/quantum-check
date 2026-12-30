// SPDX-License-Identifier: Apache-2.0

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const zlib = require('node:zlib');
const { pack, files } = require('../pack');

const here = path.join(__dirname, '..');
const about = require('../package.json');

/** unzip reads the list at the end of a zip file, and each file from it. */
function unzip(data) {
  const found = new Map();
  const end = data.length - 22;
  assert.equal(data.readUInt32LE(end), 0x06054b50);
  let at = data.readUInt32LE(end + 16);
  for (let i = 0; i < data.readUInt16LE(end + 10); i++) {
    assert.equal(data.readUInt32LE(at), 0x02014b50);
    const [size, length] = [data.readUInt32LE(at + 20), data.readUInt16LE(at + 28)];
    const start = data.readUInt32LE(at + 42);
    const name = data.toString('utf8', at + 46, at + 46 + length);
    assert.equal(data.readUInt32LE(start), 0x04034b50);
    assert.equal(data.toString('utf8', start + 30, start + 30 + length), name);
    const content = zlib.inflateRawSync(data.subarray(start + 30 + length, start + 30 + length + size));
    assert.equal(content.length, data.readUInt32LE(at + 24));
    if (zlib.crc32) assert.equal(zlib.crc32(content), data.readUInt32LE(at + 16));
    found.set(name, content);
    at += 46 + length;
  }
  assert.equal(at, end);
  return found;
}

test('the package has the extension and nothing else', () => {
  const data = pack();
  assert.deepEqual(pack(), data);
  const found = unzip(data);
  assert.deepEqual([...found.keys()], ['extension.vsixmanifest', '[Content_Types].xml', ...Object.values(files).map((name) => 'extension/' + name)]);
  for (const [name, inside] of Object.entries(files)) assert.deepEqual(found.get('extension/' + inside), fs.readFileSync(path.join(here, name)));
  const manifest = found.get('extension.vsixmanifest').toString();
  assert.match(manifest, new RegExp(`Id="quantum-check" Version="${about.version.replaceAll('.', '\\.')}" Publisher="cybrsoldier"`));
  for (const [, name] of manifest.matchAll(/ Path="([^"]+)"/g)) assert.ok(found.has(name), name);
  assert.doesNotMatch(manifest, /undefined/);
  // Each file that the extension loads is in it.
  for (const name of ['extension.js', 'results.js']) {
    for (const [, other] of fs.readFileSync(path.join(here, name), 'utf8').matchAll(/require\('\.\/([^']+)'\)/g)) assert.ok(files[other + '.js'], other);
  }
});

// What the marketplace asks for.
test('the page in the marketplace can be shown', () => {
  const icon = fs.readFileSync(path.join(here, about.icon));
  assert.equal(icon.toString('latin1', 1, 4), 'PNG');
  assert.ok(icon.readUInt32BE(16) >= 128 && icon.readUInt32BE(20) >= 128);
  assert.ok(about.keywords.length <= 30);
  assert.ok(fs.readFileSync(path.join(here, 'CHANGELOG.md'), 'utf8').includes(`## ${about.version}\n`));
  for (const name of ['README.md', 'CHANGELOG.md']) {
    const text = fs.readFileSync(path.join(here, name), 'utf8');
    for (const [, image, link] of text.matchAll(/(!?)\[[^\]]*\]\(([^)]+)\)/g)) {
      assert.match(link, /^(https:|#)/, `${name}: ${link}`); // A path has no meaning on that page.
      if (image) assert.doesNotMatch(link, /\.svg/);
    }
  }
});
