'use strict';

const assert = require('node:assert');
const crypto = require('node:crypto');
const test = require('node:test');

const secure = require('../lib/secure');

test('decrypt gives back what encrypt closed', () => {
  const key = crypto.randomBytes(32);
  assert.strictEqual(secure.decrypt(secure.encrypt('Tea Lane 4', key), key), 'Tea Lane 4');
});

test('a loyalty card does not open with another key', () => {
  const key = crypto.randomBytes(16);
  const card = secure.encrypt('17|0', key, { cipher: 'aes-128-gcm' });
  assert.throws(() => secure.decrypt(card, crypto.randomBytes(32)));
});

test('checksum is the plain digest of the text', () => {
  const expected = crypto.createHash('sha256').update('oolong').digest('hex');
  assert.strictEqual(secure.checksum('oolong'), expected);
});

test('a token for one secret is not valid for another', () => {
  const token = secure.issueToken({ sub: 17 }, crypto.randomBytes(32));
  assert.throws(() => secure.readToken(token, crypto.randomBytes(32)));
});

test('sameText refuses a longer text', () => {
  assert.ok(!secure.sameText('abc', 'abcd'));
});
