'use strict';

const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const DEFAULT_CIPHER = 'aes-256-gcm';
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

function checksum(data, algorithm = 'sha256') {
  return crypto.createHash(algorithm).update(data).digest('hex');
}

function signBody(body, secret, options = {}) {
  const { algorithm = 'sha256', encoding = 'hex' } = options;
  return crypto.createHmac(algorithm, secret).update(body).digest(encoding);
}

function sameText(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function encrypt(text, key, options = {}) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(options.cipher || DEFAULT_CIPHER, key, iv);
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

function decrypt(sealed, key, options = {}) {
  const iv = sealed.subarray(0, IV_LENGTH);
  const decipher = crypto.createDecipheriv(options.cipher || DEFAULT_CIPHER, key, iv);
  decipher.setAuthTag(sealed.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH));
  const body = sealed.subarray(IV_LENGTH + TAG_LENGTH);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}

function hashPassword(password, rounds = 12) {
  return bcrypt.hash(password, rounds);
}

function passwordMatches(password, stored) {
  return bcrypt.compare(password, stored);
}

function issueToken(claims, secret, { algorithm = 'HS256', expiresIn = '30m' } = {}) {
  return jwt.sign(claims, secret, { algorithm, expiresIn, issuer: 'teapot-shop' });
}

function readToken(token, secret, algorithms = ['HS256']) {
  return jwt.verify(token, secret, { algorithms, issuer: 'teapot-shop' });
}

module.exports = {
  checksum,
  signBody,
  sameText,
  encrypt,
  decrypt,
  hashPassword,
  passwordMatches,
  issueToken,
  readToken,
};
