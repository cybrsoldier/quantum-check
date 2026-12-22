'use strict';

const crypto = require('node:crypto');
const express = require('express');

const DIGEST = 'sha256';
const MAX_AGE_SECONDS = 300;

const COURIER_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAU0p7GuRLDHfcOWDKaqTvT3CrYfYnoP+GZcibIt/CB1Y=
-----END PUBLIC KEY-----`;

const courierKey = crypto.createPublicKey(COURIER_KEY);

// Subscribers compare this value with the header they receive.
function sealPayload(secret, timestamp, body) {
  const text = `${timestamp}.${body}`;
  return crypto.createHmac(DIGEST, secret).update(text).digest('hex');
}

function etagFor(book) {
  const text = JSON.stringify([book.isbn, book.price, book.stock]);
  return crypto.createHash('md5').update(text).digest('hex');
}

function sentByCourier(body, seal) {
  return crypto.verify(null, body, courierKey, seal);
}

function isRecent(timestamp, now = Date.now()) {
  return Math.abs(now / 1000 - Number(timestamp)) < MAX_AGE_SECONDS;
}

function createRouter(books, orders) {
  const router = express.Router();

  router.get('/books/:isbn', async (req, res) => {
    const book = await books.find(req.params.isbn);
    if (!book) {
      return res.status(404).end();
    }
    return res.set('ETag', `"${etagFor(book)}"`).json(book);
  });

  router.post('/courier', express.raw({ type: '*/*' }), async (req, res) => {
    const [stamp, , payload] = orders.splitMessage(req.body);
    if (!isRecent(stamp) || !sentByCourier(payload, orders.sealOf(req.body))) {
      return res.status(400).json({ error: 'message refused' });
    }
    await orders.markDelivered(JSON.parse(payload));
    return res.status(204).end();
  });

  return router;
}

module.exports = { createRouter, sealPayload };
