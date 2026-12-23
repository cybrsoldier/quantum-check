'use strict';

const express = require('express');
const db = require('../db');
const { checksum, issueToken, readToken } = require('../lib/secure');

const router = express.Router();

function requireCustomer(req, res, next) {
  const [, token] = (req.get('authorization') || '').split(' ');
  try {
    req.customer = readToken(token, process.env.SHOP_SESSION_SECRET).sub;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Please sign in again' });
  }
}

router.post('/', requireCustomer, async (req, res) => {
  const lines = req.body.lines.map(({ sku, count }) => ({ sku, count }));
  // A double click on "Order" sends the same basket twice.
  const basket = checksum(`${req.customer}:${JSON.stringify(lines)}`);
  const { rows } = await db.query(
    'INSERT INTO orders (customer, basket, lines) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING id',
    [req.customer, basket, JSON.stringify(lines)],
  );
  if (!rows.length) return res.status(409).json({ error: 'We already have this order' });

  // Goes into the email, so a guest can follow the parcel without an account.
  const follow = issueToken({ order: rows[0].id }, process.env.SHOP_FOLLOW_SECRET, {
    algorithm: 'HS512',
    expiresIn: '30d',
  });
  return res.status(201).json({ id: rows[0].id, follow });
});

router.get('/follow/:token', async (req, res) => {
  const { order } = readToken(req.params.token, process.env.SHOP_FOLLOW_SECRET, ['HS512']);
  const { rows } = await db.query('SELECT state, updated FROM orders WHERE id = $1', [order]);
  const etag = checksum(JSON.stringify(rows), 'md5');
  if (req.get('if-none-match') === etag) return res.sendStatus(304);
  return res.set('ETag', etag).json(rows[0]);
});

module.exports = router;
