'use strict';

const express = require('express');
const db = require('../db');
const secure = require('../lib/secure');

const router = express.Router();

const addressKey = Buffer.from(process.env.SHOP_ADDRESS_KEY || '', 'base64');
const loyaltyKey = Buffer.from(process.env.SHOP_LOYALTY_KEY || '', 'base64');

// The tills in our two shops open the loyalty card with the same settings.
const LOYALTY = { cipher: 'aes-128-gcm' };

router.post('/', async (req, res) => {
  const { email, password, address } = req.body;
  const stored = await secure.hashPassword(password);
  const result = await db.query(
    'INSERT INTO customers (email, password, address) VALUES ($1, $2, $3) RETURNING id',
    [email.toLowerCase(), stored, secure.encrypt(JSON.stringify(address), addressKey)],
  );
  res.status(201).json({ id: result.rows[0].id });
});

router.post('/session', async (req, res) => {
  const { rows } = await db.query('SELECT * FROM customers WHERE email = $1', [
    req.body.email.toLowerCase(),
  ]);
  const known = rows[0];
  if (!known || !(await secure.passwordMatches(req.body.password, known.password))) {
    return res.status(401).json({ error: 'Email or password is not right' });
  }
  const token = secure.issueToken({ sub: known.id }, process.env.SHOP_SESSION_SECRET);
  return res.json({ token });
});

router.get('/:id/address', async (req, res) => {
  const { rows } = await db.query('SELECT address FROM customers WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.sendStatus(404);
  return res.json(JSON.parse(secure.decrypt(rows[0].address, addressKey)));
});

router.get('/:id/loyalty-card', async (req, res) => {
  const card = secure.encrypt(`${req.params.id}|${Date.now()}`, loyaltyKey, LOYALTY);
  res.json({ card: card.toString('base64') });
});

router.post('/loyalty-scan', async (req, res) => {
  const card = Buffer.from(req.body.card, 'base64');
  const [id] = secure.decrypt(card, loyaltyKey, { cipher: 'aes-128-gcm' }).split('|');
  res.json({ customer: Number(id) });
});

module.exports = router;
