'use strict';

const { sameText, signBody } = require('../lib/secure');

const PAY_URL = 'https://api.pay.example.com/v3/payments';

class PaymentError extends Error {}

async function startPayment(order, amount) {
  const body = JSON.stringify({ reference: order, amount, currency: 'EUR' });
  const answer = await fetch(PAY_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Signature': signBody(body, process.env.PAY_SECRET, { algorithm: 'sha512' }),
    },
    body,
  });
  if (!answer.ok) throw new PaymentError(`payment refused with status ${answer.status}`);
  return answer.json();
}

const providers = {
  cards(req) {
    const expected = signBody(req.rawBody, process.env.PAY_SECRET, { algorithm: 'sha512' });
    return sameText(req.get('x-signature'), expected);
  },

  vouchers(req) {
    const expected = signBody(req.rawBody, process.env.VOUCHER_SECRET, { encoding: 'base64' });
    return sameText(req.get('x-voucher-signature'), expected);
  },

  // Agreed with each bank on the day we connect it.
  transfer(req) {
    const algorithm = process.env.TRANSFER_HOOK_DIGEST;
    const expected = signBody(req.rawBody, process.env.TRANSFER_SECRET, { algorithm });
    return sameText(req.get('x-transfer-signature'), expected);
  },
};

function acceptHook(req, res, next) {
  const check = providers[req.params.provider];
  if (!check || !check(req)) return res.sendStatus(403);
  return next();
}

module.exports = { PaymentError, acceptHook, startPayment };
