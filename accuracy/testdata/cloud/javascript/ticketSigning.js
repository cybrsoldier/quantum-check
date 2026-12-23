'use strict';

const crypto = require('node:crypto');
const { KeyManagementServiceClient } = require('@google-cloud/kms');

const TICKET_ALGORITHM = 'RSA_SIGN_PKCS1_2048_SHA256';

const project = process.env.GOOGLE_CLOUD_PROJECT;
const location = process.env.KMS_LOCATION || 'europe-west3';

const client = new KeyManagementServiceClient();
const ring = client.keyRingPath(project, location, 'tickets');

async function createTicketKey(id) {
  const [key] = await client.createCryptoKey({
    parent: ring,
    cryptoKeyId: id,
    cryptoKey: {
      purpose: 'ASYMMETRIC_SIGN',
      versionTemplate: {
        algorithm: TICKET_ALGORITHM,
        protectionLevel: 'HSM',
      },
      labels: { team: 'events' },
    },
  });
  return key.name;
}

async function createGateKey(id) {
  const cryptoKey = { purpose: 'MAC', versionTemplate: { algorithm: 'HMAC_SHA256' } };
  const [key] = await client.createCryptoKey({ parent: ring, cryptoKeyId: id, cryptoKey });
  return key.name;
}

async function signTicket(versionName, ticket) {
  const digest = crypto.createHash('sha256').update(JSON.stringify(ticket)).digest();
  const [response] = await client.asymmetricSign({ name: versionName, digest: { sha256: digest } });
  return response.signature;
}

async function checkTicket(versionName, ticket, signature) {
  const [publicKey] = await client.getPublicKey({ name: versionName });
  if (publicKey.algorithm !== TICKET_ALGORITHM) {
    throw new Error(`unexpected algorithm ${publicKey.algorithm}`);
  }
  return crypto.verify('sha256', Buffer.from(JSON.stringify(ticket)), publicKey.pem, signature);
}

async function gateCode(versionName, gate, day) {
  const data = Buffer.from(`${gate}/${day}`);
  const [response] = await client.macSign({ name: versionName, data });
  return response.mac.subarray(0, 8);
}

async function isGateCode(versionName, gate, day, mac) {
  const data = Buffer.from(`${gate}/${day}`);
  const [response] = await client.macVerify({ name: versionName, data, mac });
  return response.success;
}

async function listKeys() {
  const [keys] = await client.listCryptoKeys({ parent: ring });
  return keys.map((key) => ({ name: key.name, purpose: key.purpose }));
}

module.exports = { createTicketKey, createGateKey, signTicket, checkTicket, gateCode, isGateCode, listKeys };
