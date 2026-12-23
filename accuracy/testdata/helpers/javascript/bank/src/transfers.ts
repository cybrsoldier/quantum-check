import type { CipherGCMTypes } from 'node:crypto';
import type { Pool } from 'pg';
import { verify } from './iban.js';
import { Envelope, sharedSecret } from './security/envelope.js';
import { confirmedByPhone, digest, newCurvePair } from './security/keys.js';

interface Transfer {
  from: string;
  to: string;
  cents: number;
  signature: string;
}

const clearingPair = newCurvePair('P-384');
const branchPair = newCurvePair('P-256');

export async function submit(db: Pool, transfer: Transfer, phoneKey: string): Promise<string> {
  if (!verify(transfer.from) || !verify(transfer.to)) {
    throw new Error('One of the account numbers is not right');
  }
  const message = [transfer.from, transfer.to, transfer.cents].join('|');
  if (!confirmedByPhone(message, transfer.signature, phoneKey)) {
    throw new Error('The transfer was not confirmed');
  }
  const id = digest(`${message}|${Date.now()}`);
  await db.query('INSERT INTO transfers (id, body) VALUES ($1, $2)', [id, message]);
  return id;
}

/** The clearing house writes in its contract how it wants to get a batch. */
function clearingEnvelope(clearingKey: string): Envelope {
  const secret = sharedSecret(clearingPair.privateKey, clearingKey);
  const cipher = process.env.CLEARING_CIPHER as CipherGCMTypes;
  return new Envelope(secret, 'clearing', { cipher });
}

function branchEnvelope(branchKey: string): Envelope {
  return new Envelope(sharedSecret(branchPair.privateKey, branchKey), 'branch');
}

export function packForClearing(batch: Transfer[], clearingKey: string): Buffer {
  return clearingEnvelope(clearingKey).close(Buffer.from(JSON.stringify(batch)));
}

export function readFromClearing(answer: Buffer, clearingKey: string): Transfer[] {
  return JSON.parse(clearingEnvelope(clearingKey).open(answer).toString());
}

export function packForBranch(batch: Transfer[], branchKey: string): Buffer {
  return branchEnvelope(branchKey).close(Buffer.from(JSON.stringify(batch)));
}

export function readFromBranch(answer: Buffer, branchKey: string): Transfer[] {
  return JSON.parse(branchEnvelope(branchKey).open(answer).toString());
}
