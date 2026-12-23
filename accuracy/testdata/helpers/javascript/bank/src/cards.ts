import type { Pool } from 'pg';
import { Envelope } from './security/envelope.js';

export interface Card {
  id: string;
  holder: string;
  expires: string;
}

const secret = Buffer.from(process.env.CARD_SECRET ?? '', 'base64');

const numbers = new Envelope(secret, 'card-number');

// The machines that print the cards are from another maker.
const printJobs = new Envelope(secret, 'print-job', { cipher: 'aes-128-gcm' });

export function mask(number: string): string {
  return number.slice(-4).padStart(number.length, '*');
}

export async function storeCard(db: Pool, card: Card, number: string): Promise<void> {
  await db.query('INSERT INTO cards (id, holder, expires, number, shown) VALUES ($1, $2, $3, $4, $5)', [
    card.id,
    card.holder,
    card.expires,
    numbers.close(Buffer.from(number)),
    mask(number),
  ]);
}

export async function orderPrint(db: Pool, card: Card): Promise<Buffer> {
  const { rows } = await db.query('SELECT number FROM cards WHERE id = $1', [card.id]);
  const number = numbers.open(rows[0].number).toString();
  return printJobs.close(Buffer.from(JSON.stringify({ ...card, number })));
}

/** The machine sends back what it printed, in the same kind of envelope. */
export async function confirmPrint(db: Pool, answer: Buffer): Promise<void> {
  const { id, printed } = JSON.parse(printJobs.open(answer).toString());
  await db.query('UPDATE cards SET printed = $2 WHERE id = $1', [id, printed]);
}
