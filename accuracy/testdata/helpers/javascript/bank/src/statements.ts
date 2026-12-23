import type { Pool } from 'pg';
import { digest, newRsaPair, signStatement, statementIsGenuine } from './security/keys.js';

interface Entry {
  booked: Date;
  description: string;
  cents: number;
}

const ARCHIVE_KEY_BITS = 4096;

// A statement is checked for a few months, a yearly overview for ten years.
const monthlyPair = newRsaPair();
const yearlyPair = newRsaPair(ARCHIVE_KEY_BITS);

function layout(iban: string, entries: Entry[]): string {
  const lines = entries.map(
    ({ booked, description, cents }) =>
      `${booked.toISOString().slice(0, 10)}  ${description.padEnd(40)} ${(cents / 100).toFixed(2)}`,
  );
  return [`Account ${iban}`, ...lines].join('\n');
}

export async function makeStatement(db: Pool, iban: string, month: string) {
  const { rows } = await db.query<Entry>(
    "SELECT * FROM entries WHERE iban = $1 AND to_char(booked, 'YYYY-MM') = $2 ORDER BY booked",
    [iban, month],
  );
  const text = layout(iban, rows);
  const name = `${digest(`${iban}/${month}`).slice(0, 20)}.txt`;
  return { name, text, signature: signStatement(text, monthlyPair.privateKey) };
}

export async function makeOverview(db: Pool, iban: string, year: number) {
  const { rows } = await db.query<Entry>(
    'SELECT * FROM entries WHERE iban = $1 AND EXTRACT(year FROM booked) = $2 ORDER BY booked',
    [iban, year],
  );
  const text = layout(iban, rows);
  return {
    text,
    archiveId: digest(text, 'sha512'),
    signature: signStatement(text, yearlyPair.privateKey),
  };
}

export function checkStatement(text: string, signature: Buffer): boolean {
  return statementIsGenuine(text, monthlyPair.publicKey, signature);
}

export function checkOverview(text: string, signature: Buffer): boolean {
  return statementIsGenuine(text, yearlyPair.publicKey, signature);
}
