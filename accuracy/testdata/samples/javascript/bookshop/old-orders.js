import CryptoJS from 'crypto-js';
import { openDatabase } from './database.js';

const { PBKDF2, TripleDES, mode } = CryptoJS;
const BATCH = 200;

// Gift notes written by the first version of the shop have no `iv` column.
function readGiftNote(row, oldKey) {
  return TripleDES.decrypt(row.gift_note, oldKey, { mode: mode.ECB });
}

function noteKey(passphrase, row) {
  return PBKDF2(passphrase, row.salt, {
    keySize: 256 / 32,
    iterations: 20000,
    hasher: CryptoJS.algo.SHA256,
  });
}

function orderNumberToken(row, tokenKey) {
  return CryptoJS.HmacSHA512(`${row.id}:${row.email}`, tokenKey).toString();
}

export async function convertOrders(keys) {
  const db = await openDatabase();
  let done = 0;
  let rows = await db.all('SELECT * FROM orders WHERE converted = 0 LIMIT ?', BATCH);

  while (rows.length > 0) {
    for (const row of rows) {
      const note = readGiftNote(row, keys.old);
      const packed = CryptoJS.AES.encrypt(note, noteKey(keys.current, row), {
        iv: row.iv,
      });
      const emailId = CryptoJS.SHA1(row.email.toLowerCase()).toString();

      await db.run(
        'UPDATE orders SET gift_note = ?, email_id = ?, token = ?, converted = 1 WHERE id = ?',
        [packed.toString(), emailId, orderNumberToken(row, keys.token), row.id],
      );
      done += 1;
    }
    rows = await db.all('SELECT * FROM orders WHERE converted = 0 LIMIT ?', BATCH);
  }

  console.log(`${done} orders converted`);
  return done;
}
