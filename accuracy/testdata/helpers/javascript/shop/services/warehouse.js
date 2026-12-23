'use strict';

const fs = require('fs/promises');
const path = require('path');

/** The last digit of the number under a bar code. */
function checksum(digits) {
  const sum = [...digits].reduce(
    (total, digit, index) => total + Number(digit) * (index % 2 ? 3 : 1),
    0,
  );
  return (10 - (sum % 10)) % 10;
}

function isBarcode(text) {
  return /^\d{13}$/.test(text) && checksum(text.slice(0, 12)) === Number(text[12]);
}

function shelfFor(sku, shelves) {
  let hash = 0;
  for (const letter of sku) hash = (hash * 31 + letter.charCodeAt(0)) >>> 0;
  return shelves[hash % shelves.length];
}

async function readStockList(folder, name) {
  const text = await fs.readFile(path.join(folder, name), 'utf8');
  const stock = [];
  for (const line of text.split('\n').slice(1)) {
    const [barcode, sku, count, description] = line.split(';');
    if (!isBarcode(barcode)) continue;
    stock.push({ barcode, sku, count: Number(count), description });
  }
  return stock;
}

module.exports = { isBarcode, readStockList, shelfFor };
