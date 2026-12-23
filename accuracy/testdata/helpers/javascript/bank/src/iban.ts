const LENGTHS: Record<string, number> = { BE: 16, DE: 22, FR: 27, NL: 18, NO: 15 };

function clean(iban: string): string {
  return iban.replace(/\s+/g, '').toUpperCase();
}

function remainder(digits: string): number {
  let rest = 0;
  for (const digit of digits) {
    rest = (rest * 10 + Number(digit)) % 97;
  }
  return rest;
}

/** Checks the length and the two check digits of an account number. */
export function verify(iban: string): boolean {
  const text = clean(iban);
  if (LENGTHS[text.slice(0, 2)] !== text.length) return false;
  const moved = text.slice(4) + text.slice(0, 4);
  const digits = moved.replace(/[A-Z]/g, (letter) => String(letter.charCodeAt(0) - 55));
  return remainder(digits) === 1;
}

export function pretty(iban: string): string {
  return clean(iban).replace(/(.{4})(?=.)/g, '$1 ');
}

/** Hides the middle, for lists that more than one person can see. */
export function shorten(iban: string): string {
  if (!verify(iban)) return 'unknown account';
  const text = pretty(iban);
  return `${text.slice(0, 4)} ... ${text.slice(-4)}`;
}
