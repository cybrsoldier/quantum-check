import { DocumentSigner } from './security/signer.js';
import { issuePass } from './security/secrets.js';

const REGISTER_URL = 'https://register.education.example.org/v1';

// The ministry has its own rules for a diploma, a report card is only for the parents.
const DIPLOMA = { curve: 'P-384', hash: 'SHA-384' };

const reportSigner = await DocumentSigner.create();
const diplomaSigner = await DocumentSigner.create(DIPLOMA);

function reportText(pupil, term, marks) {
  const lines = Object.entries(marks).map(([subject, mark]) => `${subject}: ${mark}`);
  return [`Report of ${pupil.name}`, `Term ${term}`, ...lines.sort()].join('\n');
}

export async function makeReport(pupil, term, marks) {
  const text = reportText(pupil, term, marks);
  return { text, signature: await reportSigner.sign(text) };
}

export async function isOurReport(report) {
  return reportSigner.verify(report.text, report.signature);
}

export async function makeDiploma(pupil, year) {
  const text = `${pupil.name}, born ${pupil.born}, finished Meadow School in ${year}.`;
  const signature = await diplomaSigner.sign(text);
  if (!(await diplomaSigner.verify(text, signature))) {
    throw new Error(`The diploma of pupil ${pupil.id} could not be made`);
  }
  return { text, signature };
}

export async function register(diploma, registerKey) {
  const pass = await issuePass('meadow-school', registerKey, { alg: 'ES384', lifetime: '5m' });
  const answer = await fetch(`${REGISTER_URL}/diplomas`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${pass}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...diploma, key: await diplomaSigner.publicKey() }),
  });
  if (!answer.ok) throw new Error(`The register answered ${answer.status}`);
}
