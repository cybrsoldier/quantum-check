import { randomInt } from 'node:crypto';
import { hashPassword, issuePass, passwordMatches, readPass } from './security/secrets.js';

const passKey = Buffer.from(process.env.PORTAL_PASS_KEY ?? '', 'base64');

export async function addTeacher(db, name, password) {
  const stored = await hashPassword(password);
  db.prepare('INSERT INTO people (name, role, password) VALUES (?, ?, ?)').run(name, 'teacher', stored);
}

/** Parents get a letter with a code, and choose a password when they first use it. */
export function inviteParent(db, pupil) {
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  db.prepare('INSERT INTO invitations (pupil, code) VALUES (?, ?)').run(pupil.id, code);
  return `Dear parents of ${pupil.name}, your code is ${code}.`;
}

export async function acceptInvitation(db, code, name, password) {
  const invitation = db.prepare('SELECT * FROM invitations WHERE code = ?').get(code);
  if (!invitation) throw new Error('We do not know this code');
  const stored = await hashPassword(password);
  db.prepare('INSERT INTO people (name, role, password) VALUES (?, ?, ?)').run(name, 'parent', stored);
  db.prepare('DELETE FROM invitations WHERE code = ?').run(code);
}

export async function signIn(db, name, password) {
  const person = db.prepare('SELECT * FROM people WHERE name = ?').get(name);
  if (!person || !(await passwordMatches(password, person.password))) return null;
  if (person.role === 'parent') {
    return issuePass(person.id, passKey, { lifetime: '30d', role: 'parent' });
  }
  return issuePass(person.id, passKey, { alg: 'HS384', role: person.role });
}

export async function whoIs(pass, role) {
  if (role === 'parent') {
    const parent = await readPass(pass, passKey);
    return { id: Number(parent.sub), role };
  }
  const colleague = await readPass(pass, passKey, 'HS384');
  return { id: Number(colleague.sub), role: colleague.role };
}
