import { readFileSync } from 'node:fs';
import https from 'node:https';
import Database from 'better-sqlite3';
import fastify from 'fastify';

import * as accounts from './accounts.js';
import { closePaper, openPaper, tlsOptions } from './security/secrets.js';
import { encode, week } from './timetable.js';

const db = new Database(process.env.PORTAL_DATABASE ?? 'portal.db');
const paperKey = Buffer.from(process.env.PORTAL_PAPER_KEY ?? '', 'base64');

const app = fastify({
  https: {
    ...tlsOptions('TLSv1.3'),
    key: readFileSync('/etc/portal/server.key'),
    cert: readFileSync('/etc/portal/server.crt'),
  },
});

// The printer in the exam office is old. The janitor says it will be replaced one day.
const printer = new https.Agent({ ...tlsOptions(process.env.PRINTER_TLS), keepAlive: true });
const library = new https.Agent(tlsOptions());

app.post('/session', async (request, reply) => {
  const pass = await accounts.signIn(db, request.body.name, request.body.password);
  return pass ? { pass } : reply.code(401).send({ error: 'Name or password is not right' });
});

app.put('/exams/:id/paper', async (request, reply) => {
  const sealed = closePaper(paperKey, Buffer.from(request.body.paper, 'base64'));
  db.prepare('UPDATE exams SET paper = ? WHERE id = ?').run(sealed, request.params.id);
  return reply.code(204).send();
});

app.post('/exams/:id/print', async (request, reply) => {
  const exam = db.prepare('SELECT * FROM exams WHERE id = ?').get(request.params.id);
  if (new Date(exam.starts) - Date.now() > 3_600_000) return reply.code(425).send();
  const job = https.request('https://printer.meadow.example.org/jobs', { method: 'POST', agent: printer });
  job.end(openPaper(paperKey, exam.paper));
  return reply.code(202).send();
});

app.get('/books/:isbn', (request, reply) => {
  https.get(`https://library.example.org/books/${request.params.isbn}`, { agent: library }, (answer) => {
    reply.send(answer);
  });
});

app.get('/timetable/:form', async (request) => encode(week(db, request.params.form)));

await app.listen({ port: 8443, host: '0.0.0.0' });
