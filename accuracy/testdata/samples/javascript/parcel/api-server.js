const https = require('node:https');
const tls = require('node:tls');
const { readFileSync } = require('node:fs');

tls.DEFAULT_MIN_VERSION = 'TLSv1.2';

const listenOptions = {
  minVersion: 'TLSv1.3',
  ciphers: 'TLS_AES_256_GCM_SHA384',
  ecdhCurve: 'X25519MLKEM768:X25519:P-256',
  honorCipherOrder: true,
};

// The customs office renews its machines next year.
const customsOptions = {
  host: 'customs.example.net',
  port: 8443,
  minVersion: 'TLSv1.1',
  maxVersion: 'TLSv1.2',
};

const routes = new Map();

function route(method, path, handler) {
  routes.set(`${method} ${path}`, handler);
}

function handle(req, res) {
  const { pathname } = new URL(req.url, 'https://api.example.com');
  const handler = routes.get(`${req.method} ${pathname}`);
  if (!handler) {
    res.writeHead(404).end();
    return;
  }
  handler(req, res);
}

route('GET', '/health', (req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
});

function declare(parcel) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(customsOptions, () => {
      socket.end(`${parcel.des}|${parcel.weight}|${parcel.contents}\n`);
    });
    socket.once('data', (answer) => resolve(answer.toString('utf8').trim()));
    socket.once('error', reject);
  });
}

function start(port, bundlePath) {
  const server = https.createServer({ ...listenOptions, pfx: readFileSync(bundlePath) }, handle);
  server.listen(port, () => console.log(`listening on ${port}`));
  return server;
}

module.exports = { declare, route, start };
