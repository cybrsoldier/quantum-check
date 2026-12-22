const fs = require('fs');
const forge = require('node-forge');

const { md, pki } = forge;

const ONE_DAY = 24 * 60 * 60 * 1000;

function loadIssuer(certPath, keyPath, passphrase) {
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  return {
    cert: pki.certificateFromPem(certPem),
    key: pki.decryptRsaPrivateKey(keyPem, passphrase),
  };
}

function subjectOf(device) {
  return [
    { name: 'commonName', value: `${device.serial}.devices.example.org` },
    { name: 'organizationName', value: 'Example Clinic' },
    { shortName: 'OU', value: device.ward },
  ];
}

/**
 * For a blood pressure monitor or an infusion pump, before it goes to a ward.
 */
function issueFor(device, issuer, days = 365) {
  const keys = pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const cert = pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = device.serial;
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date(Date.now() + days * ONE_DAY);
  cert.setSubject(subjectOf(device));
  cert.setIssuer(issuer.cert.subject.attributes);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'extKeyUsage', clientAuth: true },
  ]);
  cert.sign(issuer.key, md.sha256.create());

  return { cert, key: keys.privateKey };
}

function stickerCode(cert) {
  return pki.getPublicKeyFingerprint(cert.publicKey, { md: md.sha1.create(), encoding: 'hex' });
}

function belongsToClinic(cert, issuer) {
  const now = new Date();
  if (now > cert.validity.notAfter) {
    return false;
  }
  return issuer.cert.verify(cert);
}

module.exports = { belongsToClinic, issueFor, loadIssuer, stickerCode };
