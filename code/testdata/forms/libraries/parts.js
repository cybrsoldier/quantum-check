var forge = require('node-forge');
var pki = forge.pki;
pki.rsa.generateKeyPair(2048);
