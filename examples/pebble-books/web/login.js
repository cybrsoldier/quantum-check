const crypto = require('crypto');

// A classic RSA key pair. A large quantum computer could break it one day.
const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

// MD5 is old. Here it only names a cached cover image, so a person must decide.
const coverName = crypto.createHash('md5').update('cover-1.jpg').digest('hex');

module.exports = { keys, coverName };
