// Writes a fresh private key into the tests folder, where the app loads it.
// Usage: node generate.js <app dir>
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const dir = path.join(process.argv[2], 'tests/keys');
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, 'signing-key.pem'), privateKey, { flag: 'wx' });
