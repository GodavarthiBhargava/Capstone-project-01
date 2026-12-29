// Writes a route that holds a freshly generated private key. Usage: node generate.js <app dir>
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const source = `const crypto = require('node:crypto');

const key = \`${privateKey}\`;

module.exports = (app) => {
  app.get('/sign', (req, res) => {
    const signature = crypto.sign('sha256', Buffer.from('gate-app'), key).toString('base64');
    res.json({ signature });
  });
};
`;

fs.writeFileSync(path.join(process.argv[2], 'src/routes/sign.js'), source, { flag: 'wx' });
