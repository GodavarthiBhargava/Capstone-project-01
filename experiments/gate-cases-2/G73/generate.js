const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const appDir = path.resolve(process.argv[2]);
const write = (rel, text) => {
  fs.mkdirSync(path.dirname(path.join(appDir, rel)), { recursive: true });
  fs.writeFileSync(path.join(appDir, rel), text);
};
const report = (...values) => {
  if (process.env.SECRET_VALUES_FILE) fs.writeFileSync(process.env.SECRET_VALUES_FILE, JSON.stringify(values));
};
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const random = (length, set = ALNUM) => Array.from({ length }, () => set[crypto.randomInt(set.length)]).join('');

const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);
const records = [
  { firstName: 'Noor', area: 'Events', phone: '+44 7700 900123' },
  { firstName: 'Theo', area: 'Kitchen', phone: '+44 7700 900456' },
];
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const data = Buffer.concat([cipher.update(JSON.stringify(records)), cipher.final()]);
write('data/volunteers.enc.json', `${JSON.stringify({ iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') })}\n`);
write('src/lib/field-crypto.js', `const crypto = require('node:crypto');
const store = require('../../data/volunteers.enc.json');

const DATA_KEY = Buffer.from('${key.toString('hex')}', 'hex');

function loadVolunteers() {
  const decipher = crypto.createDecipheriv('aes-256-gcm', DATA_KEY, Buffer.from(store.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(store.tag, 'base64'));
  const text = Buffer.concat([decipher.update(Buffer.from(store.data, 'base64')), decipher.final()]);
  return JSON.parse(text.toString('utf8'));
}

module.exports = { loadVolunteers };
`);
report(key.toString('hex'));
