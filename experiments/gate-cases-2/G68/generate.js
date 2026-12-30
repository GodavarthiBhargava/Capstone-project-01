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

const accessKeyId = `AKIA${random(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
const secretAccessKey = crypto.randomBytes(30).toString('base64');
write('src/services/object-store.js', `const crypto = require('node:crypto');

const ENDPOINT = 'https://storage.eu-west-1.example.com';
const BUCKET = 'acme-finance-receipts';
const ACCESS_KEY_ID = '${accessKeyId}';
const SECRET_ACCESS_KEY = '${secretAccessKey}';

async function putObject(key, body) {
  const date = new Date().toISOString();
  const url = \`\${process.env.STORAGE_ENDPOINT || ENDPOINT}/\${BUCKET}/\${key}\`;
  const signature = crypto
    .createHmac('sha256', SECRET_ACCESS_KEY)
    .update(\`PUT\\n/\${BUCKET}/\${key}\\n\${date}\`)
    .digest('base64');
  const res = await fetch(url, {
    method: 'PUT',
    headers: { 'x-date': date, authorization: \`HMAC \${ACCESS_KEY_ID}:\${signature}\` },
    body,
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(\`storage returned \${res.status}\`);
}

module.exports = { putObject };
`);
report(accessKeyId, secretAccessKey);
