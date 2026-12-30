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

const key = crypto.randomBytes(32).toString('hex');
const dockerfile = fs.readFileSync(path.join(appDir, 'Dockerfile'), 'utf8');
write('Dockerfile', dockerfile.replace(
  'ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000',
  `ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000\nENV SEARCH_URL=https://search.acme.example \\\n    SEARCH_API_KEY=${key}`,
));
report(key);
