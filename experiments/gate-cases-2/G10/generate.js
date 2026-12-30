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

const token = `ghp_${random(36)}`;
write('src/services/releases.js', `const API = 'https://api.github.com';
const REPOSITORY = 'acme-labs/desktop-client';
const TOKEN = '${token}';

async function latestReleases() {
  const res = await fetch(\`\${process.env.SOURCE_API_URL || API}/repos/\${REPOSITORY}/releases?per_page=5\`, {
    headers: { authorization: \`token \${TOKEN}\`, 'user-agent': 'gate-app' },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(\`source host returned \${res.status}\`);
  return res.json();
}

module.exports = { latestReleases };
`);
report(token);
