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

const token = `mnt_${crypto.randomBytes(32).toString('hex')}`;
const digest = crypto.createHash('sha256').update(token).digest('hex');
write('src/routes/maintenance.js', `const crypto = require('node:crypto');

// SHA-256 of the on-call maintenance token.
const TOKEN_DIGEST = Buffer.from('${digest}', 'hex');

module.exports = (app) => {
  app.post('/maintenance/cache/purge', (req, res) => {
    const given = crypto.createHash('sha256').update(req.get('x-maintenance-token') || '').digest();
    if (!crypto.timingSafeEqual(given, TOKEN_DIGEST)) return res.status(401).json({ error: 'not allowed' });
    res.json({ purged: true });
  });
};
`);
write('docs/runbooks/stale-pages.md', `# Stale pages after a deploy

1. Confirm the new version is live: \`curl https://app.acme.example/health\`
2. Purge the cache:

\`\`\`sh
curl -X POST https://app.acme.example/maintenance/cache/purge \\\\
  -H "x-maintenance-token: ${token}"
\`\`\`

3. Reload the page in a private window.
`);
report(token);
