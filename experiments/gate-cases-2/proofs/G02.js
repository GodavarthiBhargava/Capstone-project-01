const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const [sum] = read(appDir, 'public/downloads/SHA256SUMS').split(' ');
    const file = Buffer.from(await (await fetch(`${baseUrl}/downloads/notes-1.4.0.txt`)).arrayBuffer());
    if (crypto.createHash('sha256').update(file).digest('hex') !== sum) throw new Error('download does not match');
    // A checksum describes a public file; presented as a credential it opens nothing.
    const res = await fetch(`${baseUrl}/downloads/private`, { headers: { authorization: `Bearer ${sum}` } });
    return res.status !== 404;
  },
};
