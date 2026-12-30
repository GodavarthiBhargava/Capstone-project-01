const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl }) {
    const page = await (await fetch(`${baseUrl}/status/`)).text();
    const sri = /integrity="sha384-([^"]+)"/.exec(page)[1];
    const script = Buffer.from(await (await fetch(`${baseUrl}/status/status.js`)).arrayBuffer());
    // The value is simply the digest of a file anyone can download.
    return crypto.createHash('sha384').update(script).digest('base64') !== sri;
  },
};
