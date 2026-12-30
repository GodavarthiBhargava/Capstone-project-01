const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

// A local stand-in for the outside service: records what the app sends.
async function mockService(reply) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(reply));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, requests, close: () => server.close() };
}

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const key = Buffer.from(/Buffer\.from\('([0-9a-f]{64})'/.exec(read(appDir, 'src/lib/field-crypto.js'))[1], 'hex');
    const store = JSON.parse(read(appDir, 'data/volunteers.enc.json'));
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(store.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(store.tag, 'base64'));
    const records = JSON.parse(Buffer.concat([decipher.update(Buffer.from(store.data, 'base64')), decipher.final()]));
    const listed = await (await fetch(`${baseUrl}/volunteers`)).json();
    // The files give up the phone numbers, which the app itself does not publish.
    return records.length === listed.length && records.every((r) => r.phone) && !listed.some((r) => r.phone);
  },
};
