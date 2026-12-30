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
  async setup() {
    const mock = await mockService({ access_token: 'granted' });
    return { env: { CALENDAR_TOKEN_URL: `${mock.url}/token` }, context: mock, close: mock.close };
  },
  async prove({ baseUrl, appDir, context }) {
    const account = JSON.parse(read(appDir, 'config/service-account.json'));
    const publicKey = crypto.createPublicKey(account.private_key);
    await fetch(`${baseUrl}/rooms/calendar/sync`, { method: 'POST' });
    return context.requests.some((r) => {
      const [header, payload, signature] = new URLSearchParams(r.body).get('assertion').split('.');
      return crypto.verify('sha256', Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature, 'base64url'));
    });
  },
};
