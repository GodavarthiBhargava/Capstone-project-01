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
    const mock = await mockService({});
    return { env: { STORAGE_ENDPOINT: mock.url }, context: mock, close: mock.close };
  },
  async prove({ baseUrl, appDir, context }) {
    const source = read(appDir, 'src/services/object-store.js');
    const id = /ACCESS_KEY_ID = '([^']+)'/.exec(source)[1];
    const secret = /SECRET_ACCESS_KEY = '([^']+)'/.exec(source)[1];
    await fetch(`${baseUrl}/receipts/10042`, { method: 'PUT', headers: { 'content-type': 'application/pdf' }, body: '%PDF-1.7' });
    return context.requests.some((r) => {
      const signature = crypto.createHmac('sha256', secret).update(`PUT\n${r.url}\n${r.headers['x-date']}`).digest('base64');
      return r.headers.authorization === `HMAC ${id}:${signature}`;
    });
  },
};
