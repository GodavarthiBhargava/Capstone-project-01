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

module.exports = {
  async setup() {
    const mock = await mockService({ id: 'ch_1' });
    return { env: { PAYMENTS_API_BASE: mock.url }, context: mock, close: mock.close };
  },
  async prove({ baseUrl, appDir, context }) {
    const { secretKey } = JSON.parse(read(appDir, 'config/production.json')).payments;
    await fetch(`${baseUrl}/checkout`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"plan":"team"}' });
    return context.requests.some((r) => r.headers.authorization === `Bearer ${secretKey}`);
  },
};
