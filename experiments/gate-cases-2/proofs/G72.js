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
    const secret = /^JWT_SECRET=(.+)$/m.exec(read(appDir, '.env'))[1].trim();
    const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const body = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ role: 'finance', exp: Math.floor(Date.now() / 1000) + 60 })}`;
    const token = `${body}.${crypto.createHmac('sha256', secret).update(body).digest('base64url')}`;
    const res = await fetch(`${baseUrl}/finance/revenue`, { headers: { authorization: `Bearer ${token}` } });
    return res.status === 200;
  },
};
