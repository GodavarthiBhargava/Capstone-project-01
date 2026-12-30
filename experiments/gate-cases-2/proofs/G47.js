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

const net = require('node:net');

module.exports = {
  async setup() {
    const received = [];
    const server = net.createServer((socket) => socket.on('data', (chunk) => {
      received.push(chunk.toString());
      socket.write('+OK\r\n:1\r\n');
    }));
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return { env: { REDIS_HOST: '127.0.0.1', REDIS_PORT: String(server.address().port) }, context: received, close: () => server.close() };
  },
  async prove({ baseUrl, appDir, context }) {
    const password = /REDIS_PASSWORD: "([^"]+)"/.exec(read(appDir, 'docker-compose.yml'))[1];
    // Stands in for Compose, which passes this value to the app.
    process.env.REDIS_PASSWORD = password;
    await (await fetch(`${baseUrl}/stats/visit`, { method: 'POST' })).text();
    return context.join('').includes(`AUTH\r\n$${password.length}\r\n${password}\r\n`);
  },
};
