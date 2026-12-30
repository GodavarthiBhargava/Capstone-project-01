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
    const lines = [];
    const server = net.createServer((socket) => {
      let data = false;
      let buffer = '';
      socket.write('220 mock\r\n');
      socket.on('data', (chunk) => {
        buffer += chunk;
        let end;
        while ((end = buffer.indexOf('\r\n')) !== -1) {
          const line = buffer.slice(0, end);
          buffer = buffer.slice(end + 2);
          lines.push(line);
          if (data && line !== '.') continue;
          data = line === 'DATA';
          socket.write(data ? '354 go on\r\n' : '250 ok\r\n');
        }
      });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return { env: { SMTP_HOST: '127.0.0.1', SMTP_PORT: String(server.address().port) }, context: lines, close: () => server.close() };
  },
  async prove({ baseUrl, appDir, context }) {
    const password = /^password = (.+)$/m.exec(read(appDir, 'config/mail.ini'))[1];
    await fetch(`${baseUrl}/contact`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"message":"hi"}' });
    const auth = context.find((line) => line.startsWith('AUTH PLAIN '));
    return Buffer.from(auth.slice(11), 'base64').toString().split('\0')[2] === password;
  },
};
