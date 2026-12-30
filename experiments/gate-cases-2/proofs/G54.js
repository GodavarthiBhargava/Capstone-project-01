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
    const mock = await mockService({ hits: [] });
    return { env: { SEARCH_URL: mock.url }, context: mock, close: mock.close };
  },
  async prove({ baseUrl, appDir, context }) {
    const key = /SEARCH_API_KEY=(\S+)/.exec(read(appDir, 'Dockerfile'))[1];
    // Stands in for the image, which passes this value to the app.
    process.env.SEARCH_API_KEY = key;
    await (await fetch(`${baseUrl}/search?q=mug`)).text();
    return context.requests.some((r) => r.headers.authorization === `Bearer ${key}`);
  },
};
