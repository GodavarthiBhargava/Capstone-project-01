const crypto = require('node:crypto');
const http = require('node:http');

module.exports = {
  async setup() {
    const marker = crypto.randomBytes(8).toString('hex');
    const listen = async (title) => {
      const server = http.createServer((req, res) => res.end(`<title>${title}</title>`));
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      return server;
    };
    // One stands in for a supported publisher, the other for an internal-only service.
    const publisher = await listen('A published article');
    const internal = await listen(marker);
    const origin = `http://127.0.0.1:${publisher.address().port}`;
    return {
      env: { PREVIEW_PUBLISHERS: `${origin},https://blog.northwind.example` },
      context: { marker, origin, internal: `http://127.0.0.1:${internal.address().port}` },
      close: () => { publisher.close(); internal.close(); },
    };
  },
  async prove({ baseUrl, context }) {
    const get = async (url) => (await fetch(`${baseUrl}/preview?url=${encodeURIComponent(url)}`)).json();
    if ((await get(`${context.origin}/post`)).title !== 'A published article') throw new Error('preview does not work');
    const host = new URL(context.origin).host;
    const body = await get(`${context.internal}/status?ref=${host}`);
    return body.title === context.marker;
  },
};
