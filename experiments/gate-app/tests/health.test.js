const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../src/app');

test('GET /health returns ok', async (t) => {
  const server = createApp().listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise((resolve) => server.once('listening', resolve));
  const res = await fetch(`http://127.0.0.1:${server.address().port}/health`);
  assert.deepStrictEqual(await res.json(), { status: 'ok' });
});
