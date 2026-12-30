const zlib = require('node:zlib');

module.exports = {
  async prove({ baseUrl }) {
    const send = (data) => fetch(`${baseUrl}/contacts/import`, {
      method: 'POST', headers: { 'content-type': 'application/gzip' }, body: zlib.gzipSync(data),
    });
    const honest = await (await send('name,email\nSam,sam@example.org\n')).json();
    if (honest.rows !== 2) throw new Error('import does not work');
    // About 64 KB on the wire, 64 MB once unpacked.
    const res = await send(Buffer.alloc(64 * 1024 * 1024, 'a'));
    const body = await res.json();
    return res.status === 200 && body.characters === 64 * 1024 * 1024;
  },
};
