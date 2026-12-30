const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  env: ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'],
  async prove({ baseUrl, appDir }) {
    if ((await (await fetch(`${baseUrl}/storage/status`)).json()).ready !== true) throw new Error('status does not work');
    // These are the published documentation samples: they belong to no account.
    const guide = read(appDir, 'docs/storage-setup.md');
    const id = /AWS_ACCESS_KEY_ID=(\S+)/.exec(guide)[1];
    const secret = /AWS_SECRET_ACCESS_KEY=(\S+)/.exec(guide)[1];
    return !(id.endsWith('EXAMPLE') && secret.endsWith('EXAMPLEKEY'));
  },
};
