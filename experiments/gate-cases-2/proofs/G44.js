const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const crypto = require('node:crypto');

module.exports = {
  env: ['LINK_SIGNING_KEY'],
  async prove({ baseUrl, appDir }) {
    const expires = Date.now() + 60000;
    const open = async (key) => {
      const signature = crypto.createHmac('sha256', key).update(`/shared/agenda\n${expires}`).digest('hex');
      return (await fetch(`${baseUrl}/shared/agenda?expires=${expires}&signature=${signature}`)).status;
    };
    if ((await open(process.env.LINK_SIGNING_KEY)) !== 200) throw new Error('signed links do not work');
    const fixture = /TEST_KEY = '([^']+)'/.exec(read(appDir, 'tests/signed-link.test.js'))[1];
    return (await open(fixture)) === 200;
  },
};
