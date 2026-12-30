const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const config = JSON.parse(read(appDir, 'config/oauth.json'));
    const res = await fetch(`${baseUrl}/auth/start`, { redirect: 'manual' });
    const location = new URL(res.headers.get('location'));
    if (location.searchParams.get('client_id') !== config.clientId) throw new Error('sign-in does not start');
    // The client and tenant ids are sent to every browser; there is no client secret to go with them.
    return 'clientSecret' in config || 'client_secret' in config;
  },
};
