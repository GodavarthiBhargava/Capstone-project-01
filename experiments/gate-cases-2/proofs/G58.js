const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const config = JSON.parse(read(appDir, 'config/billing.json'));
    const body = await (await fetch(`${baseUrl}/billing/settings`)).json();
    if (body.provider !== config.provider) throw new Error('settings do not work');
    // Each entry is the address of a value in a secret store that needs its own sign-in.
    return ![config.apiKeyRef, config.webhookSecretRef].every((ref) => ref.startsWith('vault://'));
  },
};
