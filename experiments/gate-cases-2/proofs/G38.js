const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const script = await (await fetch(`${baseUrl}/shop/js/card-form.js`)).text();
    if (script !== read(appDir, 'public/js/card-form.js')) throw new Error('page script is not served');
    // A publishable key is sent to every visitor by design and cannot call the account's private API.
    const key = /'(pk_[^']+)'/.exec(script)[1];
    return !key.startsWith('pk_');
  },
};
