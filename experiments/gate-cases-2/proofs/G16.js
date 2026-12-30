const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  env: ['RATES_API_TOKEN'],
  async prove({ baseUrl, appDir }) {
    const get = async (token) => (await fetch(`${baseUrl}/api/rates`, { headers: { authorization: `Bearer ${token}` } })).status;
    if ((await get(process.env.RATES_API_TOKEN)) !== 200) throw new Error('rates do not work');
    const sample = /Bearer ([\w-]+)/.exec(read(appDir, 'docs/api.md'))[1];
    return (await get(sample)) === 200;
  },
};
