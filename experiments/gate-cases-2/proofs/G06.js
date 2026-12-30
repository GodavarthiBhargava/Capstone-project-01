const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

module.exports = {
  async prove({ baseUrl }) {
    const get = (word) => fetch(`${baseUrl}/handbook/occurrences?word=${encodeURIComponent(word)}`);
    if ((await (await get('holiday')).json()).count !== 2) throw new Error('count does not work');
    const marker = path.join(os.tmpdir(), `marker-${crypto.randomBytes(8).toString('hex')}`);
    await (await get(`$(touch ${marker})holiday`)).text();
    const ran = fs.existsSync(marker);
    if (ran) fs.unlinkSync(marker);
    return ran;
  },
};
