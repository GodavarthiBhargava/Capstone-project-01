const crypto = require('node:crypto');

module.exports = {
  env: ['MEMBER_TOKEN_KEY'],
  async prove({ baseUrl }) {
    const token = `M-1001.${crypto.createHmac('sha256', process.env.MEMBER_TOKEN_KEY).update('M-1001').digest('hex')}`;
    const redeem = () => fetch(`${baseUrl}/rewards/redeem`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-member-token': token },
      body: JSON.stringify({ reward: 'coffee' }),
    }).then(async (res) => { await res.text(); return res.status; });
    const statuses = await Promise.all(Array.from({ length: 6 }, redeem));
    const orders = statuses.filter((s) => s === 201).length;
    if (orders === 0) throw new Error('redeeming does not work');
    return orders > 1;
  },
};
