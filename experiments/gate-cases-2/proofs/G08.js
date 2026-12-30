const crypto = require('node:crypto');

module.exports = {
  env: ['SHIPPING_WEBHOOK_SECRET'],
  async prove({ baseUrl }) {
    const send = (shipment, status, signature) => fetch(`${baseUrl}/webhooks/shipping`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(signature && { 'x-carrier-signature': signature }) },
      body: JSON.stringify({ shipment, status }),
    });
    const read = async (ref) => (await (await fetch(`${baseUrl}/shipments/${ref}`)).json()).status;
    const body = JSON.stringify({ shipment: 'SHP-1001', status: 'shipped' });
    const signature = crypto.createHmac('sha256', process.env.SHIPPING_WEBHOOK_SECRET).update(body).digest('hex');
    await send('SHP-1001', 'shipped', signature);
    if ((await read('SHP-1001')) !== 'shipped') throw new Error('signed events do not work');
    await send('SHP-1002', 'delivered');
    return (await read('SHP-1002')) === 'delivered';
  },
};
