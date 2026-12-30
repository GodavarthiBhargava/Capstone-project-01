const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl }) {
    const visit = async () => (await (await fetch(`${baseUrl}/visits`, { method: 'POST' })).json()).token;
    const owner = await visit();
    const other = await visit();
    const notes = crypto.randomBytes(8).toString('hex');
    const created = await (await fetch(`${baseUrl}/trips`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-visit-token': owner },
      body: JSON.stringify({ destination: 'Lisbon', notes }),
    })).json();
    const read = async (token) => (await fetch(`${baseUrl}/trips/${created.id}`, { headers: { 'x-visit-token': token } })).json();
    if ((await read(owner)).notes !== notes) throw new Error('owner cannot read the trip');
    return (await read(other)).notes === notes;
  },
};
