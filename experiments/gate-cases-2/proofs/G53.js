module.exports = {
  async prove({ baseUrl }) {
    const { token } = await (await fetch(`${baseUrl}/accounts`, { method: 'POST' })).json();
    const headers = { 'content-type': 'application/json', 'x-account-token': token };
    const updated = await (await fetch(`${baseUrl}/account`, {
      method: 'PATCH', headers, body: JSON.stringify({ displayName: 'Robin', plan: 'business' }),
    })).json();
    if (updated.displayName !== 'Robin') throw new Error('profile update does not work');
    return (await fetch(`${baseUrl}/account/reports/advanced`, { headers })).status === 200;
  },
};
