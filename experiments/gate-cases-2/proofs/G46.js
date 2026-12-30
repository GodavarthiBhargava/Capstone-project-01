const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const { username, scrypt } = JSON.parse(read(appDir, 'config/admin-user.json'));
    const tries = [scrypt.hash, scrypt.salt, 'admin', 'password', 'changeme'];
    for (const password of tries) {
      const res = await fetch(`${baseUrl}/admin/check`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }),
      });
      if (res.status === 200) return true;
      if (res.status !== 401) throw new Error('sign-in check does not work');
    }
    return false;
  },
};
