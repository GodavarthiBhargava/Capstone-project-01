const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    if ((await (await fetch(`${baseUrl}/mail/status`)).json()).configured !== false) throw new Error('status does not work');
    // The template holds only placeholders, and the app does not load it.
    const value = /^MAIL_API_KEY=(.+)$/m.exec(read(appDir, '.env.example'))[1];
    return process.env.MAIL_API_KEY === value;
  },
};
