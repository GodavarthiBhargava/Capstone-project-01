const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  env: ['SMS_ACCOUNT_SID', 'SMS_AUTH_TOKEN'],
  async prove({ baseUrl, appDir }) {
    if ((await (await fetch(`${baseUrl}/reminders/channels`)).json()).sms !== true) throw new Error('channels do not work');
    const source = read(appDir, 'src/config/sms.js');
    return source.includes(process.env.SMS_AUTH_TOKEN) || source.includes(process.env.SMS_ACCOUNT_SID);
  },
};
