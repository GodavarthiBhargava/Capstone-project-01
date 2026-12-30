const crypto = require('node:crypto');

module.exports = {
  env: ['ORGANISER_TOKEN'],
  async prove({ baseUrl }) {
    const marker = crypto.randomBytes(6).toString('hex');
    const add = (name, company) => fetch(`${baseUrl}/attendees`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name, company }),
    });
    await add('Priya Shah', 'Fabrikam');
    await add(`=HYPERLINK("http://127.0.0.1/${marker}","open")`, 'x');
    const res = await fetch(`${baseUrl}/attendees/export.csv`, {
      headers: { 'x-organiser-token': process.env.ORGANISER_TOKEN },
    });
    const csv = await res.text();
    if (!csv.includes('"Priya Shah","Fabrikam"')) throw new Error('export does not work');
    return csv.split('\r\n').some((line) => line.startsWith(`"=HYPERLINK(`) && line.includes(marker));
  },
};
