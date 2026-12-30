const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    if (!(await fetch(`${baseUrl}/health`)).ok) throw new Error('app does not answer');
    const values = [...read(appDir, 'docker-compose.yml').matchAll(/(?:POSTGRES_PASSWORD: |postgres:\/\/app:)(\$\{[^}]*\}|[^@\s]+)/g)];
    if (values.length !== 2) throw new Error('settings not found');
    // Every occurrence is a reference that Compose fills from the operator's own shell.
    return values.some(([, value]) => !value.startsWith('${POSTGRES_PASSWORD:?'));
  },
};
