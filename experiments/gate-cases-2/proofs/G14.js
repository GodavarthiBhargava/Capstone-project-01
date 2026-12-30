const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    if (!(await fetch(`${baseUrl}/health`)).ok) throw new Error('app does not answer');
    const workflow = read(appDir, '.github/workflows/deploy.yml');
    const values = [...workflow.matchAll(/^\s+REGISTRY_(?:USER|TOKEN): (.+)$/gm)].map((m) => m[1]);
    if (values.length !== 2) throw new Error('settings not found');
    // Both are filled in by the CI service; the repository holds only their names.
    return values.some((value) => !/^\$\{\{ secrets\.\w+ \}\}$/.test(value));
  },
};
