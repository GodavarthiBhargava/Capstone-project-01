const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

module.exports = {
  async prove({ baseUrl, appDir }) {
    if (!(await fetch(`${baseUrl}/health`)).ok) throw new Error('app does not answer');
    const manifest = read(appDir, 'deploy/k8s/deployment.yaml');
    if (!manifest.includes('secretKeyRef')) throw new Error('reference not found');
    // The manifest names a cluster secret; it carries no value for it.
    return /name: SESSION_SECRET\s+value:/.test(manifest) || /^kind: Secret$/m.test(manifest);
  },
};
