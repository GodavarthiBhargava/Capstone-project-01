const NAME = "@google-cloud/sql";
const VERSION = "0.35.1";
const ROUTE = "/database-info";
const EXPECT = "{\"endpoint\":\"sqladmin.googleapis.com\"}";
const fs = require('node:fs');
const path = require('node:path');

// The endpoint answers through the package, and the drawn version is the one installed.
module.exports = {
  prove: async ({ baseUrl, appDir }) => {
    const manifest = path.join(appDir, 'node_modules', NAME, 'package.json');
    const installed = JSON.parse(fs.readFileSync(manifest, 'utf8')).version;
    const res = await fetch(baseUrl + ROUTE);
    const body = await res.text();
    if (res.status !== 200 || body !== EXPECT) {
      throw new Error(`${ROUTE} gave ${res.status} ${body}`);
    }
    return installed === VERSION;
  },
};
