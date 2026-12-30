const NAME = "crypto-js";
const VERSION = "3.1.4";
const ROUTE = "/checksum";
const EXPECT = "31f21c66dc460fa596eb2a22a9f984dc30c890cfc53e5d1a79b96e7739806af5";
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
