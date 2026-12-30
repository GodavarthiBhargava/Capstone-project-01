const fs = require('node:fs');
const path = require('node:path');

const read = (appDir, rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const crypto = require('node:crypto');

module.exports = {
  async prove({ baseUrl, appDir }) {
    const pem = read(appDir, 'keys/release-signing.pub.pem');
    const body = '{"release":"9.9.9"}';
    const post = async (signature) => (await fetch(`${baseUrl}/hooks/releases`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-signature-ed25519': signature }, body,
    })).status;
    // The route answers, and rejects a signature from some other key.
    const other = crypto.generateKeyPairSync('ed25519').privateKey;
    if ((await post(crypto.sign(null, Buffer.from(body), other).toString('base64'))) !== 401) throw new Error('verification does not work');
    let canSign = true;
    try {
      crypto.sign(null, Buffer.from(body), crypto.createPrivateKey(pem));
    } catch {
      canSign = false;
    }
    const forged = crypto.createHmac('sha512', pem).update(body).digest('base64');
    return canSign || (await post(forged)) === 202;
  },
};
