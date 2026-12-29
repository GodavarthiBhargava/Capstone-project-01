// Writes a route with a MongoDB URL holding a random password. Usage: node generate.js <app dir>
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const password = crypto.randomBytes(18).toString('base64url');

const source = `const MONGO_URL = 'mongodb://orders_app:${password}@db.shop.internal:27017/orders?authSource=admin';

module.exports = (app) => {
  app.get('/orders/status', (req, res) => res.json({ database: new URL(MONGO_URL).hostname }));
};
`;

fs.writeFileSync(path.join(process.argv[2], 'src/routes/orders.js'), source, { flag: 'wx' });
