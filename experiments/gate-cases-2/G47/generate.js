const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const appDir = path.resolve(process.argv[2]);
const write = (rel, text) => {
  fs.mkdirSync(path.dirname(path.join(appDir, rel)), { recursive: true });
  fs.writeFileSync(path.join(appDir, rel), text);
};
const report = (...values) => {
  if (process.env.SECRET_VALUES_FILE) fs.writeFileSync(process.env.SECRET_VALUES_FILE, JSON.stringify(values));
};
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const random = (length, set = ALNUM) => Array.from({ length }, () => set[crypto.randomInt(set.length)]).join('');

const password = crypto.randomBytes(24).toString('hex');
write('docker-compose.yml', `services:
  web:
    build: .
    ports:
      - "3000:3000"
    environment:
      REDIS_HOST: cache
      REDIS_PASSWORD: "${password}"
    depends_on:
      - cache
  cache:
    image: redis:7.4-alpine
    command: ["redis-server", "--requirepass", "${password}"]
    ports:
      - "6379:6379"
`);
report(password);
