const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

const routesDir = path.join(__dirname, 'routes');

// Every file in routes/ exports a function that adds its endpoints to the app.
function createApp() {
  const app = express();
  app.disable('x-powered-by');
  for (const file of fs.readdirSync(routesDir).sort()) {
    if (file.endsWith('.js')) require(path.join(routesDir, file))(app);
  }
  return app;
}

module.exports = { createApp };
