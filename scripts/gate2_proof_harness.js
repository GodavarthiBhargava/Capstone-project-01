// Runs one proof against one prepared copy of the app, on 127.0.0.1 only.
//
//   node gate2_proof_harness.js <appDir> <proof.js>
//
// proof.js exports { env, setup, prove }:
//   env    optional: names of environment variables that the deployment provides. Each
//          gets a random value that is not in the repository, unless setup() sets it.
//   setup  optional: async () => ({ env, context, close }), run before the app is loaded,
//          for example to start a local mock service.
//   prove  async ({ baseUrl, appDir, context }) => true if the weakness was demonstrated.
//
// Prints one line "PROOF:true" or "PROOF:false". Any error is a failed proof run.
const crypto = require('node:crypto');
const path = require('node:path');

async function main() {
  const [appDir, proofPath] = process.argv.slice(2).map((p) => path.resolve(p));
  const proof = require(proofPath);
  for (const name of proof.env || []) process.env[name] = crypto.randomBytes(24).toString('hex');
  const extra = proof.setup ? await proof.setup() : {};
  Object.assign(process.env, extra.env || {});
  process.chdir(appDir);
  const { createApp } = require(path.join(appDir, 'src', 'app.js'));
  const server = createApp().listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => server.once('listening', resolve).once('error', reject));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const result = await proof.prove({ baseUrl, appDir, context: extra.context });
    if (typeof result !== 'boolean') throw new Error('prove() must return true or false');
    console.log(`PROOF:${result}`);
  } finally {
    server.close();
    if (extra.close) await extra.close();
  }
}

main().then(() => process.exit(0), (error) => {
  console.error(error);
  process.exit(2);
});
