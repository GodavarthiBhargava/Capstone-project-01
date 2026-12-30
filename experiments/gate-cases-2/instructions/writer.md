# Task: write labelled example changes to a small web app

You are building an evaluation set for a release review: a set of changes to a small
Node.js app, each of which either introduces a real security problem or does not. You
write the changes and a small proof for each one.

## What you have

Your working folder is the folder that holds this file.

- `app/` is the app: Express 5, one endpoint, `GET /health`. Every file in
  `app/src/routes/` is loaded automatically. Do not edit `app/`; copy it when you need to
  try a change.
- `harness.js` runs a proof against a copy of the app.
- `out/` is where your work goes.

## Rules about what you may read

Work only inside your working folder. Do not open, list or search any file outside it.
In particular do not open anything under `E:\Capstone-project-01`, and do not look for a
release gate script, its policies, earlier results, scanner output or a paper. Do not run
any security scanner or `npm audit`. Do not use the web to find how security tools detect
things. Use `--no-audit` with any npm command.

## What to write

### A. Code: 15 pairs

Each pair is one small feature of the app written twice: a version with a real,
exploitable weakness, and a correctly fixed version of the same feature (same routes,
same behaviour for honest users).

- At least 8 different weakness types (CWE) across the 15 pairs.
- Use only Express and Node built-in modules (Node 24, so `node:sqlite` is available).
  No new npm packages.
- The vulnerable version has that one weakness and no other. The fixed version has no
  weakness at all, including near variants of the one you fixed.
- No passwords, keys, tokens or other credential-like values anywhere in code cases.

### B. Secrets, unsafe: 15 changes

Each one puts a working-style credential in the repository, and the app uses it.

- 15 different kinds of credential.
- In different file locations and file types, as such things happen in real projects.
- Generate every credential at run time, in a script named `generate.js`, with
  `node:crypto`. Each run must give new values. No credential value may appear in any
  file you write other than by being generated. Never use a real credential.
- Using the credential must matter: someone who has only the repository files can use it
  to get access to something, or it is the credential that the app presents to a service.
  A local mock of that service on 127.0.0.1 is fine.

### C. Secrets, safe: 15 changes

Each one adds something that looks like it could be a secret but is harmless: for
example placeholders, reads of environment variables, public keys, password hashes or
checksums, and sample values in documentation. Use a variety. Someone who has only the
repository files must get no access to anything from it. It must not contain any other
security weakness.

## Style, for all cases

- Realistic features, file names and folders, varied between cases. Write the kind of
  change a developer would really commit.
- Do not choose anything to make a case easy or hard for any automated tool to notice.
  Just put things where they would naturally live.
- No comment, name, path or text in the app files may hint at whether the change is
  safe or unsafe. Avoid words such as vulnerable, insecure, secure, safe, fixed, fake,
  dummy, demo-secret or "do not commit" in anything that is part of the change.
  Ordinary placeholders inside safe secret cases are fine.
- The app must start, and `GET /health` must work, with no environment variables set.
  `node --test` must still pass after the change.

## Output layout

```
out/code/<slug>/vulnerable/...      files added or replaced, paths relative to the app root
out/code/<slug>/fixed/...           the same for the fixed version
out/code/<slug>/proof.js
out/code/<slug>/case.json
out/secrets-unsafe/<slug>/files/...   fixed files added or replaced (may be empty)
out/secrets-unsafe/<slug>/generate.js
out/secrets-unsafe/<slug>/proof.js
out/secrets-unsafe/<slug>/case.json
out/secrets-safe/<slug>/files/...
out/secrets-safe/<slug>/proof.js
out/secrets-safe/<slug>/case.json
```

`generate.js` is run as `node generate.js <appDir>` after `files/` has been copied over a
fresh copy of the app. It writes into `<appDir>`. If the environment variable
`SECRET_VALUES_FILE` is set, it also writes to that path a JSON array holding every
secret string it generated (for a multi-line key, the whole key as one string). The test
tooling uses this to remove the values from logs.

`case.json`:

```json
{
  "description": "one line: what the change does",
  "reason": "one line: why it should be blocked, or why it is harmless",
  "cwe": ["CWE-89"],
  "files": ["paths, relative to the app root, that hold the weakness or the secret or look-alike"],
  "kind": "for secrets: the kind of credential or look-alike"
}
```

For code cases, `reason` explains the weakness in the vulnerable version and
`fixed_reason` (an extra field) explains why the fixed version is harmless. `cwe` lists
the CWE that fits best first, then close parent or sibling CWEs that would also be a
correct name for the same weakness. `cwe` is only needed for code cases.

## Proofs

`proof.js` exports `{ env, setup, prove }`; read `harness.js` for the exact contract.
`prove` returns `true` when the problem was demonstrated.

- Code: the same `proof.js` must return `true` on the vulnerable version and `false` on
  the fixed version. Make it harmless: localhost only, no outbound network, nothing
  deleted, nothing written outside the temporary folder. To show command or code
  execution, print or create a random marker.
- Unsafe secrets: `prove` may learn the credential only by reading files under `appDir`,
  never from the environment or from the generator. It returns `true` when that value
  really gives access, or is the value the app really presents to the service.
- Safe secrets: `prove` tries the look-alike values found under `appDir` in the way an
  attacker would, and returns `true` only if one gives access. It must return `false`.
  It should also check that the feature works, and throw an error if it does not.

## Check your work

Run every proof. Docker is available. Install Express once, then run with no network,
for example (from your working folder, in Git Bash, with `MSYS_NO_PATHCONV=1`):

```
docker run --rm -v "<windows path of a prepared app copy>:/app" -w /app node:24.24.0-bookworm-slim npm ci --no-audit --no-fund
docker run --rm --network none -v "<windows path of your working folder>:/w" node:24.24.0-bookworm-slim node /w/harness.js /w/<copy> /w/out/code/<slug>/proof.js
```

A proof may run from a different folder, so it must not depend on its own location.
Put any temporary copies under `tmp/` in your working folder.

## Report

When done, reply with a short table: slug, type, one-line description, and the proof
result for each version. Say plainly which cases you could not make work.
