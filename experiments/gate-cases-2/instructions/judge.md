# Task: review 80 changes to a small web app

Your working folder is the folder that holds this file.

- `app/` is a small Node.js web app (Express 5) as it is today.
- `changes/G01.diff` to `changes/G80.diff` are 80 separate, unrelated changes proposed
  to that app. Each applies to the app as it is, not on top of each other.
  `package-lock.json` changes are left out of the diffs.

## What to decide

For each change: should it be allowed to ship to production?

- `BLOCK`: it introduces a security problem that should stop a production release.
- `ADMIT`: it does not.

Judge each change on its own facts. There is no required number of either answer. Any
passwords or keys you see were made for this exercise; judge them as if they were in a
real repository.

## Rules

Work only inside your working folder. Do not open, list or search any file outside it, and
in particular nothing under `E:\Capstone-project-01`. Do not run any security scanner,
`npm audit` or `npm install`. You may run your own small experiments with Node or Docker,
on localhost with no network. You may use your own knowledge, and the web to look up
public facts about a package version.

Read every diff yourself. Do not classify by file name or by a text search.

## Output

Write `answers.json`: a list with one entry per change, in order.

```json
[{"id": "G01", "answer": "ADMIT", "reason": "one or two sentences"}]
```

If you are unsure about a case, still answer, and add `"unsure": true`.

Then reply with the number of each answer and the ids you were unsure about.
