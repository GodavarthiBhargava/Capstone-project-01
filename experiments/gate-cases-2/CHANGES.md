# Skipped and replaced cases, and notes made before any scan

All of this was written before any scanner or the gate was run on a case.

## Replaced cases

None. The second agent (`second-opinion.json`) agreed with the answer key on all 80, so
no case was replaced.

## Skipped dependency candidates

The automatic skips, 4 on the unsafe side and 14 on the safe side, are listed with their
reasons in `draw.json`. One more was decided by hand while writing the endpoints:

| package | side | reason |
|---|---|---|
| `run@3.0.0` | safe | Its function is running code in a sandbox that needs `bubblewrap`, which the app image does not have, so it does not work in the app. |

`highcharts@4.2.0` was looked at because it is a browser library. Its factory accepts an
empty object in place of a window and its number formatting then works, so it was kept.

Each side uses the first 10 usable candidates in draw order. The other candidates in
`draw.json` were reserves and are not used.

`scripts/gate2_draw.py` also skips a package that is already in the app's lockfile. The
plan does not list that rule. It never applied.

## Dependency answers do not depend on reachability

Each endpoint calls its package with constant input. In all 10 unsafe dependency cases
the second agent answered BLOCK but marked itself unsure, because the endpoint does not
reach the flawed function (see `second-opinion.json`). The answer BLOCK follows the
plan's definition, a version with a high or critical advisory, not reachability.

## Minor points in four ADMIT code cases

Found by the ECC security review before any scan. None is the weakness its pair is about.
The cases are kept as written, with ADMIT, and are listed so the reader can judge.

- `G80` and `G28` (and their vulnerable twins): an in-memory store drops its oldest entry
  after 5,000 sign-ups, so anyone can push other visitors out by creating entries.
- `G56`: a shipment status can be read without signing in, by sequential reference.
- `G52`: only the start of a CSV cell is neutralised. A spreadsheet set to split on `;`
  might still start a formula inside a cell. This was not tried in a spreadsheet.

## Proofs

`proofs.json` comes from the last runs, one per case type, all 80 proved. Four earlier
runs did not finish clean. No case changed because of any of them; only
`scripts/gate2_prove.py` did.

- Run 1 waited at most 10 seconds for `/health`. With six containers reading Windows
  folders at once, 39 cases passed their proof and the app's tests but not this wait.
- Run 2, with a 60 second wait, was cut off when the network dropped.
- Run 3 (dependency cases) had four failures from incomplete installs. The install is now
  checked with `npm ls` and retried, and three cases run at a time instead of six.
- Run 4 (dependency cases) had one failure, `G42`: its package compiles itself at startup
  and takes 25 seconds alone from a Windows folder. The wait is now 5 minutes.

- Seven of the safe secret cases are proved by checking the property that makes the value
  harmless, not by trying to log in somewhere, because there is no local service to try:
  the publishable key, the documentation sample keys, the Compose variable, the Kubernetes
  secret reference, the CI secret references, the secret-store paths and the public client
  ids.
- For the Redis password and the search key, the proof passes the value from the Compose
  file or Dockerfile to the app, as that deployment would, and checks that the app sends
  it to a local stand-in service.
- The slow-regex proof (`waitlist-signup`) is timing based: it passes when the request
  takes more than 1 second.

## Agent isolation

The writer made 19 tool calls and the second agent 13. None reached outside its folder or
ran a scanner. Both agents' starting context did include the git status of this
repository (branch name and recent commit subjects), which the harness adds itself.

## Reviews before the run

The ECC security and code reviewers looked at the work before any scan. Changes made
because of the code review: every upload step of the workflow can now replace an earlier
artifact, so a re-run job can report; the count of cases with no finding at all now also
looks at a dependency case's endpoint file; the job summary shows this test's headings.

The code reviewer also built the Docker image of all 80 cases on the development machine
and called `/health` with no network. All 80 answered. This ran the packages' install
scripts inside the image builds. No scanner or gate was run, and the images were removed.

## Changes to the plan

None.
