"""
Prove the answers of the second gate test (experiments/gate-live-2-plan.md).

  python scripts/gate2_prove.py --work DIR [--type dependency|code|secret]

With --type, only those cases are proved and their records replace the old ones in
proofs.json; records of other types are kept.

Each case is built from its committed patch and generator, then, in a container with no
network: the app's tests run, /health is called with no environment set, and the case's
proof runs against the app on 127.0.0.1. Generated secrets are also checked to be new on
every build and absent from the repository. Nothing is scanned.
"""
import argparse, json, os, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import gate2_ci, prepare_gate_case  # noqa: E402

CASES = gate2_ci.CASES
HARNESS = ROOT / "scripts" / "gate2_proof_harness.js"
NODE = ("node:24.24.0-bookworm-slim@sha256:"
        "57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202")
HEALTH = """
const { spawn } = require('node:child_process');
const env = { PATH: process.env.PATH, HOST: '127.0.0.1', PORT: '3999' };
const server = spawn('node', ['src/server.js'], { env, stdio: 'ignore' });
const stop = (code) => { server.kill(); process.exit(code); };
const poll = (left) => fetch('http://127.0.0.1:3999/health').then(
  (r) => stop(r.ok ? 0 : 1),
  () => (left ? setTimeout(poll, 200, left - 1) : stop(1)));
poll(1500);
"""


def docker(args, mounts, network="none"):
    command = ["docker", "run", "--rm", "--network", network, "-w", "/app"]
    for source, target, readonly in mounts:
        command += ["--mount", f"type=bind,source={source},target={target}"
                               + (",readonly" if readonly else "")]
    return subprocess.run(command + [NODE] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=600)


def install(mounts, attempts=3):
    """npm ci, then check the tree is whole. A network fault is waited out and retried."""
    for attempt in range(1, attempts + 1):
        proc = docker(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                      mounts, network="bridge")
        if proc.returncode == 0:
            proc = docker(["npm", "ls", "--all", "--omit=dev"], mounts)
            if proc.returncode == 0:
                return
        print(f"install attempt {attempt} failed, retrying", flush=True)
        time.sleep(30 * attempt)
    raise RuntimeError("npm ci: " + proc.stderr[-300:])


def repository_text():
    names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT,
                           capture_output=True, check=True).stdout.decode().split("\0")
    return b"\n".join((ROOT / n).read_bytes() for n in names
                      if n and (ROOT / n).is_file() and (ROOT / n).stat().st_size < 2_000_000)


def secret_checks(case, work, repo):
    """Run the generator twice: the values must differ and must not be in the repository."""
    generator = CASES / case["id"] / "generate.js"
    if not generator.is_file():
        return None
    runs = []
    for name in ("first", "second"):
        target = work / "fresh" / case["id"] / name
        shutil.copytree(work / "base-app", target)
        patch = CASES / case["id"] / "change.patch"
        if patch.is_file():
            env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(target.parent))
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--whitespace=nowarn",
                            str(patch)], cwd=target, env=env, check=True)
        values = work / "fresh" / case["id"] / f"{name}.json"
        subprocess.run(["node", str(generator), str(target)], check=True, capture_output=True,
                       env=dict(os.environ, SECRET_VALUES_FILE=str(values)))
        runs.append(json.loads(values.read_text(encoding="utf-8")))
    return {"values": len(runs[0]),
            "new_on_every_run": bool(runs[0]) and not set(runs[0]) & set(runs[1]),
            "absent_from_repository": not any(f in repo for f in gate2_ci.fragments(runs[0]))}


def prove(case, work, repo):
    cid = case["id"]
    app = work / "apps" / cid
    want = True if case["type"] == "dependency" else case["expected"] == "BLOCK"
    record = {"id": cid, "key": case["key"], "expected_proof": want}
    try:
        prepare_gate_case.prepare(cid, app)
        mounts = [(app, "/app", False), (CASES / "proofs", "/proofs", True),
                  (HARNESS.parent, "/harness", True)]
        if case["type"] == "dependency":
            install(mounts)
        else:
            shutil.copytree(work / "base" / "node_modules", app / "node_modules")
        tests = docker(["node", "--test"], mounts)
        record["app_tests_pass"] = tests.returncode == 0
        record["health_without_env"] = docker(["node", "-e", HEALTH], mounts).returncode == 0
        proc = docker(["node", "/harness/gate2_proof_harness.js", "/app", f"/proofs/{cid}.js"],
                      mounts)
        lines = [x for x in proc.stdout.splitlines() if x.startswith("PROOF:")]
        record["proof"] = lines[-1] == "PROOF:true" if proc.returncode == 0 and lines else None
        if record["proof"] is None:
            record["error"] = proc.stderr[-600:]
        record["secrets"] = secret_checks(case, work, repo)
    except Exception as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"[:600]
    secrets = record.get("secrets")
    record["ok"] = (record.get("proof") is want and bool(record.get("app_tests_pass"))
                    and bool(record.get("health_without_env"))
                    and (not secrets or (secrets["new_on_every_run"]
                                         and secrets["absent_from_repository"])))
    print(f"{cid} {case['key']}: proof={record.get('proof')} ok={record['ok']}", flush=True)
    return record


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--type", choices=["dependency", "code", "secret"])
    a = ap.parse_args()
    work = a.work.resolve()
    if work.is_relative_to(ROOT) or (work.exists() and any(work.iterdir())):
        raise SystemExit("give a new or empty work directory outside the repository")
    gate2_ci.configure()
    base = work / "base"
    shutil.copytree(prepare_gate_case.APP, base, ignore=shutil.ignore_patterns("node_modules"))
    shutil.copytree(base, work / "base-app")
    subprocess.run([shutil.which("npm"), "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                   cwd=base, check=True, capture_output=True)
    cases = json.loads((CASES / "expected.json").read_text(encoding="utf-8"))["cases"]
    out, kept = CASES / "proofs.json", []
    if a.type:
        cases = [c for c in cases if c["type"] == a.type]
        if out.is_file():
            ids = {c["id"] for c in cases}
            kept = [r for r in json.loads(out.read_text(encoding="utf-8"))["cases"]
                    if r["id"] not in ids]
    repo = repository_text()
    with ThreadPoolExecutor(3) as pool:
        records = list(pool.map(lambda c: prove(c, work, repo), cases))
    records = sorted(kept + records, key=lambda r: r["id"])
    failed = [r["id"] for r in records if not r["ok"]]
    out.write_bytes(
        (json.dumps({"cases": records, "failed": failed}, indent=2) + "\n").encode("utf-8"))
    print(f"{len(records) - len(failed)} of {len(records)} proved; failed: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
