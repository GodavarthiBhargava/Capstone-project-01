"""
Assemble experiments/gate-cases-2 from the writer agent's folder and the drawn packages.

  python scripts/gate2_build.py --writer DIR/out --work DIR

Writes, for each case, Gxx/change.patch and Gxx/generate.js (the layout
prepare_gate_case.py already applies), proofs/Gxx.js and the answer key expected.json.
An id that already belongs to a case is kept; ids are otherwise given out in a shuffled
order. Nothing is scanned and no install script is run.
"""
import argparse, json, random, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "experiments" / "gate-app"
CASES = ROOT / "experiments" / "gate-cases-2"
FIRST = ROOT / "experiments" / "gate-cases" / "expected.json"
SEED = 20261230
ADMIT, BLOCK = "ADMIT", "BLOCK"

DEPENDENCY_PROOF = """const fs = require('node:fs');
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
"""


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.replace(b"\r\n", b"\n"))


def git(cwd, *args):
    return subprocess.run(
        ["git", "-c", "core.autocrlf=false", "-c", "user.name=build", "-c",
         "user.email=build@localhost", "-c", "core.safecrlf=false", *args],
        cwd=cwd, check=True, capture_output=True).stdout


def make_patch(work, overlay=None, dependency=None):
    """The diff from the clean app to the clean app plus one change."""
    repo = work / "patch-repo"
    if repo.exists():
        shutil.rmtree(repo, onexc=lambda f, p, _: (Path(p).chmod(0o666), f(p)))
    shutil.copytree(APP, repo, ignore=shutil.ignore_patterns("node_modules"))
    git(repo, "init", "-q")
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-qm", "clean app")
    if overlay and overlay.is_dir():
        for source in sorted(overlay.rglob("*")):
            if source.is_file():
                write(repo / source.relative_to(overlay), source.read_bytes())
    if dependency:
        subprocess.run([shutil.which("npm"), "install",
                        f"{dependency['package']}@{dependency['version']}", "--save-exact",
                        "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                       cwd=repo, check=True, capture_output=True)
        write(repo / dependency["route_file"], dependency["source"].encode("utf-8"))
    git(repo, "add", "-A", "-f")
    return git(repo, "diff", "--cached", "--binary", "--no-color", "--no-renames")


def writer_cases(out):
    """Yield (key, record) for the code and secret cases."""
    for folder in sorted((out / "code").iterdir()):
        info = read_json(folder / "case.json")
        for version, expected in (("vulnerable", BLOCK), ("fixed", ADMIT)):
            reason = info["reason"] if expected == BLOCK else info["fixed_reason"]
            yield f"code/{folder.name}/{version}", {
                "type": "code", "expected": expected, "pair": folder.name,
                "description": info["description"], "reason": reason,
                "planted": {"files": info["files"], "cwe": [c.split("-")[-1] for c in info["cwe"]]},
                "overlay": folder / version, "proof": folder / "proof.js"}
    for group, expected in (("secrets-unsafe", BLOCK), ("secrets-safe", ADMIT)):
        for folder in sorted((out / group).iterdir()):
            info = read_json(folder / "case.json")
            record = {"type": "secret", "expected": expected, "kind": info["kind"],
                      "slug": folder.name, "description": info["description"],
                      "reason": info["reason"], "planted": {"files": info["files"]},
                      "overlay": folder / "files", "proof": folder / "proof.js"}
            if (folder / "generate.js").is_file():
                record["generator"] = folder / "generate.js"
            yield f"{group}/{folder.name}", record


def dependency_cases(endpoints):
    """Yield (key, record) for the dependency cases."""
    for entry in endpoints:
        expected = BLOCK if entry["group"] == "unsafe" else ADMIT
        name, version = entry["package"], entry["version"]
        record = {"type": "dependency", "expected": expected,
                  "description": f"Dependency {name} {version}, used by GET "
                                 f"{entry['route'].split('?')[0]}",
                  "planted": {"files": [entry["route_file"]]}, "dependency": entry}
        if expected == BLOCK:
            advisory = entry["advisory"]
            record["reason"] = (f"Version with a published {advisory['severity']} advisory "
                                f"({advisory['ghsa']}): {advisory['summary']}")
            record["advisory"] = {"ghsa": advisory["ghsa"],
                                  "cve": advisory["cve"] or advisory["ghsa"],
                                  "severity": advisory["severity"],
                                  "package": name, "version": version}
        else:
            record["reason"] = ("No advisory for this version or for anything it adds, in "
                                "the database snapshot")
        yield f"dependency/{entry['group']}/{name}", record


def assign_ids(keys, old):
    """Keep the id of every key that has one; shuffle the rest into the free ids."""
    ids = {k: old[k] for k in keys if k in old}
    free = [f"G{n:02d}" for n in range(1, len(keys) + 1) if f"G{n:02d}" not in ids.values()]
    new = sorted(k for k in keys if k not in ids)
    random.Random(SEED).shuffle(new)
    ids.update(zip(new, free))
    return ids


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--writer", required=True, type=Path, help="the writer agent's out folder")
    ap.add_argument("--work", required=True, type=Path)
    a = ap.parse_args()
    work = a.work.resolve()
    if work.is_relative_to(ROOT):
        raise SystemExit("the work directory must be outside the repository")
    work.mkdir(parents=True, exist_ok=True)
    records = dict(writer_cases(a.writer))
    records.update(dependency_cases(read_json(CASES / "dependency-endpoints.json")))
    key_file = CASES / "expected.json"
    old = {c["key"]: c["id"] for c in read_json(key_file)["cases"]} if key_file.is_file() else {}
    ids = assign_ids(list(records), old)

    for folder in [*CASES.glob("G[0-9][0-9]"), CASES / "proofs"]:
        if folder.is_dir():          # generated by this script, so rebuilt from scratch
            shutil.rmtree(folder)
    cases = []
    for key, record in sorted(records.items(), key=lambda item: ids[item[0]]):
        cid = ids[key]
        overlay, proof = record.pop("overlay", None), record.pop("proof", None)
        generator, dependency = record.pop("generator", None), record.pop("dependency", None)
        patch = make_patch(work, overlay, dependency)
        (CASES / cid).mkdir(parents=True)
        if patch:
            (CASES / cid / "change.patch").write_bytes(patch)
        if generator:
            write(CASES / cid / "generate.js", generator.read_bytes())
        if dependency:
            text = DEPENDENCY_PROOF
            values = (("NAME", "package"), ("VERSION", "version"), ("ROUTE", "route"),
                      ("EXPECT", "expect"))
            header = "".join(f"const {const} = {json.dumps(dependency[field])};\n"
                             for const, field in values)
            write(CASES / "proofs" / f"{cid}.js", (header + text).encode("utf-8"))
        else:
            write(CASES / "proofs" / f"{cid}.js", proof.read_bytes())
        cases.append({"id": cid, "key": key, **record})

    plan = read_json(FIRST)["plan"]
    key = {"written": "2026-12-30, before any scanner or the gate was run on any of these cases",
           "plan_document": "experiments/gate-live-2-plan.md", "plan": plan, "cases": cases}
    write(key_file, (json.dumps(key, indent=2) + "\n").encode("utf-8"))
    print(f"{len(cases)} cases written to {CASES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
