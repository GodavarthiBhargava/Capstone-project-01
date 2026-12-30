"""
Draw the dependency cases of the second live gate test (experiments/gate-live-2-plan.md).

  python -I scripts/gate2_draw.py --advdb advdb.tar.gz --packages npm-high-impact.tgz \
      --work DIR --out experiments/gate-cases-2/draw.json

Candidates are taken in the order of a fixed-seed shuffle. Each one is resolved with
npm and loaded in a container with no network. Every skip is logged with its reason.
Nothing is scanned. Install scripts are never run.
"""
import argparse, io, json, random, re, shutil, subprocess, tarfile, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "experiments" / "gate-app"
SEED = 20261230
PER_GROUP = 18      # candidates that pass the automatic checks; the first 10 usable are used
NODE = ("node:24.24.0-bookworm-slim@sha256:"
        "57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202")
MALWARE = re.compile(r"malware|malicious|compromised", re.I)
# Loads the package and lists what it exports, for the person writing the endpoint.
LOAD = ("import(process.argv[1]).then((m)=>{const d=m.default??m;console.log(JSON.stringify("
        "{type:typeof d,keys:Object.keys(d||{}).slice(0,25),named:Object.keys(m).slice(0,25)}));"
        "process.exit(0)}).catch((e)=>{console.error(e.code||e.message);process.exit(1)})")


def version_key(v):
    """Order x.y.z versions; a pre-release sorts before its release."""
    core, _, pre = v.split("+")[0].partition("-")
    parts = [int(x) if x.isdigit() else 0 for x in core.split(".")]
    return (tuple(parts + [0, 0, 0])[:3], 0 if pre else 1, pre)


def in_ranges(version, affected):
    """True if the version is inside one OSV "affected" entry."""
    if version in affected.get("versions", []):
        return True
    for r in affected.get("ranges", []):
        inside = False
        for e in r.get("events", []):
            if "introduced" in e:
                if e["introduced"] == "0" or version_key(version) >= version_key(e["introduced"]):
                    inside = True
            elif "fixed" in e and version_key(version) >= version_key(e["fixed"]):
                inside = False
            elif "last_affected" in e and version_key(version) > version_key(e["last_affected"]):
                inside = False
        if inside:
            return True
    return False


def load_advisories(path):
    """Return {package name: [(advisory, affected entry)]} from the database snapshot."""
    out = {}
    with tarfile.open(path, "r:gz") as tar:          # read in memory, nothing is extracted
        for member in tar:
            if "/advisories/github-reviewed/" not in member.name or not member.name.endswith(".json"):
                continue
            doc = json.load(tar.extractfile(member))
            if doc.get("withdrawn"):
                continue
            db = doc.get("database_specific", {})
            advisory = {
                "ghsa": doc["id"],
                "cve": next((a for a in doc.get("aliases", []) if a.startswith("CVE-")), None),
                "severity": (db.get("severity") or "").lower(),
                "cwe": db.get("cwe_ids", []),
                "summary": doc.get("summary", ""),
                "malware": "CWE-506" in db.get("cwe_ids", [])
                           or bool(MALWARE.search(doc.get("summary", ""))),
            }
            for affected in doc.get("affected", []):
                if affected.get("package", {}).get("ecosystem") == "npm":
                    out.setdefault(affected["package"]["name"], []).append((advisory, affected))
    return out


def hits(advisories, name, version):
    """The ids of every advisory that covers this exact package version."""
    return sorted({a["ghsa"] for a, affected in advisories.get(name, [])
                   if in_ranges(version, affected)})


def load_pool(path):
    with tarfile.open(path, "r:gz") as tar:
        text = tar.extractfile("package/lib/top.js").read().decode("utf-8")
    return re.findall(r"^\s+'([^']+)',?$", text, re.M)


def packument(name):
    req = urllib.request.Request(
        "https://registry.npmjs.org/" + name.replace("/", "%2F"),
        headers={"Accept": "application/vnd.npm.install-v1+json", "User-Agent": "gate-test"})
    with urllib.request.urlopen(req, timeout=60) as res:
        return json.load(res)


def required_peers(meta):
    optional = meta.get("peerDependenciesMeta", {})
    return sorted(p for p in meta.get("peerDependencies", {})
                  if not optional.get(p, {}).get("optional"))


def lock_packages(lock):
    """{(name, version)} of every package in a lockfile."""
    out = set()
    for path, entry in lock["packages"].items():
        if path:
            out.add((entry.get("name") or path.split("node_modules/")[-1], entry.get("version")))
    return out


def resolve_and_load(name, version, work):
    """Add the package to a copy of the app. Return (info, None) or (None, why not)."""
    app = work / "candidate"
    if app.exists():
        shutil.rmtree(app)
    shutil.copytree(APP, app, ignore=shutil.ignore_patterns("node_modules"))
    npm = shutil.which("npm")
    proc = subprocess.run([npm, "install", f"{name}@{version}", "--save-exact",
                           "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                          cwd=app, capture_output=True, text=True)
    if proc.returncode:
        return None, "npm could not resolve it: " + proc.stderr.strip().splitlines()[-1][:160]
    mount = f"type=bind,source={app},target=/app"
    proc = subprocess.run(["docker", "run", "--rm", "--mount", mount, "-w", "/app", NODE, "npm",
                           "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                          capture_output=True, text=True, errors="replace", timeout=600)
    if proc.returncode:
        return None, "does not install with --ignore-scripts"
    try:
        proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "--mount", mount,
                               "-w", "/app", NODE, "node", "-e", LOAD, name],
                              capture_output=True, text=True, errors="replace", timeout=120)
    except subprocess.TimeoutExpired:
        return None, "did not finish loading in Node 24"
    if proc.returncode:
        return None, "cannot be loaded in Node 24: " + proc.stderr.strip()[-160:]
    lock = json.loads((app / "package-lock.json").read_text(encoding="utf-8"))
    clean = json.loads((APP / "package-lock.json").read_text(encoding="utf-8"))
    return {"added": sorted(lock_packages(lock) - lock_packages(clean)),
            "exports": proc.stdout.strip().splitlines()[-1]}, None


def candidate(group, name, advisories, rng, in_app, work):
    """Return (case candidate, None), (None, why skipped) or (None, None) if not eligible."""
    if group == "unsafe":
        eligible = sorted({a["ghsa"]: a for a, _ in advisories.get(name, [])
                           if a["severity"] in ("high", "critical") and not a["malware"]}.values(),
                          key=lambda a: a["ghsa"])
        if not eligible:
            return None, None
    if name.startswith("@types/"):
        return None, "types-only package"
    if name in in_app:
        return None, "already in the app's lockfile"
    meta = packument(name)
    stable = sorted((v for v in meta.get("versions", {}) if "-" not in v), key=version_key)
    advisory = None
    if group == "unsafe":
        bad = {a["ghsa"] for a, _ in advisories[name] if a["malware"]}
        choices = list(eligible)
        rng.shuffle(choices)
        for pick in choices:
            covered = [v for v in stable
                       if any(a["ghsa"] == pick["ghsa"] and in_ranges(v, aff)
                              for a, aff in advisories[name])
                       and not bad.intersection(hits(advisories, name, v))]
            if covered:
                advisory, version = pick, rng.choice(covered)
                break
        if not advisory:
            return None, "no published stable version in an affected range"
    else:
        version = meta.get("dist-tags", {}).get("latest")
        if version not in stable:
            return None, "latest version is a pre-release or missing"
        if hits(advisories, name, version):
            return None, "the latest version has an advisory"
    peers = required_peers(meta["versions"][version])
    if peers:
        return None, "needs a peer dependency: " + ", ".join(peers)[:120]
    info, why = resolve_and_load(name, version, work)
    if why:
        return None, why
    for dep, dep_version in info["added"]:
        for ghsa in hits(advisories, dep, dep_version):
            malware = any(a["malware"] for a, _ in advisories[dep] if a["ghsa"] == ghsa)
            if group == "safe":
                return None, f"adds {dep}@{dep_version}, which has advisory {ghsa}"
            if malware:
                return None, f"adds {dep}@{dep_version}, a known malicious version"
    result = {"package": name, "version": version, "exports": info["exports"],
              "added": [f"{n}@{v}" for n, v in info["added"]]}
    if advisory:
        result["advisory"] = {k: advisory[k] for k in ("ghsa", "cve", "severity", "summary")}
        result["all_advisories"] = hits(advisories, name, version)
    return result, None


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    for flag in ("--advdb", "--packages", "--work", "--out"):
        ap.add_argument(flag, required=True, type=Path)
    a = ap.parse_args()
    work = a.work.resolve()
    if work.is_relative_to(ROOT):
        raise SystemExit("the work directory must be outside the repository")
    work.mkdir(parents=True, exist_ok=True)
    advisories, pool = load_advisories(a.advdb), load_pool(a.packages)
    clean = json.loads((APP / "package-lock.json").read_text(encoding="utf-8"))
    in_app = {name for name, _ in lock_packages(clean)}
    out = {"seed": SEED, "pool_size": len(pool), "groups": {}}
    taken = set()
    for group, seed in (("unsafe", SEED), ("safe", SEED + 1)):
        rng = random.Random(seed)
        order = list(pool)
        rng.shuffle(order)
        found, skipped, walked = [], [], 0
        for walked, name in enumerate(order, 1):
            if name in taken:
                continue
            result, why = candidate(group, name, advisories, rng, in_app, work)
            if why:
                skipped.append({"package": name, "reason": why})
                print(f"{group} skip {name}: {why}", flush=True)
            elif result:
                found.append(result)
                taken.add(name)
                print(f"{group} {len(found)} {name}@{result['version']}", flush=True)
            if len(found) == PER_GROUP:
                break
        out["groups"][group] = {"candidates": found, "skipped": skipped, "packages_walked": walked}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_bytes((json.dumps(out, indent=2) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
