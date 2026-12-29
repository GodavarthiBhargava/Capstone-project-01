"""
Make a copy of the gate test app with one case applied.

  python scripts/prepare_gate_case.py C1 <new directory outside the repository>

Some cases are deliberately vulnerable. Run them only with no network or on
127.0.0.1, never on a public address. Keys and passwords (S1 to S3) are created
here, at run time, so the copy must stay outside the repository.
"""
import argparse, os, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "experiments" / "gate-app"
CASES = ROOT / "experiments" / "gate-cases"


def prepare(case_id, dest):
    case, dest = CASES / case_id, Path(dest).resolve()
    if not case.is_dir():
        raise ValueError(f"unknown case: {case_id}")
    if dest.is_relative_to(ROOT):
        raise ValueError("the destination must be outside the repository")
    shutil.copytree(APP, dest, ignore=shutil.ignore_patterns("node_modules"))
    patch, generator = case / "change.patch", case / "generate.js"
    if patch.exists():
        # The ceiling stops git from treating dest as part of a surrounding repository.
        env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(dest.parent)}
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--whitespace=nowarn",
                        str(patch)], cwd=dest, env=env, check=True)
    if generator.exists():
        subprocess.run(["node", str(generator), str(dest)], check=True)
    return dest


def main():
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("case")
    ap.add_argument("dest")
    a = ap.parse_args()
    print(prepare(a.case, a.dest))


if __name__ == "__main__":
    main()
