"""
Release gate for CI/CD. Reads scored findings, merges cross-scanner duplicates
through the GHSA aliases in the raw Trivy report, applies one policy and exits
0 (admit) or 1 (block), so any CI system can use it as a deployment step.
Exit code 2 means the inputs could not be read, had the wrong shape, or held no
findings (unless --allow-empty is given): treat it as a block.

  python scripts/release_gate.py --policy risk
  python scripts/release_gate.py --policy label --baseline previous-scored.json

The "combined" policy also has a REVIEW outcome, for secrets in test, example and
documentation files. REVIEW items never block and are always listed, including ones
present in the baseline.
"""
import argparse, json, re, sys

GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}", re.I)
ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def original_id(f):
    return ((f.get("raw_source") or {}).get("original_id") or "").upper()


NONPROD_FOLDERS = {"test", "tests", "spec", "specs", "__tests__", "fixtures", "example",
                   "examples", "doc", "docs", "cypress", "e2e"}
NONPROD_FILE = re.compile(r".*\.(test|spec)\..*|readme.*|.*\.md")
FINDING_TYPES = {"vulnerability", "dependency", "code", "secret"}


def is_nonprod(path):
    *folders, name = (path or "").replace("\\", "/").lower().split("/")
    return bool(NONPROD_FOLDERS.intersection(folders) or NONPROD_FILE.fullmatch(name))


def combined_verdict(f):
    """Return "BLOCK", "REVIEW" or None (admit) under the combined policy."""
    kind = f.get("finding_type")
    nonprod = is_nonprod((f.get("location") or {}).get("file"))
    if kind == "secret":
        return "REVIEW" if nonprod else "BLOCK"
    if kind == "code":
        return "BLOCK" if ORDER.get(f.get("severity"), 0) >= 3 and not nonprod else None
    return "BLOCK" if f["ai_risk_score"] >= 6.0 else None


POLICIES = {
    "label": lambda f: ORDER.get(f.get("severity"), 0) >= 3,
    "cvss": lambda f: (f.get("cvss") or 0) >= 7.0,
    "cve": lambda f: original_id(f).startswith("CVE-") and (f.get("cvss") or 0) >= 7.0,
    "risk": lambda f: f["ai_risk_score"] >= 6.0,
    "combined": lambda f: combined_verdict(f) == "BLOCK",
}


def load(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def check(ok, what):
    if not ok:
        raise ValueError(f"wrong shape: {what}")


def optional(obj, key, types, where):
    """A field may be absent or null, but if set it must have one of these types."""
    value = obj.get(key)
    check(value is None or isinstance(value, types), f"{where}.{key}")
    return value


def check_findings(data, name):
    check(isinstance(data, list), f"{name} is not a list of findings")
    for f in data:
        check(isinstance(f, dict), f"{name} entry is not an object")
        for key in ("finding_id", "title"):
            check(isinstance(f.get(key), str), f"{name}.{key}")
        optional(f, "severity", str, name)
        for key in ("cvss", "ai_risk_score"):
            value = f.get(key)
            if key == "cvss" and value is None:
                continue
            if key in f:
                check(type(value) in (int, float) and value == value, f"{name}.{key}")
        for key, field in (("raw_source", "original_id"), ("package", "name")):
            optional(optional(f, key, dict, name) or {}, field, str, f"{name}.{key}")
    return data


def check_combined(findings):
    """The combined policy also depends on the finding type and file path."""
    for f in findings:
        check(f.get("finding_type") in FINDING_TYPES, "findings.finding_type")
        location = optional(f, "location", dict, "findings") or {}
        optional(location, "file", str, "findings.location")


def check_trivy(data):
    check(isinstance(data, dict), "trivy report is not an object")
    for r in optional(data, "Results", list, "trivy") or []:
        check(isinstance(r, dict), "trivy.Results entry")
        for v in optional(r, "Vulnerabilities", list, "trivy.Results") or []:
            check(isinstance(v, dict), "trivy.Vulnerabilities entry")
            check(isinstance(v.get("VulnerabilityID"), str), "trivy.VulnerabilityID")
            ids = optional(v, "VendorIDs", list, "trivy") or []
            check(all(isinstance(g, str) for g in ids), "trivy.VendorIDs entry")
    return data


def alias_map(trivy):
    out = {}
    for r in trivy.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            for g in v.get("VendorIDs") or []:
                if GHSA.fullmatch(g):
                    out[g.upper()] = v["VulnerabilityID"].upper()
    return out


def identity(f, aliases):
    oid = original_id(f)
    if oid.startswith(("CVE-", "GHSA-")):
        return ((f.get("package") or {}).get("name") or "").lower(), aliases.get(oid, oid)
    return ("finding", f["finding_id"])


def evaluate(findings, policy, aliases, baseline=()):
    """Return blocking issues as {identity: [findings]}, ignoring known ones."""
    known = {identity(f, aliases) for f in baseline}
    issues = {}
    for f in findings:
        key = identity(f, aliases)
        if key not in known and POLICIES[policy](f):
            issues.setdefault(key, []).append(f)
    return issues


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--findings", default="scans/processed/risk-scored-findings.json")
    ap.add_argument("--trivy", default="scans/raw/trivy.json")
    ap.add_argument("--policy", choices=POLICIES, default="risk")
    ap.add_argument("--baseline", help="scored findings already accepted; only new issues block")
    ap.add_argument("--allow-empty", action="store_true",
                    help="admit an empty findings list instead of treating it as a failed scan")
    a = ap.parse_args()
    try:
        findings = check_findings(load(a.findings), "findings")
        if not findings and not a.allow_empty:
            print("GATE ERROR (treated as block): no findings, scan may have failed")
            return 2
        if a.policy == "combined":
            check_combined(findings)
        aliases = alias_map(check_trivy(load(a.trivy)))
        baseline = check_findings(load(a.baseline), "baseline") if a.baseline else ()
        issues = evaluate(findings, a.policy, aliases, baseline)
        review = ([f for f in findings if combined_verdict(f) == "REVIEW"]
                  if a.policy == "combined" else [])
    except (OSError, ValueError, KeyError) as e:
        print(f"GATE ERROR (treated as block): {e!r}")
        return 2
    n = sum(map(len, issues.values()))
    reviewed = f"review_findings={len(review)} " if a.policy == "combined" else ""
    print(f"policy={a.policy} blocking_findings={n} distinct_issues={len(issues)} "
          f"{reviewed}decision={'BLOCK' if issues else 'ADMIT'}")
    for k in sorted(issues, key=str)[:10]:
        print("  -", " / ".join(k), "|", issues[k][0]["title"][:70])
    if review:
        print(f"WARNING: {len(review)} finding(s) need manual REVIEW. They do not block, "
              "but a real key can be in a test file.")
        for f in review:
            where = f.get("location") or {}
            print(f"  REVIEW {where.get('file')}:{where.get('line')} | {f['title'][:70]}")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
