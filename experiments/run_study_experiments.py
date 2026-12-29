"""
Four-app study. Reads only committed scanner output in scans/study and writes
experiments/results/study_results.json. Every app is reported separately; no pooled headline.

Usage: python experiments/run_study_experiments.py
"""
import hashlib, json, os, re, sys
from collections import Counter, defaultdict
from itertools import combinations
import joblib, numpy as np
from scipy.stats import kendalltau

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]
import run_paper_experiments as base
from ai_risk_engine.baseline_target import compute_bootstrap_target
from ai_risk_engine.feature_engineering import extract_feature_matrix
from normalizer.enricher import _calculate_network_exposure
from normalizer.schema import Finding

APPS = ["juice-shop", "uptime-kuma", "parse-server", "nightscout"]
S = lambda *a: os.path.join(ROOT, "scans", "study", *a)
load = lambda p: json.load(open(p, encoding="utf-8-sig"))
GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}", re.I)
ORD = dict(INFO=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4)
model = joblib.load(base.MODEL); model.n_jobs = 1
man = load(S("manifest.json"))
for a in APPS:                                     # integrity first
    for p, e in man["apps"][a]["files"].items():
        assert hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest() == e["sha256"], p

oid = lambda f: (f["raw_source"]["original_id"] or "").upper()
pk = lambda f: ((f.get("package") or {}).get("name") or "").lower()
toks = lambda t: set(re.findall(r"[a-z0-9]+", (t or "").lower()))
NONPROD = re.compile(r"(^|/)(tests?|spec|specs|__tests__|fixtures?|examples?|docs?|cypress|e2e)(/|$)|\.(spec|test)\.|readme|\.md$", re.I)
out = {}
for app in APPS:
    norm, enr = load(S(app, "processed", "normalized-findings.json")), load(S(app, "processed", "enriched-findings.json"))
    raw = load(S(app, "raw", "trivy.json"))
    alias, osid, src = defaultdict(set), set(), {}
    for r in raw["Results"]:
        for v in r.get("Vulnerabilities") or []:
            if r.get("Class") == "os-pkgs": osid.add((v["VulnerabilityID"].upper(), v["PkgName"].lower()))
            src.setdefault((v["VulnerabilityID"].upper(), v["PkgName"].lower()), v.get("SeveritySource"))
            for g in v.get("VendorIDs") or []:
                if GHSA.fullmatch(g): alias[g.upper()].add(v["VulnerabilityID"].upper())
    res = lambda f: sorted(alias[oid(f)])[0] if alias.get(oid(f)) else oid(f)
    ns = lambda i: "CVE" if i.startswith("CVE-") else "GHSA" if i.startswith("GHSA-") else "NONE"
    key = lambda f: (pk(f), res(f)) if ns(oid(f)) != "NONE" else ("#", f["finding_id"])
    isos = lambda f: f["scanner"] == "trivy" and (oid(f), pk(f)) in osid
    N = len(norm); g = defaultdict(list)
    for f in norm: g[key(f)].append(f)
    pairs = {tuple(sorted((a["finding_id"], b["finding_id"]))) for v in g.values() for a, b in combinations(v, 2) if a["scanner"] != b["scanner"]}
    # title heuristic
    by, heur = defaultdict(list), set()
    for f in norm:
        if ns(oid(f)) != "NONE" and base.canonical_package(f): by[base.canonical_package(f)].append(f)
    for v in by.values():
        for a, b in combinations(v, 2):
            if a["scanner"] == b["scanner"] or ns(oid(a)) == ns(oid(b)): continue
            x, y = toks(a["title"]), toks(b["title"])
            if x | y and len(x & y) / len(x | y) >= .5: heur.add(tuple(sorted((a["finding_id"], b["finding_id"]))))
    ident = lambda fs: dict(Counter(ns(oid(f)) for f in fs))
    app_only = [f for f in norm if not isos(f)]
    R = out[app] = dict(findings=N, by_scanner=dict(Counter(f["scanner"] for f in norm)), by_type=dict(Counter(f["finding_type"] for f in norm)),
        os_package_findings=N - len(app_only), id_before=ident(norm), id_after=dict(Counter(ns(res(f)) for f in norm)),
        id_before_no_os=ident(app_only), id_after_no_os=dict(Counter(ns(res(f)) for f in app_only)), n_no_os=len(app_only),
        ghsa=sum(ns(oid(f)) == "GHSA" for f in norm), ghsa_resolved=sum(ns(oid(f)) == "GHSA" and ns(res(f)) == "CVE" for f in norm),
        ambiguous_alias=sum(len(v) > 1 for v in alias.values()), distinct=len(g), alias_pairs=len(pairs),
        title_pairs=len(heur), title_confirmed=len(heur & pairs))
    # severity
    sev = Counter(); srcs = Counter(); two = []
    for f in norm:
        if f["cvss"] is None or f["severity"] not in ORD or f["severity"] == "INFO": continue
        b = base.band_from_cvss(f["cvss"])
        if b not in ORD: continue
        d = ORD[b] - ORD[f["severity"]]; os_ = isos(f)
        sev[("os" if os_ else "app", "agree" if d == 0 else "cvss_higher" if d > 0 else "cvss_lower")] += 1
        if abs(d) > 1: two.append((oid(f), pk(f), f["severity"], f["cvss"], src.get((oid(f), pk(f)))))
    R["severity"] = {f"{a}|{b}": n for (a, b), n in sorted(sev.items())}; R["two_bands"] = len(two); R["two_bands_ex"] = two[:4]; R["two_src"] = dict(Counter(str(t[4]) for t in two))
    # context + scores
    def feat(prof):
        w = json.loads(json.dumps(enr))
        for f in w:
            f["context"]["asset_criticality"] = prof["asset_criticality"]
            f["context"]["network_exposure"] = _calculate_network_exposure(Finding.model_validate(f), prof["network_exposure"])
        return extract_feature_matrix(w)
    ctx = {}
    for n, p in base.CONTEXT_PROFILES.items():
        X, fd = feat(p); ctx[n] = (np.array([compute_bootstrap_target(d) for d in fd]), np.clip(model.predict(X), 0, 10))
    R["context"] = {n: dict(rule_ge6=int((r >= 6).sum()), model_ge6=int((m >= 6).sum()), rule_mean=float(r.mean()), model_mean=float(m.mean())) for n, (r, m) in ctx.items()}
    X, fd = extract_feature_matrix(enr); rule = np.array([compute_bootstrap_target(d) for d in fd]); risk = np.clip(model.predict(X), 0, 10)
    R["tau_model_vs_rule"] = float(kendalltau(rule, risk).statistic); R["default_ctx"] = sorted({(d.get("asset_criticality"),) for d in fd})
    # gates
    pol = dict(P1=lambda f, r: ORD.get(f["severity"], 0) >= 3, P2=lambda f, r: (f["cvss"] or 0) >= 7,
               P3=lambda f, r: oid(f).startswith("CVE") and (f["cvss"] or 0) >= 7, P4=lambda f, r: r >= 6)
    sets = {}; R["gate"] = {}
    for n, p in pol.items():
        B = [f for f, r in zip(enr, risk) if p(f, r)]; sets[n] = {f["finding_id"] for f in B}
        c = Counter("os" if isos(f) else f["finding_type"] for f in B)
        R["gate"][n] = dict(total=len(B), issues=len({key(f) for f in B}), by=dict(c))
    R["jaccard"] = {f"{a}|{b}": len(sets[a] & sets[b]) / max(1, len(sets[a] | sets[b])) for a, b in combinations(sets, 2)}
    R["top8_vs_cvss9"] = [int((risk >= 8).sum()), sum((f["cvss"] or 0) >= 9 for f in enr), sum(r >= 8 and (f["cvss"] or 0) >= 9 for f, r in zip(enr, risk))]
    for t in ("secret", "code"):
        F = [(f, r) for f, r in zip(enr, risk) if f["finding_type"] == t]
        np_ = [NONPROD.search((f["location"]["file"] or "").replace("/src/", "", 1)) is not None for f, _ in F]
        R[t] = dict(total=len(F), nonprod=sum(np_), sev=dict(Counter(f["severity"] for f, _ in F)),
                    P1=sum(pol["P1"](f, r) for f, r in F), P4=sum(r >= 6 for _, r in F),
                    P1_nonprod=sum(q and pol["P1"](f, r) for (f, r), q in zip(F, np_)), P4_nonprod=sum(bool(q and r >= 6) for (f, r), q in zip(F, np_)))
json.dump(out, open(os.path.join(ROOT, "experiments", "results", "study_results.json"), "w"), indent=1, default=str)
for a in APPS: print(a, json.dumps(out[a], default=str), "\n")
