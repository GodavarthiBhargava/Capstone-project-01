"""
Extended experiments for the retitled paper. Reads only committed artifacts
(OWASP Juice Shop) and writes experiments/results/extended_results.json.

X1 alias-aware identity: how far the GHSA aliases that Trivy already emits
   (VendorIDs) resolve npm-audit GHSA findings to CVEs, and how many
   cross-scanner duplicates that merges.
X2 context: transparent composite vs. the learned surrogate under the four
   declared profiles, with uniform and with path-refined exposure.
X3 release gate: offline replay of gate policies before/after alias merging.
   This is a replay over recorded findings, NOT a live deployment.
X4 origin of the severity label for label/CVSS disagreements.

Usage: python experiments/run_extended_experiments.py
"""
import json, os, re, sys
from collections import Counter, defaultdict
from itertools import combinations
import numpy as np, joblib
from scipy.stats import kendalltau

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "experiments")]
import run_paper_experiments as base
from ai_risk_engine.feature_engineering import extract_feature_matrix
from ai_risk_engine.baseline_target import compute_bootstrap_target
from normalizer.enricher import _calculate_network_exposure
from normalizer.schema import Finding

GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}", re.I)
P = lambda *a: os.path.join(ROOT, *a)
norm, enr = base.load(base.NORMALIZED), base.load(base.ENRICHED)
model = joblib.load(base.MODEL)
model.n_jobs = 1
raw = json.load(open(P("scans", "raw", "trivy.json"), encoding="utf-8-sig"))
out = {}

# ---------------------------------------------------------------- X1
alias, src = defaultdict(set), {}
rawv = [v for r in raw["Results"] for v in r.get("Vulnerabilities") or []]
for v in rawv:
    for g in v.get("VendorIDs") or []:
        if GHSA.fullmatch(g):
            alias[g.upper()].add(v["VulnerabilityID"])
    src.setdefault((v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"]),
                   (v.get("SeveritySource"), v.get("VendorSeverity")))
def ident(f):
    """canonical id: CVE where known, via alias map if the id is a GHSA"""
    ns, i = base.identifier_of(f)
    if ns == "GHSA" and alias.get(i.upper()):
        return "CVE", sorted(alias[i.upper()])[0]
    return ns, i
ghsa = [f for f in norm if base.identifier_of(f)[0] == "GHSA"]
res = [f for f in ghsa if ident(f)[0] == "CVE"]
pk = lambda f: ((f.get("package") or {}).get("name") or "").lower()
groups = defaultdict(list)
for f in norm:
    ns, i = ident(f)
    groups[(pk(f), i) if ns != "NONE" else ("#", f["finding_id"])].append(f)
cross = {k: v for k, v in groups.items() if len({x["scanner"] for x in v}) > 1}
pairs = {tuple(sorted((a["finding_id"], b["finding_id"]))) for v in cross.values()
         for a, b in combinations(v, 2) if a["scanner"] != b["scanner"]}
# title-similarity heuristic used by the original paper
def toks(t): return set(re.findall(r"[a-z0-9]+", (t or "").lower()))
heur = set()
for a, b in combinations([f for f in norm if base.identifier_of(f)[0] != "NONE"], 2):
    if a["scanner"] == b["scanner"] or base.identifier_of(a)[0] == base.identifier_of(b)[0]: continue
    if base.canonical_package(a) != base.canonical_package(b) or not base.canonical_package(a): continue
    x, y = toks(a["title"]), toks(b["title"])
    if len(x & y) / len(x | y) >= .5:
        heur.add(tuple(sorted((a["finding_id"], b["finding_id"]))))
byid = {f["finding_id"]: f for f in norm}
c = Counter(ident(f)[0] for f in norm)
out["X1"] = dict(ghsa_only=len(ghsa), ghsa_unique=len({base.identifier_of(f)[1] for f in ghsa}),
    ghsa_resolved=len(res), ghsa_unique_resolved=len({base.identifier_of(f)[1] for f in res}),
    trivy_npm_vulns=sum(1 for v in rawv if v.get("PkgPath")),
    trivy_npm_with_ghsa=sum(1 for v in rawv if v.get("PkgPath") and any(GHSA.fullmatch(g) for g in v.get("VendorIDs") or [])),
    coverage_after=dict(c), coverage_cve_after=c["CVE"]/len(norm),
    alias_groups=len(cross), alias_pairs=len(pairs), alias_packages=len({k[0] for k in cross}),
    findings_after_merge=len(groups), removed=len(norm)-len(groups),
    heuristic_pairs=len(heur), both=len(heur & pairs), heuristic_only=len(heur-pairs), alias_only=len(pairs-heur),
    heuristic_contradicted=sum(any(alias.get(base.identifier_of(byid[i])[1].upper()) for i in p if base.identifier_of(byid[i])[0] == "GHSA") for p in heur - pairs),
    heuristic_only_examples=[[byid[i]["package"]["name"]+" | "+byid[i]["raw_source"]["original_id"]+" | "+byid[i]["title"][:80] for i in p] for p in sorted(heur-pairs)],
    alias_only_examples=[[byid[i]["package"]["name"]+" | "+byid[i]["raw_source"]["original_id"]+" | "+byid[i]["title"][:80] for i in p] for p in sorted(pairs-heur)])

# ---------------------------------------------------------------- X2
def feats(prof, refined):
    w = json.loads(json.dumps(enr))
    for f in w:
        f["context"]["asset_criticality"] = prof["asset_criticality"]
        e = prof["network_exposure"]
        f["context"]["network_exposure"] = _calculate_network_exposure(Finding.model_validate(f), e) if refined else e
    return extract_feature_matrix(w)
def scores(prof, refined, kind):
    X, fd = feats(prof, refined)
    if kind == "surrogate": return np.round(np.clip(model.predict(X), 0, 10), 9)
    return np.array([compute_bootstrap_target(d) for d in fd])
X2 = {}
for kind in ("surrogate", "composite"):
    for refined in (False, True):
        s = {n: scores(p, refined, kind) for n, p in base.CONTEXT_PROFILES.items()}
        X2[f"{kind}|{'refined' if refined else 'uniform'}"] = dict(
            mean={n: float(v.mean()) for n, v in s.items()},
            high_or_above={n: int((v >= 6).sum()) for n, v in s.items()},
            critical={n: int((v >= 8).sum()) for n, v in s.items()},
            tau={f"{a}|{b}": float(kendalltau(s[a], s[b]).statistic) for a, b in combinations(s, 2)},
            top={k: base.topk_overlap(s["sandbox"], s["production"], k) for k in (10, 20, 50)})
Xtr, _ = extract_feature_matrix(enr)
X2["training_feature_values"] = {n: sorted(set(Xtr[:, i].tolist())) if len(set(Xtr[:, i])) < 12 else [float(Xtr[:, i].min()), float(Xtr[:, i].max())]
                                 for i, n in enumerate(base.get_feature_names())}
X2["importances"] = dict(zip(base.get_feature_names(), map(float, model.feature_importances_)))
fdall = extract_feature_matrix(enr)[1]
cp = np.array([compute_bootstrap_target(d) for d in fdall]); sg = model.predict(Xtr)
X2["surrogate_vs_composite_tau"] = float(kendalltau(cp, sg).statistic)
# surrogate retrained on all four profiles (same hyper-parameters)
from sklearn.ensemble import RandomForestRegressor
Xa = np.vstack([feats(p, True)[0] for p in base.CONTEXT_PROFILES.values()])
ya = np.concatenate([scores(p, True, "composite") for p in base.CONTEXT_PROFILES.values()])
gid = np.tile(np.arange(len(enr)), 4); rng = np.random.RandomState(42)
test = set(rng.permutation(len(enr))[:56]); tr = np.array([g not in test for g in gid])
m2 = RandomForestRegressor(n_estimators=200, random_state=42).fit(Xa[tr], ya[tr])
pr = m2.predict(Xa); n = len(enr); names = list(base.CONTEXT_PROFILES)
X2["retrained"] = dict(importances=dict(zip(base.get_feature_names(), map(float, m2.feature_importances_))),
    mean={nm: float(pr[i*n:(i+1)*n].mean()) for i, nm in enumerate(names)},
    composite_mean={nm: float(ya[i*n:(i+1)*n].mean()) for i, nm in enumerate(names)},
    tau_heldout_vs_composite=float(kendalltau(pr[~tr], ya[~tr]).statistic))
out["X2"] = X2

# ---------------------------------------------------------------- X3
order = dict(INFO=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4)
sc = scores(dict(asset_criticality=.6, network_exposure=.5), True, "surrogate")
assert np.allclose(model.predict(Xtr), sc, atol=1e-6)
rows = [dict(id=f["finding_id"], sev=order.get(f["severity"], 0), cvss=f["cvss"], r=s, comp=k, ns=ident(f)[0],
             rawns=base.identifier_of(f)[0], type=f["finding_type"], key=(pk(f), ident(f)[1]) if ident(f)[0] != "NONE" else f["finding_id"])
        for f, s, k in zip(enr, sc, cp)]
pol = {
 "G1 scanner label >= HIGH": lambda x: x["sev"] >= 3,
 "G2 CVSS >= 7.0": lambda x: x["cvss"] is not None and x["cvss"] >= 7,
 "G3 CVE-indexed, CVSS >= 7.0": lambda x: x["rawns"] == "CVE" and x["cvss"] is not None and x["cvss"] >= 7,
 "G3a CVE-indexed after aliasing, CVSS >= 7.0": lambda x: x["ns"] == "CVE" and x["cvss"] is not None and x["cvss"] >= 7,
 "G4 risk score >= 6.0": lambda x: x["r"] >= 6,
 "C1 scanner label = CRITICAL": lambda x: x["sev"] == 4,
 "C2 CVSS >= 9.0": lambda x: x["cvss"] is not None and x["cvss"] >= 9,
 "C4 risk score >= 8.0": lambda x: x["r"] >= 8,
 "G4' composite >= 6.0": lambda x: x["comp"] >= 6,
}
X3, sets = {}, {}
for n_, p in pol.items():
    b = [x for x in rows if p(x)]; sets[n_] = {x["id"] for x in b}
    X3[n_] = dict(blocking=len(b), after_merge=len({x["key"] for x in b}), by_type=dict(Counter(x["type"] for x in b)),
                  no_identifier=sum(x["ns"] == "NONE" for x in b), decision="BLOCK" if b else "PASS")
X3["jaccard"] = {f"{a.split()[0]}|{b.split()[0]}": len(sets[a] & sets[b]) / len(sets[a] | sets[b]) for a, b in combinations(sets, 2)}
X3["G1G2_exclusive"] = [len(sets["G1 scanner label >= HIGH"] - sets["G2 CVSS >= 7.0"]), len(sets["G2 CVSS >= 7.0"] - sets["G1 scanner label >= HIGH"])]
X3["G1notG2_nocvss"] = sum(1 for x in rows if x["id"] in sets["G1 scanner label >= HIGH"] - sets["G2 CVSS >= 7.0"] and x["cvss"] is None)
X3["secrets_total"] = Counter((x["type"], x["sev"]) for x in rows if x["type"] == "secret").__repr__()
X3["code_sev"] = Counter(x["sev"] for x in rows if x["type"] == "code").__repr__()
# scope-level gate: gate each analysis scope on its own
X3["per_scope"] = {t: {n_: sum(1 for x in rows if x["type"] == t and p(x)) for n_, p in pol.items()} for t in {x["type"] for x in rows}}
X3["threshold_sweep"] = {}
for t in np.arange(5, 9.01, .5):
    b = [x for x in rows if x["r"] >= t]; X3["threshold_sweep"][str(t)] = [len(b), len({x["key"] for x in b})]
X3["context_gate"] = {k: v["high_or_above"] for k, v in X2.items() if "|" in k}
out["X3"] = X3

# ---------------------------------------------------------------- X4
sevsrc, dis = Counter(), []
for f in norm:
    b = base.band_from_cvss(f["cvss"]) if f["cvss"] is not None else None
    if f["severity"] not in order or b not in order or b == "NONE" or f["severity"] == "INFO": continue
    s = "npm-audit" if f["scanner"] == "npm-audit" else str(src.get((f["raw_source"]["original_id"], f["package"]["name"], f["package"]["version"]), (None,))[0])
    d = f["severity"] != b; sevsrc[(s, d)] += 1
    if order[b] - order[f["severity"]] >= 2: dis.append([f["raw_source"]["original_id"], f["package"]["name"], f["severity"], f["cvss"], s, str(src.get((f["raw_source"]["original_id"], f["package"]["name"], f["package"]["version"]))), f["title"][:70]])
out["X4"] = dict(by_source={f"{a}|{'disagree' if d else 'agree'}": v for (a, d), v in sorted(sevsrc.items())}, severe=dis)
json.dump(out, open(P("experiments", "results", "extended_results.json"), "w"), indent=1, default=str)
print(json.dumps(out, indent=1, default=str))
