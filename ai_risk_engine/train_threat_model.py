"""
A threat value T trained on exploitation records (CVE added to KEV within a year).

All choices are fixed in experiments/threat-model-plan.md. KEV is not every attack.

Usage (from the repository root):
  python -m ai_risk_engine.train_threat_model download   fetch the data into workspace/threat
  python -m ai_risk_engine.train_threat_model count      counts per split, no model
  python -m ai_risk_engine.train_threat_model select     choose on validation, run safety checks
"""

import gzip
import hashlib
import json
import lzma
import os
import re
import sys
import time
import urllib.request
from datetime import date, timedelta

import numpy as np
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "workspace", "threat")          # git-ignored
SETTINGS = os.path.join(ROOT, "experiments", "results", "threat_model_settings.json")

FEED_TAG = "v2026.12.29-010015"
FEED_DATE = "2026-12-29"
FEED = f"https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/{FEED_TAG}/"
KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/"
YEARS = range(1999, 2027)
WEEKS = [date(2025, 1, 6) + timedelta(weeks=i) for i in range(53)]     # Mondays
RETRIES = 3
SEED = 20261230

SPLITS = {"train": ("2021-11-01", "2023-06-30"),
          "validation": ("2023-07-01", "2023-12-31"),
          "test": ("2025-01-01", "2025-12-29")}
HORIZON_DAYS = 365
CISA_SOURCE = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
NVD_SOURCE = "nvd@nist.gov"
METRICS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
CWE = re.compile(r"CWE-\d+")
RECORD_FIELDS = {"id", "published", "description", "cvss", "cwes"}

REMOVE_PATTERNS = [
    r"\bin[- ]the[- ]wild\b",
    r"\bknown[- ]exploited\b",
    r"\bactively\b.{0,30}\bexploit",
    r"\bexploit\w*\b.{0,40}\bactively\b",
    r"\b(has|have|had) (already )?been\b.{0,30}\bexploited\b",
    r"\b(is|are|was|were) (currently )?being exploited\b",
    r"\b(was|were) exploited\b",
    r"\bexploited in (19|20)\d\d\b",
    r"\bexploitation\b.{0,60}\b(observed|reported|detected|seen|confirmed|occurr)",
    r"\b(observed|reported|detected|seen|aware)\b.{0,80}\bexploit(ed|ation|ing)\b",
    r"\battacks?\b.{0,40}\b(observed|reported|detected|seen)\b",
    r"\bCISA\b",
    r"\bKEV\b",
    r"\bzero[- ]day\b",
    r"\b0[- ]day\b",
    r"\bshadowserver\b",
]
SENTENCE = re.compile(r"(?<=[.!?])\s+|[\r\n]+")

TEXT_SETTINGS = [{"max_features": m, "ngram_range": [1, n]} for m in (5000, 20000) for n in (1, 2)]
MODEL_SETTINGS = (
    [{"kind": "logistic", "C": c, "class_weight": w}
     for c in (0.1, 1, 10) for w in (None, "balanced")]
    + [{"kind": "forest", "min_samples_leaf": leaf, "class_weight": w}
       for leaf in (1, 5, 20) for w in (None, "balanced_subsample")])


def compile_patterns(patterns):
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)


REMOVE = compile_patterns(REMOVE_PATTERNS)


# ---------------------------------------------------------------- downloads

def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, data):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def manifest_path():
    return os.path.join(DATA, "manifest.json")


def fetch(manifest, name, url, released):
    """Download once, retrying up to RETRIES times, and record the SHA-256."""
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        for attempt in range(RETRIES + 1):
            try:
                with urllib.request.urlopen(url, timeout=300) as res:
                    data = res.read()
                break
            except OSError as exc:
                if attempt == RETRIES:
                    raise
                print(f"  retry {attempt + 1} for {name}: {exc}", flush=True)
                manifest.setdefault("retries", []).append({"file": name, "error": str(exc)})
                time.sleep(10 * (attempt + 1))
        with open(path + ".part", "wb") as fh:
            fh.write(data)
        os.replace(path + ".part", path)
    with open(path, "rb") as fh:
        data = fh.read()
    if name.startswith("epss"):
        released = gzip.decompress(data).split(b"\n", 1)[0].decode().split("score_date:")[-1]
    elif name == "kev.json":
        released = json.loads(data)["dateReleased"]
    manifest.setdefault("files", {})[name] = {
        "url": url, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
        "released": released}


def epss_name(monday):
    return f"epss_scores-{monday.isoformat()}.csv.gz"


def download():
    os.makedirs(DATA, exist_ok=True)
    manifest = read_json(manifest_path()) if os.path.exists(manifest_path()) else {}
    fetch(manifest, "kev.json", KEV_URL, None)
    for year in YEARS:
        fetch(manifest, f"CVE-{year}.json.xz", f"{FEED}CVE-{year}.json.xz", FEED_DATE)
        print(f"  CVE-{year}", flush=True)
    for monday in WEEKS:
        fetch(manifest, epss_name(monday), f"{EPSS_URL}{monday.year}/{epss_name(monday)}", None)
    write_json(manifest_path(), manifest)
    print(f"{len(manifest['files'])} files recorded")


# ---------------------------------------------------------------- records

def sentences(text):
    return [s for s in SENTENCE.split(text or "") if s]


def clean_description(text, pattern=REMOVE):
    """Drop every sentence that says exploitation has happened."""
    return " ".join(s for s in sentences(text) if not pattern.search(s))


def pick_cvss(metrics):
    for key in METRICS:
        entries = [m for m in (metrics or {}).get(key, []) if m.get("source") != CISA_SOURCE]
        entries.sort(key=lambda m: m.get("source") == NVD_SOURCE)     # publisher's own first
        for entry in entries:
            data = entry.get("cvssData") or {}
            if data.get("vectorString") and data.get("baseScore") is not None:
                return {"score": float(data["baseScore"]), "vector": data["vectorString"]}
    return None


def slim_record(item):
    """Keep only the allowed inputs, plus the id and publication date. None if rejected."""
    english = next((d["value"] for d in item.get("descriptions", []) if d.get("lang") == "en"), "")
    if item.get("vulnStatus") == "Rejected" or english.startswith(
            ("Rejected reason:", "** REJECT **")):
        return None
    cwes = {d["value"] for w in item.get("weaknesses", []) if w.get("source") != CISA_SOURCE
            for d in w.get("description", []) if CWE.fullmatch(d.get("value", ""))}
    return {"id": item["id"], "published": item["published"][:10], "description": english,
            "cvss": pick_cvss(item.get("metrics")),
            "cwes": sorted(cwes, key=lambda c: int(c[4:]))}


def slim_year(year):
    """Read one year of the feed and cache only what is needed."""
    path = os.path.join(DATA, f"slim-{year}.jsonl")
    if not os.path.exists(path):
        with lzma.open(os.path.join(DATA, f"CVE-{year}.json.xz"), "rt", encoding="utf-8") as fh:
            items = json.load(fh)["cve_items"]
        rejected = 0
        with open(path + ".part", "w", encoding="utf-8", newline="\n") as out:
            for item in items:
                record = slim_record(item)
                if record is None:
                    rejected += 1
                else:
                    out.write(json.dumps(record) + "\n")
            out.write(json.dumps({"rejected": rejected}) + "\n")
        del items
        os.replace(path + ".part", path)
    return path


def iter_records():
    for year in YEARS:
        with open(slim_year(year), encoding="utf-8") as fh:
            for line in fh:
                record = json.loads(line)
                if "id" in record:
                    yield record


def split_of(published):
    for name, (start, end) in SPLITS.items():
        if start <= published <= end:
            return name
    return None


def load_splits(names):
    out = {name: [] for name in names}
    for record in iter_records():
        name = split_of(record["published"])
        if name in out:
            out[name].append(record)
    for records in out.values():
        records.sort(key=lambda r: r["id"])
    return out


def kev_dates():
    return {v["cveID"]: v["dateAdded"]
            for v in read_json(os.path.join(DATA, "kev.json"))["vulnerabilities"]}


def target(record, kev):
    added = kev.get(record["id"])
    if added is None:
        return 0
    days = (date.fromisoformat(added) - date.fromisoformat(record["published"])).days
    return int(days <= HORIZON_DAYS)


def labels(records, kev):
    return np.array([target(r, kev) for r in records])


# ---------------------------------------------------------------- features

def cvss_tokens(record):
    cvss = record["cvss"]
    if cvss is None:
        return ["score=missing"]
    tokens = [f"score>={k}" for k in range(1, 11) if cvss["score"] >= k]
    vector = cvss["vector"]
    parts = dict(p.split(":", 1) for p in vector.split("/")
                 if ":" in p and not p.startswith("CVSS:"))
    version2 = not vector.startswith("CVSS:")
    for new, old in (("C", "VC"), ("I", "VI"), ("A", "VA")):
        if old in parts:
            parts[new] = parts[old]
        elif version2 and new in parts:
            parts[new] = {"P": "L", "C": "H"}.get(parts[new], parts[new])
    if parts.get("UI") in ("P", "A"):
        parts["UI"] = "R"
    tokens += [f"{name}={parts[name]}" for name in
               ("AV", "AC", "PR", "Au", "UI", "S", "C", "I", "A") if name in parts]
    return tokens


def cwe_tokens(record):
    return record["cwes"]


def already_tokens(tokens):
    return tokens


class Features:
    """Text and category processing, fitted on the training records only."""

    def __init__(self, text=None, patterns=REMOVE_PATTERNS):
        self.pattern = compile_patterns(patterns)
        self.text = None if text is None else TfidfVectorizer(
            max_features=text["max_features"], ngram_range=tuple(text["ngram_range"]),
            min_df=5, stop_words="english", sublinear_tf=True)
        self.cvss = CountVectorizer(analyzer=already_tokens, binary=True)
        self.cwe = CountVectorizer(analyzer=already_tokens, binary=True, min_df=5)

    def _columns(self, records, method):
        blocks = []
        if self.text is not None:
            blocks.append(getattr(self.text, method)(
                [clean_description(r["description"], self.pattern) for r in records]))
        blocks.append(getattr(self.cvss, method)([cvss_tokens(r) for r in records]))
        blocks.append(getattr(self.cwe, method)([cwe_tokens(r) for r in records]))
        return sparse.hstack(blocks, format="csr").astype(np.float64)

    def fit_transform(self, records):
        return self._columns(records, "fit_transform")

    def transform(self, records):
        return self._columns(records, "transform")

    def names(self):
        text = [] if self.text is None else [f"word:{w}" for w in self.text.get_feature_names_out()]
        return (text + [f"cvss:{n}" for n in self.cvss.get_feature_names_out()]
                + list(self.cwe.get_feature_names_out()))


def make_model(setting):
    if setting["kind"] == "logistic":
        return LogisticRegression(C=setting["C"], class_weight=setting["class_weight"],
                                  solver="liblinear", max_iter=1000, random_state=SEED)
    return RandomForestClassifier(
        n_estimators=300, min_samples_leaf=setting["min_samples_leaf"], max_features="sqrt",
        class_weight=setting["class_weight"], n_jobs=-1, random_state=SEED)


def fit(train, y_train, text, setting, patterns=REMOVE_PATTERNS):
    features = Features(text, patterns)
    model = make_model(setting)
    model.fit(features.fit_transform(train), y_train)
    return features, model


def predict(features, model, records):
    return model.predict_proba(features.transform(records))[:, 1]


# ---------------------------------------------------------------- measures

class Ranking:
    """Average precision and top-k recall, averaged over every order of tied scores."""

    def __init__(self, scores, y):
        scores = np.asarray(scores, dtype=float)
        self.order = np.argsort(-scores, kind="stable")
        ordered = scores[self.order]
        self.starts = np.flatnonzero(np.r_[True, ordered[1:] != ordered[:-1]])
        self.y = np.asarray(y, dtype=float)[self.order]
        self.harmonic = np.r_[0.0, np.cumsum(1.0 / np.arange(1, len(scores) + 1))]

    def measures(self, weights=None, fractions=(0.01, 0.05, 0.10)):
        """(average precision, share found in each top fraction); weights: resample counts."""
        n = len(self.y)
        w = np.ones(n) if weights is None else np.asarray(weights, dtype=float)[self.order]
        size = np.add.reduceat(w, self.starts)
        hits = np.add.reduceat(w * self.y, self.starts)
        keep = size > 0
        size, hits = size[keep], hits[keep]
        total = hits.sum()
        if not total:
            return (float("nan"),) * (1 + len(fractions))
        before = np.r_[0.0, np.cumsum(size)[:-1]]
        hits_before = np.r_[0.0, np.cumsum(hits)[:-1]]
        step = np.divide(hits - 1, size - 1, out=np.zeros_like(size), where=size > 1)
        step = np.where(hits > 0, step, 0.0)
        h = self.harmonic
        span = h[(before + size).astype(int)] - h[before.astype(int)]
        ap = float((hits / size * (step * size + (hits_before + 1 - step * (before + 1)) * span))
                   .sum() / total)
        found = []
        for fraction in fractions:
            k = np.ceil(fraction * size.sum())
            found.append(float((hits * np.clip((k - before) / size, 0, 1)).sum() / total))
        return (ap, *found)


def average_precision(scores, y):
    return Ranking(scores, y).measures()[0]


# ---------------------------------------------------------------- selection and checks

def count():
    kev = kev_dates()
    splits = load_splits(SPLITS)
    out = {}
    for name, records in splits.items():
        out[name] = {
            "cves": len(records), "positives": int(labels(records, kev).sum()),
            "without_cvss": sum(r["cvss"] is None for r in records),
            "without_cwe": sum(not r["cwes"] for r in records),
            "without_description": sum(not r["description"] for r in records),
            "with_a_removed_sentence": sum(
                any(REMOVE.search(s) for s in sentences(r["description"])) for r in records),
            "description_emptied_by_removal": sum(
                bool(r["description"]) and not clean_description(r["description"])
                for r in records),
        }
    print(json.dumps(out, indent=2))
    return out


def strongest(features, model, records, y, top=40):
    """Strongest columns, with how often each occurs in validation positives and others."""
    names = features.names()
    present = features.transform(records) > 0
    in_pos = np.asarray(present[y == 1].mean(axis=0)).ravel()
    in_neg = np.asarray(present[y == 0].mean(axis=0)).ravel()
    if hasattr(model, "coef_"):
        weights = model.coef_.ravel()
        picked = list(np.argsort(-weights)[:top]) + list(np.argsort(weights)[:15])
    else:
        weights = model.feature_importances_
        picked = list(np.argsort(-weights)[:top])
    return [{"feature": str(names[i]), "weight": round(float(weights[i]), 4),
             "share_of_validation_exploited": round(float(in_pos[i]), 3),
             "share_of_validation_other": round(float(in_neg[i]), 3)} for i in picked]


def shuffled_check(train, y_train, validation, y_val, text, setting, patterns, repeats=5):
    """With the training labels shuffled the model should rank no better than chance."""
    rng = np.random.default_rng(SEED)
    features = Features(text, patterns)
    x_train = features.fit_transform(train)
    x_val = features.transform(validation)
    results = []
    for _ in range(repeats):
        model = make_model(setting).fit(x_train, rng.permutation(y_train))
        results.append(average_precision(model.predict_proba(x_val)[:, 1], y_val))
    return {"average_precision": [round(float(v), 5) for v in results],
            "mean": round(float(np.mean(results)), 5),
            "share_of_positives": round(float(y_val.mean()), 5)}


def split_checks(splits):
    ids = [r["id"] for records in splits.values() for r in records]
    return {
        "cve_in_two_splits": len(ids) - len(set(ids)),
        "dates_inside_split": all(SPLITS[name][0] <= r["published"] <= SPLITS[name][1]
                                  for name, records in splits.items() for r in records),
        "record_fields": sorted({k for records in splits.values() for r in records for k in r}),
    }


def feature_checks(names):
    """Every column must be a description word, a CVSS part or a CWE."""
    other = [str(n) for n in names if not re.match(r"word:|cvss:|CWE-\d+$", str(n))]
    suspect = [str(n) for n in names
               if re.search(r"(?i)\b(kev|cisa|epss|ssvc|exploit\w*|wild)\b", str(n))]
    return {"columns_of_another_kind": other, "columns_naming_exploitation": suspect}


def select(patterns=REMOVE_PATTERNS):
    kev = kev_dates()
    splits = load_splits(["train", "validation"])       # the test split is not loaded
    train, validation = splits["train"], splits["validation"]
    y_train, y_val = labels(train, kev), labels(validation, kev)
    grid, best = [], None
    for text in TEXT_SETTINGS:
        features = Features(text, patterns)
        x_train = features.fit_transform(train)
        x_val = features.transform(validation)
        for setting in MODEL_SETTINGS:
            started = time.monotonic()
            model = make_model(setting).fit(x_train, y_train)
            ap = average_precision(model.predict_proba(x_val)[:, 1], y_val)
            row = {"text": text, "model": setting, "validation_ap": round(float(ap), 5),
                   "seconds": round(time.monotonic() - started, 1)}
            grid.append(row)
            print(json.dumps(row), flush=True)
            if best is None or ap > best[0]:
                best = (ap, text, setting)
    ap, text, setting = best
    features, model = fit(train, y_train, text, setting, patterns)
    checks = {
        "splits": split_checks(splits),
        "features": feature_checks(features.names()),
        "shuffled_labels": shuffled_check(train, y_train, validation, y_val, text, setting,
                                          patterns),
        "strongest_features": strongest(features, model, validation, y_val),
    }
    write_json(SETTINGS, {
        "chosen": {"text": text, "model": setting, "validation_ap": round(float(ap), 5)},
        "validation_share_of_positives": round(float(y_val.mean()), 5),
        "remove_patterns": list(patterns),
        "features": len(features.names()),
        "checks": checks,
        "grid": grid,
    })
    print(json.dumps({"chosen": [text, setting, float(ap)], "checks": checks}, indent=1))


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    if step not in ("download", "count", "select"):
        raise SystemExit(__doc__)
    {"download": download, "count": count, "select": select}[step]()
